//! The shared router state and its background tasks.

use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use tokio::sync::watch;

use crate::analytics::Limiter;
use crate::config::Config;
use crate::identity::IdentityStore;
use crate::limits::Limit;
use crate::pool::Pool;
use crate::pressure::Pressure;
use crate::routes::{CertificateResolver, RouteStore, Skipped, Snapshot};
use crate::stats::ServiceRegistry;
use crate::wake::Waker;

pub struct Router {
    pub config: Config,
    pub routes: Arc<RouteStore>,
    pub identity: Arc<IdentityStore>,
    pub waker: Arc<Waker>,
    pub pool: Arc<Pool>,
    pub services: ServiceRegistry,
    /// Analytics events per client address and service this minute.
    pub analytics_limit: Limiter,
    /// TLS configuration of the `https` listener; certificates come from
    /// the current snapshot at every handshake.
    pub tls: Arc<ServerConfig>,
    /// Client connections on all listeners (crate::limits).
    pub connections: Arc<Limit>,
    /// What requests in flight may hold, in bytes, from routing to the last body byte.
    pub requests: Arc<Limit>,
    /// Requests that wait for their share of [`Self::requests`], counted at
    /// [`crate::config::LINE_PLACE`] each: a thirty-second of the limit (crate::proxy).
    pub line: Arc<Limit>,
    /// What memory is really used (crate::pressure).
    pub pressure: Arc<Pressure>,
    /// The HTTP/2 connections' gates, for the watcher (crate::h2gate).
    pub gates: std::sync::Mutex<Vec<std::sync::Weak<crate::h2gate::H2Shared>>>,
    /// Requests refused with `503 overloaded` since the start (`GET /healthz`).
    pub overloaded: std::sync::atomic::AtomicU64,
    /// The accept loops: a stop waits for their end before it counts the connections that are left.
    pub accepting: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// The same as `shutdown`, for every answer to ask.
    leaving: std::sync::atomic::AtomicBool,
    shutdown: watch::Sender<bool>,
    stopped: watch::Sender<bool>,
}

impl Router {
    pub fn new(config: Config) -> Result<Arc<Self>, rustls::Error> {
        let identity = Arc::new(IdentityStore::new(config.identity_dir.clone()));
        let routes = Arc::new(RouteStore::new());
        let tls = crate::tls::public_listener(Arc::new(CertificateResolver(routes.clone())))?;
        let pressure = Arc::new(Pressure::default());
        let pool = Pool::new(
            config.upstream_idle_timeout,
            config.max_upstream_idle,
            config.upstream_connect_timeout,
            pressure.clone(),
        );
        let (shutdown, _) = watch::channel(false);
        let (stopped, _) = watch::channel(false);
        Ok(Arc::new(Self {
            routes,
            waker: Arc::new(Waker::new(identity.clone())),
            identity,
            pool: Arc::new(pool),
            services: ServiceRegistry::default(),
            analytics_limit: Limiter::default(),
            tls: Arc::new(tls),
            connections: Limit::new(config.max_client_connections),
            requests: Limit::new(config.request_budget_bytes),
            line: Limit::new(config.memory_bytes / 32),
            pressure,
            gates: std::sync::Mutex::default(),
            overloaded: std::sync::atomic::AtomicU64::new(0),
            accepting: std::sync::Mutex::default(),
            leaving: std::sync::atomic::AtomicBool::new(false),
            shutdown,
            stopped,
            config,
        }))
    }

    /// Installs a snapshot. Requests in flight keep the one they started
    /// with; connections stay open.
    pub fn apply_snapshot(&self, snapshot: Snapshot, skipped: &Skipped) {
        let (generation, hosts, services, certificates) =
            (snapshot.generation, snapshot.hosts.len(), snapshot.services.len(), snapshot.certificate_count());
        self.routes.replace(snapshot);
        for entry in &skipped.0 {
            tracing::warn!(generation, entry = %entry, "routes snapshot entry skipped");
        }
        tracing::info!(generation, hosts, services, certificates, "routes updated");
    }

    pub fn shutting_down(&self) -> bool {
        self.leaving.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    pub fn begin_shutdown(&self) {
        self.leaving.store(true, std::sync::atomic::Ordering::Relaxed);
        self.shutdown.send_replace(true);
    }

    /// Shutdown finished: background tasks end.
    pub fn mark_stopped(&self) {
        self.stopped.send_replace(true);
    }

    pub fn subscribe_stopped(&self) -> watch::Receiver<bool> {
        self.stopped.subscribe()
    }

    /// Watches what memory is really used and sets the pressure level (crate::pressure): every
    /// tick while there are client connections, nothing while there are none.
    pub async fn run_pressure(self: Arc<Self>) {
        use crate::pressure::{Hysteresis, Level, STILL_FOR, Sources, TICK, wanted};
        let sources = Sources::discover();
        let mut hysteresis = Hysteresis::default();
        let mut last_shed: Option<std::time::Instant> = None;
        loop {
            if self.connections.used() == 0 && hysteresis.level() == Level::Calm {
                self.pressure.woken().await;
            }
            tokio::time::sleep(TICK).await;
            let reading = sources.read();
            let level = hysteresis.step(wanted(reading.ratio()), std::time::Instant::now());
            if level != self.pressure.level() {
                tracing::info!(level = level.as_str(), share = reading.ratio(), "memory pressure");
                self.pressure.set(level);
            }
            if level == Level::Over && last_shed.is_none_or(|t| t.elapsed() >= STILL_FOR) {
                last_shed = Some(std::time::Instant::now());
                let ended = self.shed(&reading);
                if ended > 0 {
                    tracing::warn!(connections = ended, "ended connections that held uploads without moving");
                }
            }
        }
    }

    /// Registers an HTTP/2 connection's gate for [`Self::shed`].
    pub fn register_gate(&self, gate: &Arc<crate::h2gate::H2Shared>) {
        let mut gates = self.gates.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // Those of connections that ended go when the list would double.
        if gates.len() == gates.capacity() {
            gates.retain(|g| g.strong_count() > 0);
        }
        gates.push(Arc::downgrade(gate));
    }

    /// Ends the connections that held uploads without moving, the largest first, until what is
    /// used would be under half (crate::pressure).
    fn shed(&self, reading: &crate::pressure::Reading) -> usize {
        use crate::pressure::{MIN_HOLD, TIGHT_AT};
        let mut list: Vec<(u64, Arc<crate::h2gate::H2Shared>)> = {
            let mut gates = self.gates.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            gates.retain(|g| g.strong_count() > 0);
            gates
                .iter()
                .filter_map(std::sync::Weak::upgrade)
                .map(|g| (g.held(), g))
                // Called at most once per STILL_FOR (run_pressure): still since the last pass.
                .filter(|(held, g)| *held >= MIN_HOLD && g.still())
                .collect()
        };
        list.sort_by_key(|(held, _)| std::cmp::Reverse(*held));
        let mut freed = 0;
        let mut ended = 0;
        for (held, gate) in list {
            if reading.ratio_without(freed) < TIGHT_AT {
                break;
            }
            gate.end();
            freed += held;
            ended += 1;
        }
        ended
    }

    /// Closes idle upstream connections every few seconds.
    pub async fn run_reaper(self: Arc<Self>) {
        let tick = (self.config.upstream_idle_timeout / 4).clamp(Duration::from_millis(100), Duration::from_secs(5));
        let mut interval = tokio::time::interval(tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let closed = self.pool.reap();
            if closed > 0 {
                tracing::debug!(closed, "closed idle upstream connections");
            }
        }
    }
}
