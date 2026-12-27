//! The shared router state and its background tasks.

use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use tokio::sync::watch;

use crate::analytics::{Limiter, Room};
use crate::config::{Config, REGISTRY_REQUESTS, REGISTRY_REQUESTS_OF_ONE};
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
    /// Client connections on all listeners, WebSockets among them (crate::limits).
    pub connections: Arc<Limit>,
    /// Those of them that are WebSockets, or ask to be one ([`crate::config::websockets_of`]).
    pub websockets: Arc<Limit>,
    /// A clone for every client connection until it ends or is a WebSocket: a stop waits for those, and not for
    /// WebSockets, which may go on for days (crate::shutdown).
    pub serving: Arc<()>,
    /// What requests in flight may hold, in bytes, from routing to the last body byte.
    pub requests: Arc<Limit>,
    /// Requests that wait for their share of [`Self::requests`], counted at
    /// [`crate::config::LINE_PLACE`] each: a thirty-second of the limit (crate::proxy).
    pub line: Arc<Limit>,
    /// Requests at the server's own registry ([`crate::routes::Platform::Registry`]).
    pub registry: Arc<Limit>,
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
            services: ServiceRegistry::new(Room::new(crate::config::events_of(config.memory_bytes))),
            analytics_limit: Limiter::default(),
            tls: Arc::new(tls),
            connections: Limit::with_alone(
                config.max_client_connections,
                crate::config::connections_of_one(config.max_client_connections),
            ),
            websockets: Limit::new(crate::config::websockets_of(config.max_client_connections)),
            serving: Arc::default(),
            requests: Limit::new(config.request_budget_bytes),
            line: Limit::new(config.memory_bytes / 32),
            registry: Limit::with_alone(REGISTRY_REQUESTS, REGISTRY_REQUESTS_OF_ONE),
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
        self.services.events.divide(snapshot.services.values().filter(|s| s.analytics.is_some()).count());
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
        let mut last_look: Option<std::time::Instant> = None;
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
            if level == Level::Over {
                let long_enough = last_look.is_none_or(|t| t.elapsed() >= STILL_FOR);
                if long_enough {
                    last_look = Some(std::time::Instant::now());
                }
                let ended = self.shed(&reading, long_enough);
                if ended > 0 {
                    tracing::warn!(connections = ended, "ended HTTP/2 connections that held much memory");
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

    /// Ends HTTP/2 connections that hold much memory, the largest first, until what is used would be
    /// under half: those that wait for no answer, and once per [`crate::pressure::STILL_FOR`]
    /// (`long_enough`) those that moved nothing since the last time. If it would still be over three
    /// quarters, the others go for what h2 keeps of the streams that they had.
    fn shed(&self, reading: &crate::pressure::Reading, long_enough: bool) -> usize {
        use crate::pressure::{MIN_HOLD, OVER_AT, TIGHT_AT};
        let gates: Vec<Arc<crate::h2gate::H2Shared>> = {
            let mut gates = self.gates.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            gates.retain(|g| g.strong_count() > 0);
            gates.iter().filter_map(std::sync::Weak::upgrade).collect()
        };
        let (mut first, mut last) = (Vec::new(), Vec::new());
        // What the connections that were told to end still hold.
        let mut freed = 0;
        for gate in gates {
            let hold = gate.holds();
            if gate.ending() {
                freed += hold;
            } else if hold >= MIN_HOLD {
                let still = long_enough && gate.still();
                if still || gate.idle() {
                    first.push((hold, gate));
                } else if gate.tables() >= MIN_HOLD {
                    last.push((hold, gate));
                }
            }
        }
        let mut ended = 0;
        for (mut list, until) in [(first, TIGHT_AT), (last, OVER_AT)] {
            list.sort_by_key(|(hold, _)| std::cmp::Reverse(*hold));
            for (hold, gate) in list {
                if reading.ratio_without(freed) < until {
                    break;
                }
                gate.end();
                freed += hold;
                ended += 1;
            }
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
