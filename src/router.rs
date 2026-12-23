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
    /// Requests refused with `503 overloaded` since the start (`GET /healthz`).
    pub overloaded: std::sync::atomic::AtomicU64,
    shutdown: watch::Sender<bool>,
    stopped: watch::Sender<bool>,
}

impl Router {
    pub fn new(config: Config) -> Result<Arc<Self>, rustls::Error> {
        let identity = Arc::new(IdentityStore::new(config.identity_dir.clone()));
        let routes = Arc::new(RouteStore::new());
        let tls = crate::tls::public_listener(Arc::new(CertificateResolver(routes.clone())))?;
        let pool = Pool::new(
            config.upstream_idle_timeout,
            config.upstream_idle_per_addr,
            config.max_upstream_idle,
            config.upstream_connect_timeout,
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
            connections: Limit::new(config.max_client_connections, config.max_connections_per_source),
            requests: Limit::new(config.request_budget_bytes, config.request_budget_bytes / 4),
            overloaded: std::sync::atomic::AtomicU64::new(0),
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
        *self.shutdown.borrow()
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// Shutdown finished: background tasks end.
    pub fn mark_stopped(&self) {
        self.stopped.send_replace(true);
    }

    pub fn subscribe_stopped(&self) -> watch::Receiver<bool> {
        self.stopped.subscribe()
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
