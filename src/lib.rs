//! `oxarium-http-router`: the HTTP router of Oxarium (`contract/compute.md`,
//! "The HTTP router").
//!
//! It terminates TLS for apps, routes requests by host to their instances
//! over HTTP/1.1, wakes sleeping instances through their node agent, holds
//! requests during a wake or a release, serves `<service>.internal` to
//! instances on the fleet, answers ACME HTTP-01 challenges and reports
//! per-service statistics. Routes and certificates come from the control
//! plane and live in memory only.

pub mod analytics;
pub mod body;
pub mod closer;
pub mod config;
pub mod cpclient;
pub mod h2gate;
pub mod headers;
pub mod https;
pub mod identity;
pub mod internal_source;
pub mod io;
pub mod limits;
pub mod listener;
pub mod pages;
pub mod pieces;
pub mod pool;
pub mod pressure;
pub mod proxy;
pub mod rand;
pub mod relay;
pub mod router;
pub mod routes;
pub mod sandbox;
pub mod stats;
pub mod tls;
pub mod wake;

use std::net::SocketAddr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use tokio::net::TcpListener;

use crate::config::Config;
use crate::listener::Kind;
use crate::router::Router;

/// Bound listeners, so callers (and tests) know the actual addresses.
pub struct Listeners {
    pub https: Vec<TcpListener>,
    pub http: Vec<TcpListener>,
    pub internal: TcpListener,
    /// Bound without `SO_REUSEPORT`, so no other process can answer the
    /// node's health checks beside this router. `Err(addr)`: a previous
    /// router still holds it during a replacement; bound when it lets go.
    pub health: Result<TcpListener, SocketAddr>,
}

impl Listeners {
    pub async fn bind(config: &Config) -> std::io::Result<Self> {
        let mut https = Vec::with_capacity(config.https_listen.len());
        for addr in &config.https_listen {
            https.push(bind(*addr)?);
        }
        let mut http = Vec::with_capacity(config.http_listen.len());
        for addr in &config.http_listen {
            http.push(bind(*addr)?);
        }
        let internal = bind(config.internal_listen)?;
        let health = match bind_exclusive(config.health_listen) {
            Ok(listener) => Ok(listener),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                tracing::info!(addr = %config.health_listen, "health port held by the previous router; bound when it stops");
                Err(config.health_listen)
            }
            Err(e) => return Err(e),
        };
        Ok(Self { https, http, internal, health })
    }

    /// The health listener's address (the configured one while it waits).
    pub fn health_addr(&self) -> std::io::Result<SocketAddr> {
        match &self.health {
            Ok(listener) => listener.local_addr(),
            Err(addr) => Ok(*addr),
        }
    }
}

/// How many connections may wait at a listener.
pub(crate) const BACKLOG: u32 = 4096;

/// How long a replacement waits for the previous router to free the health port.
const HEALTH_PORT_WAIT: Duration = Duration::from_secs(60);

/// A replacement on the same host binds next to the running router; the kernel spreads new
/// connections over both until the old one closes (fleet-protocol.md, host network).
fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    bind_with(addr, true)
}

/// The health port has no `SO_REUSEPORT` (security review L4): another process of the same
/// uid on the host network could otherwise bind beside it and answer the health checks.
fn bind_exclusive(addr: SocketAddr) -> std::io::Result<TcpListener> {
    bind_with(addr, false)
}

/// Binds the health port once the previous router has closed it; `None` after `within`.
async fn bind_health_when_free(addr: SocketAddr, within: Duration) -> Option<TcpListener> {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        match bind_exclusive(addr) {
            Ok(listener) => return Some(listener),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => {
                tracing::error!(addr = %addr, error = %e, "cannot bind the health port");
                return None;
            }
        }
    }
}

fn bind_with(addr: SocketAddr, reuseport: bool) -> std::io::Result<TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.set_reuseport(reuseport)?;
    socket.bind(addr).map_err(|e| std::io::Error::new(e.kind(), format!("cannot bind {addr}: {e}")))?;
    socket.listen(BACKLOG)
}

/// Starts every task of a router and returns it. The listeners run until
/// [`Router::begin_shutdown`].
pub fn start(config: Config, listeners: Listeners) -> Result<Arc<Router>, rustls::Error> {
    let router = Router::new(config)?;
    if let Err(e) = router.identity.refresh() {
        tracing::warn!(error = %e, "service identity not loaded yet; retrying in the background");
    }
    background(&router, cpclient::run_routes(router.clone()));
    background(&router, cpclient::run_reports(router.clone()));
    background(&router, router.clone().run_reaper());
    background(&router, router.clone().run_pressure());
    let https = listeners.https.into_iter().map(|listener| (listener, Kind::Https));
    let http = listeners.http.into_iter().map(|listener| (listener, Kind::Http));
    let accepting = https
        .chain(http)
        .chain([(listeners.internal, Kind::Internal)])
        .map(|(listener, kind)| tokio::spawn(listener::run(router.clone(), listener, kind)))
        .collect();
    *router.accepting.lock().unwrap_or_else(PoisonError::into_inner) = accepting;
    let health_router = router.clone();
    background(&router, async move {
        let listener = match listeners.health {
            Ok(listener) => listener,
            Err(addr) => match bind_health_when_free(addr, HEALTH_PORT_WAIT).await {
                Some(listener) => listener,
                // Someone else holds the port: fail visibly rather than let it answer for us.
                None => std::process::exit(1),
            },
        };
        listener::run_health(health_router, listener).await;
    });
    Ok(router)
}

/// Runs a background task until shutdown completes.
fn background(router: &Arc<Router>, task: impl std::future::Future<Output = ()> + Send + 'static) {
    let mut done = router.subscribe_stopped();
    tokio::spawn(async move {
        tokio::select! {
            _ = task => {}
            _ = done.wait_for(|stopped| *stopped) => {}
        }
    });
}

/// Graceful shutdown: stop accepting, let requests in flight finish for the
/// grace period, then close what is left.
pub async fn shutdown(router: &Arc<Router>) {
    router.begin_shutdown();
    let deadline = tokio::time::Instant::now() + router.config.shutdown_grace;
    // While an accept loop runs, a connection may be accepted that is not counted yet.
    let accepting = std::mem::take(&mut *router.accepting.lock().unwrap_or_else(PoisonError::into_inner));
    for accept_loop in accepting {
        let _ = tokio::time::timeout_at(deadline, accept_loop).await;
    }
    while Arc::strong_count(&router.serving) > 1 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    router.pool.close_all();
    router.mark_stopped();
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Nothing binds beside the health port; a replacement takes it when the old router lets go.
    #[tokio::test]
    async fn the_health_port_is_not_shared_and_is_taken_over_when_freed() -> std::io::Result<()> {
        let first = super::bind_exclusive("127.0.0.1:0".parse().map_err(std::io::Error::other)?)?;
        let addr = first.local_addr()?;
        // Neither a plain nor a SO_REUSEPORT socket binds beside it.
        assert_eq!(super::bind_exclusive(addr).err().map(|e| e.kind()), Some(std::io::ErrorKind::AddrInUse));
        assert_eq!(super::bind(addr).err().map(|e| e.kind()), Some(std::io::ErrorKind::AddrInUse));
        let waiting = tokio::spawn(super::bind_health_when_free(addr, Duration::from_secs(5)));
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(!waiting.is_finished(), "waits while the previous router holds it");
        drop(first);
        let second = waiting.await.map_err(std::io::Error::other)?.expect("bound once freed");
        assert_eq!(second.local_addr()?, addr);
        let held = super::bind_exclusive("127.0.0.1:0".parse().map_err(std::io::Error::other)?)?;
        let gave_up = super::bind_health_when_free(held.local_addr()?, Duration::from_millis(300)).await;
        assert!(gave_up.is_none(), "gives up when the port stays taken");
        Ok(())
    }

    /// A replacement binds next to the running router, and keeps accepting once the old one closes.
    #[tokio::test]
    async fn a_second_router_binds_next_to_the_first() -> std::io::Result<()> {
        let first = super::bind("127.0.0.1:0".parse().map_err(std::io::Error::other)?)?;
        let addr = first.local_addr()?;
        let second = super::bind(addr)?;
        drop(first);
        let mut client = tokio::net::TcpStream::connect(addr).await?;
        let (mut served, _) = second.accept().await?;
        client.write_all(b"x").await?;
        let mut byte = [0u8; 1];
        served.read_exact(&mut byte).await?;
        assert_eq!(&byte, b"x");
        Ok(())
    }
}
