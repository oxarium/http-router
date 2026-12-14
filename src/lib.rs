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
pub mod config;
pub mod cpclient;
pub mod headers;
pub mod https;
pub mod identity;
pub mod internal_source;
pub mod io;
pub mod listener;
pub mod pages;
pub mod pool;
pub mod proxy;
pub mod rand;
pub mod router;
pub mod routes;
pub mod stats;
pub mod tls;
pub mod wake;

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;

use crate::config::Config;
use crate::listener::Kind;
use crate::router::Router;

/// Bound listeners, so callers (and tests) know the actual addresses.
pub struct Listeners {
    pub https: Vec<TcpListener>,
    pub http: Vec<TcpListener>,
    pub internal: TcpListener,
    pub health: TcpListener,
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
        let health = bind(config.health_listen)?;
        Ok(Self { https, http, internal, health })
    }
}

fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    // A replacement on the same host binds next to the running router; the kernel spreads new
    // connections over both until the old one closes (fleet-protocol.md, host network).
    socket.set_reuseport(true)?;
    socket.bind(addr).map_err(|e| std::io::Error::new(e.kind(), format!("cannot bind {addr}: {e}")))?;
    socket.listen(4096)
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
    for listener in listeners.https {
        tokio::spawn(listener::run(router.clone(), listener, Kind::Https));
    }
    for listener in listeners.http {
        tokio::spawn(listener::run(router.clone(), listener, Kind::Http));
    }
    tokio::spawn(listener::run(router.clone(), listeners.internal, Kind::Internal));
    background(&router, listener::run_health(router.clone(), listeners.health));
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
    while router.connections.load(std::sync::atomic::Ordering::Acquire) > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    router.pool.close_all();
    router.mark_stopped();
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
