//! The control-plane client: routes long-poll and stats reports on the
//! agent listener (`OXARIUM_CONTROL_PLANE_URL`), with mTLS using the
//! router's service certificate.
//!
//! While the control plane is unreachable the router keeps serving the
//! last snapshot and retries with exponential backoff and jitter
//! (1 s → 60 s, as agents do).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::{Method, Uri};
use rustls::pki_types::ServerName;

use crate::https::{self, HttpError, Target};
use crate::router::Router;
use crate::stats::Collected;

/// Largest routes snapshot accepted.
const MAX_SNAPSHOT: usize = 64 << 20;

/// The control plane's body limit on the report route (`fleet-protocol.md`):
/// a larger report goes out as several.
pub const MAX_REPORT_BODY: usize = 4 << 20;

#[derive(Debug)]
pub enum CpError {
    NoIdentity(String),
    Resolve(String),
    Http(HttpError),
    Status(u16),
    Body(String),
}

impl std::fmt::Display for CpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoIdentity(e) => write!(f, "service identity unavailable: {e}"),
            Self::Resolve(e) => write!(f, "cannot resolve the control plane: {e}"),
            Self::Http(e) => write!(f, "{e}"),
            Self::Status(s) => write!(f, "control plane answered HTTP {s}"),
            Self::Body(e) => write!(f, "{e}"),
        }
    }
}

/// Exponential backoff with full jitter.
#[derive(Debug)]
pub struct Backoff {
    current: Duration,
    min: Duration,
    max: Duration,
}

impl Backoff {
    pub fn new(min: Duration, max: Duration) -> Self {
        Self { current: min, min, max }
    }

    pub fn reset(&mut self) {
        self.current = self.min;
    }

    /// The next delay: half the current step plus up to half of it at
    /// random; the step then doubles up to `max`.
    pub fn next_delay(&mut self) -> Duration {
        let step = self.current.as_millis() as u64;
        let delay = Duration::from_millis(step / 2 + crate::rand::jitter_ms(step / 2));
        self.current = (self.current * 2).min(self.max);
        delay
    }
}

struct Endpoint {
    host: String,
    port: u16,
    authority: String,
    server_name: ServerName<'static>,
}

fn endpoint(url: &Uri) -> Result<Endpoint, CpError> {
    let host = url.host().ok_or_else(|| CpError::Resolve("no host".to_owned()))?;
    let bare = host.trim_start_matches('[').trim_end_matches(']').to_owned();
    let port = url.port_u16().unwrap_or(443);
    let server_name = ServerName::try_from(bare.clone()).map_err(|_| CpError::Resolve("invalid host".to_owned()))?;
    let authority = url.authority().map(|a| a.as_str().to_owned()).unwrap_or_else(|| format!("{host}:{port}"));
    Ok(Endpoint { host: bare, port, authority, server_name })
}

async fn send(
    router: &Router,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
    max_body: usize,
    timeout: Duration,
) -> Result<https::Response, CpError> {
    if let Err(e) = router.identity.refresh() {
        if router.identity.current().is_none() {
            return Err(CpError::NoIdentity(e.0));
        }
        tracing::warn!(error = %e, "cannot reload the service identity; using the loaded one");
    }
    let identity = router.identity.current().ok_or_else(|| CpError::NoIdentity("not loaded".to_owned()))?;
    let ep = endpoint(&router.config.control_plane_url)?;
    let addr: SocketAddr = match ep.host.parse::<std::net::IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, ep.port),
        Err(_) => tokio::net::lookup_host((ep.host.as_str(), ep.port))
            .await
            .map_err(|e| CpError::Resolve(e.to_string()))?
            .next()
            .ok_or_else(|| CpError::Resolve("no address".to_owned()))?,
    };
    let base = router.config.control_plane_url.path().trim_end_matches('/');
    let full = format!("{base}{path}");
    https::request(
        identity.cp_client.clone(),
        Target { addr, server_name: ep.server_name, authority: &ep.authority },
        method,
        &full,
        body,
        max_body,
        timeout,
    )
    .await
    .map_err(CpError::Http)
}

/// The longest wait between two polls while the router has no snapshot yet.
const FIRST_SNAPSHOT_RETRY: Duration = Duration::from_secs(4);

/// Long-polls the routes forever, applying each new snapshot.
pub async fn run_routes(router: Arc<Router>) {
    let mut since: u64 = 0;
    let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
    // Without a first snapshot the router serves nothing and holds new connections for it
    // (crate::listener): it looks again every few seconds, not every minute.
    let mut first = Backoff::new(Duration::from_secs(1), FIRST_SNAPSHOT_RETRY);
    let mut failing = false;
    loop {
        let wait = if router.routes.has_snapshot() { router.config.routes_wait_s } else { 0 };
        let path = format!("/agent/v1/http-router/routes?since={since}&wait={wait}");
        let timeout = Duration::from_secs(u64::from(wait) + 15);
        let result = send(&router, Method::GET, &path, None, MAX_SNAPSHOT, timeout).await;
        let outcome = match result {
            Ok(r) if r.status == 200 => {
                let parsed = crate::routes::parse_snapshot(&r.body, &router.routes.snapshot(), &router.services);
                // The body holds private keys: wipe it (best effort; it is
                // the only reference once parsed).
                if let Ok(mut body) = r.body.try_into_mut() {
                    zeroize::Zeroize::zeroize(body.as_mut());
                }
                match parsed {
                    Ok((snapshot, skipped)) => {
                        since = snapshot.generation;
                        router.apply_snapshot(snapshot, &skipped);
                        Ok(())
                    }
                    Err(e) => Err(CpError::Body(e.0)),
                }
            }
            Ok(r) if r.status == 204 => Ok(()),
            Ok(r) => Err(CpError::Status(r.status)),
            Err(e) => Err(e),
        };
        match outcome {
            Ok(()) => {
                if failing {
                    tracing::info!("control plane reachable again");
                    failing = false;
                }
                backoff.reset();
                first.reset();
            }
            Err(e) => {
                let delay = if router.routes.has_snapshot() { backoff.next_delay() } else { first.next_delay() };
                if !failing || matches!(e, CpError::Status(401 | 403)) {
                    tracing::warn!(error = %e, retry_ms = delay.as_millis() as u64, "routes poll failed; serving the last snapshot");
                } else {
                    tracing::debug!(error = %e, retry_ms = delay.as_millis() as u64, "routes poll failed");
                }
                failing = true;
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// The reports of `entries`, each `{"router_version", "services": [...]}` and at most `max_body` bytes (one entry
/// alone may exceed it; the contract's caps keep a real one far below 4 MiB). One is built when it is asked for, so
/// that only one is held at a time.
struct Reports<I> {
    entries: I,
    /// An entry that did not fit into the last report.
    left: Option<Collected>,
    head: String,
    max_body: usize,
    first: bool,
}

impl<I: Iterator<Item = Collected>> Reports<I> {
    fn new(entries: I, version: &str, max_body: usize) -> Self {
        let head = format!(r#"{{"router_version":{},"services":["#, serde_json::Value::from(version));
        Self { entries, left: None, head, max_body, first: true }
    }

    /// The next report's body and the entries in it. Without entries there is still one report, with no services.
    fn next_report(&mut self) -> Option<(Vec<u8>, Vec<Collected>)> {
        const TAIL: &[u8] = b"]}";
        let mut body = self.head.clone().into_bytes();
        let mut carried = Vec::new();
        while let Some(entry) = self.left.take().or_else(|| self.entries.next()) {
            let before = body.len();
            if !carried.is_empty() {
                body.push(b',');
            }
            if serde_json::to_writer(&mut body, &entry.report).is_err() {
                body.truncate(before);
                continue;
            }
            if !carried.is_empty() && body.len() + TAIL.len() > self.max_body {
                body.truncate(before);
                self.left = Some(entry);
                break;
            }
            carried.push(entry);
        }
        if carried.is_empty() && !self.first {
            return None;
        }
        self.first = false;
        body.extend_from_slice(TAIL);
        Some((body, carried))
    }
}

/// Posts the per-service counters and analytics events every
/// `report_interval`. What a refused or failed report carried (`503
/// overloaded` included) is put back and goes with the next one.
pub async fn run_reports(router: Arc<Router>) {
    let mut interval = tokio::time::interval(router.config.report_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    loop {
        interval.tick().await;
        let entries = router.services.collect(|id| router.routes.snapshot().services.contains_key(id));
        let mut reports = Reports::new(entries, env!("CARGO_PKG_VERSION"), MAX_REPORT_BODY);
        while let Some((body, entries)) = reports.next_report() {
            let result = send(
                &router,
                Method::POST,
                "/agent/v1/http-router/report",
                Some(body),
                64 * 1024,
                Duration::from_secs(10),
            )
            .await;
            match result {
                Ok(r) if (200..300).contains(&r.status) => continue,
                Ok(r) => tracing::warn!(status = r.status, "stats report refused; sending it with the next one"),
                Err(e) => tracing::debug!(error = %e, "stats report failed"),
            }
            // Counted in the next report instead. What this one did not come to is still where it was.
            entries.into_iter().chain(reports.left.take()).for_each(Collected::restore);
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_resets() {
        let mut b = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
        let first = b.next_delay();
        assert!(first >= Duration::from_millis(500) && first <= Duration::from_secs(1));
        for _ in 0..20 {
            assert!(b.next_delay() <= Duration::from_secs(60));
        }
        let late = b.next_delay();
        assert!(late >= Duration::from_secs(30));
        b.reset();
        assert!(b.next_delay() <= Duration::from_secs(1));
    }

    fn registry_with_events(services: usize, events: usize) -> crate::stats::ServiceRegistry {
        let reg = crate::stats::ServiceRegistry::default();
        for i in 0..services {
            let state = reg.get(&format!("svc-{i}"));
            let mut buffer = state.analytics.lock().unwrap();
            for j in 0..events {
                let e = crate::analytics::event(
                    format!(r#"{{"path":"/{}{j}"}}"#, "p".repeat(150)).as_bytes(),
                    &crate::analytics::Collect { project_id: "p".into(), excluded: Box::new([]), v2: false },
                    Some(crate::analytics::Visitor(7)),
                    1_797_165_647,
                )
                .unwrap();
                buffer.push(e).unwrap();
            }
        }
        reg
    }

    #[test]
    fn large_reports_are_split_and_every_entry_is_sent_once() {
        let reg = registry_with_events(12, 2000);
        let states: Vec<_> = (0..12).map(|i| reg.get(&format!("svc-{i}"))).collect();
        let waiting = || states.iter().filter(|s| !s.analytics.lock().unwrap().is_empty()).count();
        let mut reports = Reports::new(reg.collect(|_| true), "0.4.0", MAX_REPORT_BODY);
        let mut ids = Vec::new();
        let mut bodies = 0;
        while let Some((body, entries)) = reports.next_report() {
            bodies += 1;
            // The services after this report's still have their events, but for the one that did not fit in.
            assert_eq!(waiting(), 12 - ids.len() - entries.len() - usize::from(reports.left.is_some()));
            assert!(body.len() <= MAX_REPORT_BODY, "a report of {} bytes", body.len());
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["router_version"], "0.4.0");
            let services = v["services"].as_array().unwrap();
            assert_eq!(services.len(), entries.len());
            for s in services {
                assert_eq!(s["analytics"].as_array().unwrap().len(), 2000);
                ids.push(s["id"].as_str().unwrap().to_owned());
            }
        }
        assert!(bodies >= 2, "12 × 2 000 events fit in {bodies} report(s)");
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 12);
    }

    #[test]
    fn a_report_without_services_is_still_sent() {
        let mut reports = Reports::new(std::iter::empty(), "0.4.0", MAX_REPORT_BODY);
        let (body, entries) = reports.next_report().unwrap();
        assert!(entries.is_empty() && reports.next_report().is_none());
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v, serde_json::json!({ "router_version": "0.4.0", "services": [] }));
    }

    #[test]
    fn endpoints() {
        let ep = endpoint(&"https://oxarium-backend-1:8443".parse().unwrap()).unwrap();
        assert_eq!(ep.host, "oxarium-backend-1");
        assert_eq!(ep.port, 8443);
        assert_eq!(ep.authority, "oxarium-backend-1:8443");
        let ep = endpoint(&"https://[::1]:8443/".parse().unwrap()).unwrap();
        assert_eq!(ep.host, "::1");
    }
}
