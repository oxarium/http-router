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

/// Report bodies for `entries`: `{"router_version", "services": [...]}`,
/// each at most `max_body` bytes (one entry alone may exceed it; the
/// contract's caps keep a real one far below 4 MiB). Each body comes with
/// how many entries it carries, in order. No entries: one report with no
/// services.
pub fn report_bodies(entries: &[Collected], version: &str, max_body: usize) -> Vec<(Vec<u8>, usize)> {
    let head = format!(r#"{{"router_version":{},"services":["#, serde_json::Value::from(version));
    let tail = b"]}";
    let mut bodies = Vec::new();
    let mut body = head.clone().into_bytes();
    let mut count = 0;
    for entry in entries {
        let Ok(json) = serde_json::to_vec(&entry.report) else { continue };
        let separator = usize::from(count > 0);
        if count > 0 && body.len() + separator + json.len() + tail.len() > max_body {
            body.extend_from_slice(tail);
            bodies.push((std::mem::replace(&mut body, head.clone().into_bytes()), count));
            count = 0;
        }
        if count > 0 {
            body.push(b',');
        }
        body.extend_from_slice(&json);
        count += 1;
    }
    if count > 0 || bodies.is_empty() {
        body.extend_from_slice(tail);
        bodies.push((body, count));
    }
    bodies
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
        let snapshot = router.routes.snapshot();
        let entries = router.services.collect(|id| snapshot.services.contains_key(id));
        drop(snapshot);
        let bodies = report_bodies(&entries, env!("CARGO_PKG_VERSION"), MAX_REPORT_BODY);
        let mut entries = entries.into_iter();
        let mut failed = false;
        for (body, count) in bodies {
            let sent: Vec<Collected> = entries.by_ref().take(count).collect();
            if failed {
                sent.into_iter().for_each(Collected::restore);
                continue;
            }
            let result = send(
                &router,
                Method::POST,
                "/agent/v1/http-router/report",
                Some(body),
                64 * 1024,
                Duration::from_secs(10),
            )
            .await;
            if !matches!(&result, Ok(r) if (200..300).contains(&r.status)) {
                match result {
                    Ok(r) => tracing::warn!(status = r.status, "stats report refused; sending it with the next one"),
                    Err(e) => tracing::debug!(error = %e, "stats report failed"),
                }
                // Count them in the next report instead, and keep the rest
                // of this one for it too.
                failed = true;
                sent.into_iter().for_each(Collected::restore);
            }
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
        let entries = reg.collect(|_| true);
        let bodies = report_bodies(&entries, "0.4.0", MAX_REPORT_BODY);
        assert!(bodies.len() >= 2, "12 × 2 000 events fit in {} report(s)", bodies.len());
        let mut ids = Vec::new();
        for (body, count) in &bodies {
            assert!(body.len() <= MAX_REPORT_BODY, "a report of {} bytes", body.len());
            let v: serde_json::Value = serde_json::from_slice(body).unwrap();
            assert_eq!(v["router_version"], "0.4.0");
            let services = v["services"].as_array().unwrap();
            assert_eq!(services.len(), *count);
            for s in services {
                assert_eq!(s["analytics"].as_array().unwrap().len(), 2000);
                ids.push(s["id"].as_str().unwrap().to_owned());
            }
        }
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 12);
    }

    #[test]
    fn a_report_without_services_is_still_sent() {
        let bodies = report_bodies(&[], "0.4.0", MAX_REPORT_BODY);
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0].1, 0);
        let v: serde_json::Value = serde_json::from_slice(&bodies[0].0).unwrap();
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
