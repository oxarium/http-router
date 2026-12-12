//! Waking a sleeping app instance through its node's agent:
//! `POST https://<overlay_address>:8491/node/v1/instances/{id}/wake`
//! (mTLS: the router's service certificate; the server must present the
//! node certificate `urn:oxarium:node:<node_id>` from the fleet CA).
//!
//! Concurrent wakes of one instance coalesce into one request: the first
//! caller starts it in a detached task (so it completes even if that client
//! goes away) and every caller waits for the same outcome.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use http::Method;
use rustls::pki_types::{IpAddr as PkiIpAddr, ServerName};
use serde::Deserialize;
use tokio::sync::watch;

use crate::https::{self, Target};
use crate::identity::IdentityStore;
use crate::routes::Upstream;

/// The agent answers within 10 s; allow for the network.
const WAKE_REQUEST_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeOutcome {
    /// Running; connect here. `woke` is false when it was already running.
    Ready { addr: SocketAddr, woke: bool },
    /// `404 instance_not_found` or `409 instance_not_wakeable`: the routes
    /// are stale; wait for new ones.
    NotWakeable,
    /// `503 wake_timeout`, network or TLS failure: may be retried.
    Failed(String),
}

#[derive(Deserialize)]
struct WakeResponse {
    address: String,
    port: u16,
    #[serde(default)]
    woke: bool,
}

pub struct Waker {
    identity: Arc<IdentityStore>,
    inflight: Mutex<HashMap<Box<str>, watch::Receiver<Option<WakeOutcome>>>>,
}

impl Waker {
    pub fn new(identity: Arc<IdentityStore>) -> Self {
        Self { identity, inflight: Mutex::new(HashMap::new()) }
    }

    /// Wakes `upstream`, joining a wake of the same instance already in
    /// flight. Returns the outcome and whether this call started the wake.
    pub async fn wake(self: &Arc<Self>, upstream: &Upstream) -> (WakeOutcome, bool) {
        let (mut rx, leader) = {
            let mut map = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
            match map.get(&upstream.instance_id) {
                Some(rx) => (rx.clone(), false),
                None => {
                    let (tx, rx) = watch::channel(None);
                    map.insert(upstream.instance_id.clone(), rx.clone());
                    let this = self.clone();
                    let upstream = upstream.clone();
                    tokio::spawn(async move {
                        let outcome = this.call(&upstream).await;
                        this.inflight.lock().unwrap_or_else(PoisonError::into_inner).remove(&upstream.instance_id);
                        let _ = tx.send(Some(outcome));
                    });
                    (rx, true)
                }
            }
        };
        let outcome = match rx.wait_for(Option::is_some).await {
            Ok(v) => v.clone().unwrap_or(WakeOutcome::Failed("wake task ended".to_owned())),
            Err(_) => WakeOutcome::Failed("wake task ended".to_owned()),
        };
        (outcome, leader)
    }

    async fn call(&self, upstream: &Upstream) -> WakeOutcome {
        let instance_id = &*upstream.instance_id;
        let Some(target) = upstream.wake.as_ref() else {
            return WakeOutcome::Failed("no wake_url in the routes".to_owned());
        };
        let _ = self.identity.refresh();
        let Some(identity) = self.identity.current() else {
            return WakeOutcome::Failed("no service identity".to_owned());
        };
        let config = match identity.wake_client(&upstream.node_id) {
            Ok(c) => c,
            Err(e) => return WakeOutcome::Failed(e.to_string()),
        };
        let addr = SocketAddr::new(target.host, target.port);
        let authority = addr.to_string();
        let server_name = ServerName::IpAddress(PkiIpAddr::from(target.host));
        let started = std::time::Instant::now();
        let resp = https::request(
            config,
            Target { addr, server_name, authority: &authority },
            Method::POST,
            &target.path,
            Some(b"{}".to_vec()),
            64 * 1024,
            WAKE_REQUEST_TIMEOUT,
        )
        .await;
        let outcome = match resp {
            Err(e) => WakeOutcome::Failed(e.to_string()),
            Ok(r) if r.status == 200 => match serde_json::from_slice::<WakeResponse>(&r.body) {
                Ok(w) => match w.address.parse() {
                    Ok(ip) if w.port != 0 => WakeOutcome::Ready { addr: SocketAddr::new(ip, w.port), woke: w.woke },
                    _ => WakeOutcome::Failed("invalid address in the wake response".to_owned()),
                },
                Err(_) => WakeOutcome::Failed("invalid wake response".to_owned()),
            },
            Ok(r) if r.status == 404 || r.status == 409 => WakeOutcome::NotWakeable,
            Ok(r) => WakeOutcome::Failed(format!("wake answered HTTP {}", r.status)),
        };
        match &outcome {
            WakeOutcome::Ready { woke, .. } => {
                tracing::info!(instance_id, woke, elapsed_ms = started.elapsed().as_millis() as u64, "wake succeeded")
            }
            WakeOutcome::NotWakeable => tracing::info!(instance_id, "instance is not wakeable"),
            WakeOutcome::Failed(e) => tracing::warn!(instance_id, error = %e, "wake failed"),
        }
        outcome
    }
}
