//! A fake control plane: the agent listener's `/agent/v1/http-router/*`
//! routes with the contract's long-poll rules, over mTLS. Only `http-router`
//! service certificates are accepted.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::httpsrv::{self, Req, empty_response, json_response};
use crate::pki::TestPki;
use crate::routes::RoutesSpec;

struct State {
    routes: Mutex<RoutesSpec>,
    /// Served instead of the snapshot when set (for malformed bodies).
    raw_body: Mutex<Option<String>>,
    generation: watch::Sender<u64>,
    reports: Mutex<Vec<Value>>,
    route_requests: AtomicUsize,
    down: AtomicBool,
    /// Reports are answered `503 overloaded` (and not recorded).
    reports_refused: AtomicBool,
    refused_reports: AtomicUsize,
    /// How long a report waits for its answer.
    report_delay: Mutex<Duration>,
    client_uris: Mutex<Vec<String>>,
}

pub struct FakeCp {
    pub addr: SocketAddr,
    state: Arc<State>,
    task: JoinHandle<()>,
}

impl Drop for FakeCp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeCp {
    pub async fn start(pki: &TestPki) -> Self {
        let (generation, _) = watch::channel(1u64);
        let state = Arc::new(State {
            routes: Mutex::new(RoutesSpec::default()),
            raw_body: Mutex::new(None),
            generation,
            reports: Mutex::new(Vec::new()),
            route_requests: AtomicUsize::new(0),
            down: AtomicBool::new(false),
            reports_refused: AtomicBool::new(false),
            refused_reports: AtomicUsize::new(0),
            report_delay: Mutex::new(Duration::ZERO),
            client_uris: Mutex::new(Vec::new()),
        });
        let st = state.clone();
        let handler: httpsrv::Handler = Arc::new(move |req: Req| {
            let st = st.clone();
            Box::pin(async move { handle(st, req).await })
        });
        let (addr, task) = httpsrv::serve(httpsrv::server_config(pki, &pki.agent_listener()), handler).await;
        Self { addr, state, task }
    }

    pub fn url(&self) -> String {
        format!("https://{}", self.addr)
    }

    pub fn generation(&self) -> u64 {
        *self.state.generation.borrow()
    }

    /// Changes the routes and publishes a new generation.
    pub fn update(&self, f: impl FnOnce(&mut RoutesSpec)) -> u64 {
        f(&mut self.state.routes.lock().unwrap());
        self.bump()
    }

    fn bump(&self) -> u64 {
        let mut next = 0;
        self.state.generation.send_modify(|g| {
            *g += 1;
            next = *g;
        });
        next
    }

    /// Serves `body` verbatim for the routes (a new generation is
    /// announced so routers fetch it); `None` returns to the snapshot.
    pub fn set_raw_body(&self, body: Option<String>) -> u64 {
        *self.state.raw_body.lock().unwrap() = body;
        self.bump()
    }

    /// While down, every request answers `503`.
    pub fn set_down(&self, down: bool) {
        self.state.down.store(down, Ordering::SeqCst);
    }

    /// While set, reports are answered `503 overloaded` with `Retry-After`
    /// and not recorded (the analytics queue is full); routes still work.
    pub fn set_reports_refused(&self, refused: bool) {
        self.state.reports_refused.store(refused, Ordering::SeqCst);
    }

    /// Reports answered `503` so far.
    pub fn refused_reports(&self) -> usize {
        self.state.refused_reports.load(Ordering::SeqCst)
    }

    pub fn reports(&self) -> Vec<Value> {
        self.state.reports.lock().unwrap().clone()
    }

    /// The reports since the last call, without keeping them.
    pub fn take_reports(&self) -> Vec<Value> {
        std::mem::take(&mut *self.state.reports.lock().unwrap())
    }

    /// Reports are answered only after `delay`.
    pub fn set_report_delay(&self, delay: Duration) {
        *self.state.report_delay.lock().unwrap() = delay;
    }

    pub fn clear_reports(&self) {
        self.state.reports.lock().unwrap().clear();
    }

    pub fn route_requests(&self) -> usize {
        self.state.route_requests.load(Ordering::SeqCst)
    }

    /// SAN URIs of every client certificate seen.
    pub fn client_uris(&self) -> Vec<String> {
        self.state.client_uris.lock().unwrap().clone()
    }

    pub fn snapshot(&self) -> Value {
        snapshot(&self.state)
    }
}

fn snapshot(st: &State) -> Value {
    st.routes.lock().unwrap().to_json(*st.generation.borrow())
}

async fn handle(st: Arc<State>, req: Req) -> http::Response<http_body_util::Full<bytes::Bytes>> {
    {
        let mut uris = st.client_uris.lock().unwrap();
        for u in &req.client_uris {
            if !uris.contains(u) {
                uris.push(u.clone());
            }
        }
    }
    // `fleet-protocol.md`: `http-router` certificates are accepted only on
    // `/agent/v1/http-router/*` (and nothing else is accepted there).
    if !req.client_uris.iter().any(|u| u.starts_with("urn:oxarium:service:http-router:")) {
        return json_response(403, &json!({ "code": "forbidden" }));
    }
    if st.down.load(Ordering::SeqCst) {
        return json_response(503, &json!({ "code": "unavailable" }));
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/agent/v1/http-router/routes") => {
            st.route_requests.fetch_add(1, Ordering::SeqCst);
            let since: u64 = req.query_param("since").and_then(|v| v.parse().ok()).unwrap_or(0);
            let wait: u64 = req.query_param("wait").and_then(|v| v.parse().ok()).unwrap_or(55).min(60);
            let mut rx = st.generation.subscribe();
            let ready = rx.borrow_and_update().gt(&since);
            if !ready {
                let changed = tokio::time::timeout(Duration::from_secs(wait), rx.wait_for(|g| *g > since)).await;
                if !matches!(changed, Ok(Ok(_))) {
                    return empty_response(204);
                }
            }
            if st.down.load(Ordering::SeqCst) {
                return json_response(503, &json!({ "code": "unavailable" }));
            }
            if let Some(raw) = st.raw_body.lock().unwrap().clone() {
                return http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(http_body_util::Full::new(bytes::Bytes::from(raw)))
                    .unwrap();
            }
            json_response(200, &snapshot(&st))
        }
        ("POST", "/agent/v1/http-router/report") if st.reports_refused.load(Ordering::SeqCst) => {
            st.refused_reports.fetch_add(1, Ordering::SeqCst);
            let mut response = json_response(503, &json!({ "code": "overloaded" }));
            response.headers_mut().insert("retry-after", http::HeaderValue::from_static("10"));
            response
        }
        ("POST", "/agent/v1/http-router/report") => match serde_json::from_slice::<Value>(&req.body) {
            Ok(v) => {
                let delay = *st.report_delay.lock().unwrap();
                tokio::time::sleep(delay).await;
                st.reports.lock().unwrap().push(v);
                empty_response(204)
            }
            Err(_) => json_response(400, &json!({ "code": "invalid_body" })),
        },
        _ => json_response(404, &json!({ "code": "not_found" })),
    }
}
