//! Shared fixtures: a fake control plane, the test CAs and a router started
//! in this process on random loopback ports. Every test builds its own
//! [`Stack`], so tests run in parallel.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use oxarium_http_router::config::Config;
use oxarium_http_router::router::Router;
use oxarium_http_router_testkit::client::{self, H1, H2, TlsOptions};
use oxarium_http_router_testkit::fakecp::FakeCp;
use oxarium_http_router_testkit::pki::{Leaf, TestPki};
use oxarium_http_router_testkit::routes::{CertSpec, RoutesSpec, ServiceSpec, UpstreamSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

pub const APPS_DOMAIN: &str = "apps.oxarium.test";

/// Every log line of every router in this test binary, at TRACE level.
static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

#[derive(Clone, Copy)]
struct Capture;

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOGS.lock().unwrap().extend_from_slice(buf);
        if std::env::var_os("OXARIUM_TEST_LOG").is_some() {
            eprint!("{}", String::from_utf8_lossy(buf));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;

    fn make_writer(&'a self) -> Self::Writer {
        *self
    }
}

fn init() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        oxarium_http_router_testkit::init_crypto();
        tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).with_ansi(false).with_writer(Capture).init();
    });
}

/// Everything logged so far.
pub fn logs() -> String {
    String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned()
}

/// What this process holds that is not the logs captured above: HTTP/2 alone
/// writes a few lines per frame at TRACE, 100 MiB for a large download.
pub fn rss_without_logs() -> u64 {
    let logged = LOGS.lock().unwrap().len() as u64;
    oxarium_http_router_testkit::rss_bytes().saturating_sub(logged)
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

pub struct Stack {
    /// The fleet CA (service, node and agent-listener certificates).
    pub fleet: TestPki,
    /// The public CA that signs the certificates of app hostnames.
    pub sites: TestPki,
    pub cp: FakeCp,
    pub router: Arc<Router>,
    pub https: SocketAddr,
    pub http: SocketAddr,
    pub internal: SocketAddr,
    pub health: SocketAddr,
    pub instance_id: String,
    /// The wildcard certificate of [`APPS_DOMAIN`] (id `wild`).
    pub wildcard: Leaf,
    dir: PathBuf,
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.router.begin_shutdown();
        self.router.mark_stopped();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Stack {
    /// A router with the wildcard certificate of [`APPS_DOMAIN`] and no
    /// hosts yet.
    pub async fn start(overrides: &[(&str, &str)]) -> Self {
        Self::start_with(overrides, |_| {}).await
    }

    /// As [`Stack::start`], with routes prepared before the router's first
    /// poll.
    pub async fn start_with(overrides: &[(&str, &str)], routes: impl FnOnce(&mut RoutesSpec)) -> Self {
        let stack = Self::launch(overrides, routes, false, "http-router").await;
        stack.sync().await;
        stack
    }

    /// Starts a router without waiting for its first snapshot. `cp_down`
    /// starts it during a control-plane outage; `identity` is the identity
    /// in its service certificate.
    pub async fn launch(
        overrides: &[(&str, &str)],
        routes: impl FnOnce(&mut RoutesSpec),
        cp_down: bool,
        identity: &str,
    ) -> Self {
        init();
        let fleet = TestPki::new();
        let sites = TestPki::with_name("Oxarium Test Public CA");
        let cp = FakeCp::start(&fleet).await;
        cp.set_down(cp_down);
        let wildcard = sites.site(&[&format!("*.{APPS_DOMAIN}")]);
        cp.update(|r| {
            r.certificate(CertSpec::new("wild", &[&format!("*.{APPS_DOMAIN}")], &wildcard));
            routes(r);
        });
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let instance_id = format!("http-router-{n}");
        let dir = std::env::temp_dir().join(format!("oxarium-http-router-it-{}-{n}", std::process::id()));
        fleet.write_identity(&dir, &fleet.other_service(identity, &instance_id));
        let (router, addrs) = start_router(&cp.url(), &instance_id, &dir, overrides).await;
        Self {
            fleet,
            sites,
            cp,
            router,
            https: addrs[0],
            http: addrs[1],
            internal: addrs[2],
            health: addrs[3],
            instance_id,
            wildcard,
            dir,
        }
    }

    /// Another router on this one's ports, started beside it as a node does to replace it.
    pub async fn beside(&self, overrides: &[(&str, &str)]) -> Arc<Router> {
        let [https, http, internal] = [self.https, self.http, self.internal].map(|addr| addr.to_string());
        let mut all = overrides.to_vec();
        all.extend([
            ("OXARIUM_HTTP_ROUTER_HTTPS_LISTEN", https.as_str()),
            ("OXARIUM_HTTP_ROUTER_HTTP_LISTEN", http.as_str()),
            ("OXARIUM_HTTP_ROUTER_INTERNAL_LISTEN", internal.as_str()),
        ]);
        start_router(&self.cp.url(), &self.instance_id, &self.dir, &all).await.0
    }

    /// Waits until the router serves the control plane's current
    /// generation.
    pub async fn sync(&self) {
        let generation = self.cp.generation();
        let router = self.router.clone();
        eventually("the router to load the routes", Duration::from_secs(20), || {
            let router = router.clone();
            async move { router.routes.has_snapshot() && router.routes.snapshot().generation >= generation }
        })
        .await;
    }

    /// Changes the routes and waits until the router serves them.
    pub async fn update(&self, f: impl FnOnce(&mut RoutesSpec)) {
        self.cp.update(f);
        self.sync().await;
    }

    /// Routes `<label>.apps.oxarium.test` to a new service `label` of
    /// environment `env-a` with one running upstream.
    pub async fn app(&self, label: &str, upstream: SocketAddr) -> String {
        let host = app_host(label);
        self.update(|r| {
            r.service(
                ServiceSpec::new(label, "env-a", label)
                    .upstream(UpstreamSpec::running(&format!("{label}-1"), upstream)),
            );
            r.host(&host, label, Some("wild"));
        })
        .await;
        host
    }

    /// TLS options trusting the public test CA.
    pub fn tls(&self) -> TlsOptions {
        TlsOptions::new(self.sites.roots())
    }

    /// An HTTP/1.1 connection to the `https` listener for `host`.
    pub async fn h1(&self, host: &str) -> H1 {
        H1::tls(self.https, host, &self.tls()).await.expect("TLS connection to the router")
    }

    /// An HTTP/2 connection to the `https` listener for `host`.
    pub async fn h2(&self, host: &str) -> H2 {
        H2::tls(self.https, host, &self.tls()).await.expect("HTTP/2 connection to the router")
    }

    /// An HTTP/2 connection to `host` with a `POST` open on stream 1 whose body is to be sent by
    /// hand ([`h2_frame`]), for frames that no client library sends.
    pub async fn h2_post(&self, host: &str) -> TlsStream<TcpStream> {
        let mut stream = self.h2_raw(host, &[]).await;
        let mut out = Vec::new();
        h2_request(&mut out, 1, 0, "POST", "/up", host);
        stream.write_all(&out).await.unwrap();
        stream
    }

    /// An HTTP/2 connection to `host` on which the client has said its settings and nothing else.
    pub async fn h2_raw(&self, host: &str, settings: &[(u16, u32)]) -> TlsStream<TcpStream> {
        let mut stream = client::tls_connect(self.https, host, &self.tls().h2()).await.expect("HTTP/2 connection");
        let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        let settings: Vec<u8> =
            settings.iter().flat_map(|(id, value)| [&id.to_be_bytes()[..], &value.to_be_bytes()].concat()).collect();
        h2_frame(&mut out, H2_SETTINGS, 0, 0, &settings);
        stream.write_all(&out).await.unwrap();
        stream
    }

    /// The control plane's reports that mention service `id`, oldest first.
    pub fn reports_for(&self, id: &str) -> Vec<serde_json::Value> {
        self.cp
            .reports()
            .iter()
            .flat_map(|r| r["services"].as_array().cloned().unwrap_or_default())
            .filter(|s| s["id"] == id)
            .collect()
    }
}

pub const H2_DATA: u8 = 0x0;
pub const H2_HEADERS: u8 = 0x1;
pub const H2_RST_STREAM: u8 = 0x3;
pub const H2_SETTINGS: u8 = 0x4;
pub const H2_WINDOW_UPDATE: u8 = 0x8;
pub const H2_CONTINUATION: u8 = 0x9;
pub const H2_END_STREAM: u8 = 0x1;
pub const H2_ACK: u8 = 0x1;
pub const H2_END_HEADERS: u8 = 0x4;

/// One HTTP/2 frame (RFC 9113 4.1).
pub fn h2_frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    out.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes()[1..]);
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

/// Appends the head of a request without header fields of its own to `out`.
pub fn h2_request(out: &mut Vec<u8>, stream: u32, flags: u8, method: &str, path: &str, authority: &str) {
    let mut fields = Vec::new();
    for (name, value) in [(":method", method), (":scheme", "https"), (":path", path), (":authority", authority)] {
        // HPACK: a literal field without indexing, with a new name (RFC 7541 6.2.2).
        fields.push(0);
        for text in [name, value] {
            fields.push(u8::try_from(text.len()).unwrap());
            fields.extend_from_slice(text.as_bytes());
        }
    }
    h2_frame(out, H2_HEADERS, flags | H2_END_HEADERS, stream, &fields);
}

/// Takes the first whole frame out of `seen`: its kind, flags, stream and content.
pub fn h2_take(seen: &mut Vec<u8>) -> Option<(u8, u8, u32, Vec<u8>)> {
    let head: [u8; 9] = seen.get(..9)?.try_into().ok()?;
    let end = 9 + usize::try_from(u32::from_be_bytes([0, head[0], head[1], head[2]])).ok()?;
    if seen.len() < end {
        return None;
    }
    let content = seen.drain(..end).skip(9).collect();
    Some((head[3], head[4], u32::from_be_bytes([head[5], head[6], head[7], head[8]]), content))
}

/// Reads until `count` frames of `kind` have come.
pub async fn h2_await(stream: &mut TlsStream<TcpStream>, kind: u8, count: usize) {
    let (mut seen, mut frames) = (Vec::new(), 0);
    while frames < count {
        assert!(stream.read_buf(&mut seen).await.unwrap() > 0, "the connection ended after {frames} frames");
        while let Some((k, ..)) = h2_take(&mut seen) {
            frames += usize::from(k == kind);
        }
    }
}

/// Sends an upload on stream 1 for as long as the router gives credit for it, then its end: what nobody takes out of
/// the window stays with the router. Returns how much was sent.
pub async fn h2_fill(stream: &mut TlsStream<TcpStream>) -> usize {
    // The windows of the stream and of the connection until the router says otherwise (RFC 9113 6.9.2).
    let (mut one, mut all) = (65_535i64, 65_535i64);
    let (mut seen, mut sent, data) = (Vec::new(), 0, [0u8; 16 << 10]);
    loop {
        while let Ok(n) = tokio::time::timeout(Duration::from_millis(500), stream.read_buf(&mut seen)).await {
            assert!(n.unwrap() > 0, "the connection ended after {sent} bytes");
            while let Some((kind, flags, id, content)) = h2_take(&mut seen) {
                let number = |at: usize| i64::from(u32::from_be_bytes(content[at..at + 4].try_into().unwrap()));
                match kind {
                    // SETTINGS_INITIAL_WINDOW_SIZE, which holds for what comes after the client has agreed.
                    H2_SETTINGS if flags == 0 => {
                        one += (0..content.len())
                            .step_by(6)
                            .filter(|at| content[at + 1] == 4)
                            .map(|at| number(at + 2) - 65_535)
                            .sum::<i64>();
                        let mut agreed = Vec::new();
                        h2_frame(&mut agreed, H2_SETTINGS, H2_ACK, 0, &[]);
                        stream.write_all(&agreed).await.unwrap();
                    }
                    H2_RST_STREAM => panic!("the router gave up the upload after {sent} bytes: {content:?}"),
                    H2_WINDOW_UPDATE if id == 0 => all += number(0),
                    H2_WINDOW_UPDATE => one += number(0),
                    _ => {}
                }
            }
        }
        let frames = usize::try_from(one.min(all)).unwrap() / data.len();
        let mut out = Vec::new();
        if frames == 0 {
            h2_frame(&mut out, H2_DATA, H2_END_STREAM, 1, &[]);
            stream.write_all(&out).await.unwrap();
            return sent;
        }
        for _ in 0..frames {
            h2_frame(&mut out, H2_DATA, 0, 1, &data);
        }
        stream.write_all(&out).await.unwrap();
        let bytes = frames * data.len();
        (one, all, sent) = (one - bytes as i64, all - bytes as i64, sent + bytes);
    }
}

pub fn app_host(label: &str) -> String {
    format!("{label}.{APPS_DOMAIN}")
}

async fn start_router(
    control_plane_url: &str,
    instance_id: &str,
    identity_dir: &std::path::Path,
    overrides: &[(&str, &str)],
) -> (Arc<Router>, [SocketAddr; 4]) {
    let mut env: HashMap<String, String> = HashMap::new();
    for (k, v) in [
        ("OXARIUM_NODE_ID", "node-edge"),
        ("OXARIUM_INSTANCE_ID", instance_id),
        ("OXARIUM_CONTROL_PLANE_URL", control_plane_url),
        ("OXARIUM_IDENTITY_DIR", &identity_dir.to_string_lossy()),
        ("OXARIUM_HTTP_ROUTER_HTTPS_LISTEN", "127.0.0.1:0"),
        ("OXARIUM_HTTP_ROUTER_HTTP_LISTEN", "127.0.0.1:0"),
        ("OXARIUM_HTTP_ROUTER_INTERNAL_LISTEN", "127.0.0.1:0"),
        ("OXARIUM_HTTP_ROUTER_HEALTH_LISTEN", "127.0.0.1:0"),
        ("OXARIUM_HTTP_ROUTER_REPORT_INTERVAL_MS", "300"),
        ("OXARIUM_HTTP_ROUTER_ROUTES_WAIT_S", "30"),
        ("OXARIUM_HTTP_ROUTER_SHUTDOWN_GRACE_MS", "100"),
    ] {
        env.insert(k.to_owned(), v.to_owned());
    }
    for (k, v) in overrides {
        env.insert((*k).to_owned(), (*v).to_owned());
    }
    let config = Config::from_env(&env).expect("router configuration");
    let listeners = oxarium_http_router::Listeners::bind(&config).await.expect("router listeners");
    let addrs = [
        listeners.https[0].local_addr().unwrap(),
        listeners.http[0].local_addr().unwrap(),
        listeners.internal.local_addr().unwrap(),
        listeners.health_addr().unwrap(),
    ];
    let router = oxarium_http_router::start(config, listeners).expect("router start");
    (router, addrs)
}

/// Polls `check` every 20 ms until it holds; panics after `timeout`.
pub async fn eventually<F, Fut>(what: &str, timeout: Duration, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if check().await {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
