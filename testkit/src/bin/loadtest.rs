//! Measures the router as shipped: idle memory, and the latency it adds to
//! a request compared with asking the upstream directly.
//!
//! ```text
//! loadtest --router-bin <path> [--requests 20000] [--connections 8] [--warmup 2000]
//!          [--extra-hosts 0]
//! ```
//!
//! Starts a fake control plane, an upstream and the given router binary on
//! loopback ports, then runs closed-loop keep-alive clients (one request at
//! a time per connection) against
//!
//! * the upstream directly (plain HTTP/1.1),
//! * the router's `internal` listener (plain HTTP/1.1 on both sides),
//! * the router's `https` listener over HTTP/1.1 and over HTTP/2.
//!
//! `--extra-hosts N` adds N more services (one sleeping instance and one
//! hostname each) to the routes, to see what a populated snapshot costs;
//! every fourth host also mounts the previous service at `/api`.
//!
//! The bench host mounts a second service (same upstream) at `/api`, so a
//! run over HTTP/1.1 to `/api/bench` measures a path route against the
//! plain host route to `/bench`.
//!
//! "Added" is the difference of the medians. The router's resident memory is
//! read from `/proc/<pid>/status` before any request (idle) and after the
//! runs.

use std::net::SocketAddr;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::Method;
use oxarium_http_router_testkit::client::{self, H1, H2, TlsOptions};
use oxarium_http_router_testkit::fakecp::FakeCp;
use oxarium_http_router_testkit::pki::TestPki;
use oxarium_http_router_testkit::routes::{CertSpec, ServiceSpec, UpstreamSpec};
use oxarium_http_router_testkit::upstream::{self, Upstream, handler};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HOST: &str = "bench.apps.oxarium.test";

struct Args {
    router_bin: String,
    requests: usize,
    connections: usize,
    warmup: usize,
    extra_hosts: usize,
}

fn args() -> Args {
    let mut out = Args { router_bin: String::new(), requests: 20_000, connections: 8, warmup: 2_000, extra_hosts: 0 };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let value = it.next().unwrap_or_else(|| panic!("{flag} needs a value"));
        match flag.as_str() {
            "--router-bin" => out.router_bin = value,
            "--requests" => out.requests = value.parse().expect("--requests"),
            "--connections" => out.connections = value.parse().expect("--connections"),
            "--warmup" => out.warmup = value.parse().expect("--warmup"),
            "--extra-hosts" => out.extra_hosts = value.parse().expect("--extra-hosts"),
            other => panic!("unknown argument {other}"),
        }
    }
    assert!(!out.router_bin.is_empty(), "--router-bin <path> is required");
    out
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn health(addr: SocketAddr) -> Option<serde_json::Value> {
    let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
    s.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n").await.ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).await.ok()?;
    serde_json::from_str(out.split("\r\n\r\n").nth(1)?).ok()
}

/// `VmRSS` and `VmHWM` of a process, in KiB.
fn memory(pid: u32) -> (u64, u64) {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    (field("VmRSS:"), field("VmHWM:"))
}

#[derive(Clone)]
enum Target {
    Plain { addr: SocketAddr, host: &'static str },
    Tls { addr: SocketAddr, options: TlsOptions, path: &'static str },
    H2 { addr: SocketAddr, options: TlsOptions },
}

enum Conn {
    H1(H1, &'static str, &'static str),
    H2(H2),
}

impl Conn {
    async fn open(target: &Target) -> Self {
        match target {
            Target::Plain { addr, host } => Self::H1(H1::plain(*addr, None).await.expect("connect"), host, "/bench"),
            Target::Tls { addr, options, path } => {
                Self::H1(H1::tls(*addr, HOST, options).await.expect("TLS"), HOST, path)
            }
            Target::H2 { addr, options } => Self::H2(H2::tls(*addr, HOST, options).await.expect("HTTP/2")),
        }
    }

    async fn get(&mut self) -> u16 {
        match self {
            Self::H1(conn, host, path) => {
                let request = client::request(Method::GET, host, path).body(client::no_body()).unwrap();
                conn.send(request).await.expect("request").status
            }
            Self::H2(conn) => conn.get(HOST, "/bench").await.expect("request").status,
        }
    }
}

struct Run {
    p50: f64,
    p95: f64,
    p99: f64,
    rps: f64,
}

/// `connections` closed-loop clients; latencies in microseconds.
async fn run(target: &Target, args: &Args) -> Run {
    let per_conn = args.requests / args.connections;
    let warmup = args.warmup / args.connections;
    let mut tasks = Vec::new();
    let started = Arc::new(tokio::sync::Barrier::new(args.connections));
    for _ in 0..args.connections {
        let (target, started) = (target.clone(), started.clone());
        tasks.push(tokio::spawn(async move {
            let mut conn = Conn::open(&target).await;
            for _ in 0..warmup {
                assert_eq!(conn.get().await, 200);
            }
            started.wait().await;
            let begin = Instant::now();
            let mut samples = Vec::with_capacity(per_conn);
            for _ in 0..per_conn {
                let t = Instant::now();
                let status = conn.get().await;
                samples.push(t.elapsed().as_nanos() as u64);
                assert_eq!(status, 200);
            }
            (samples, begin.elapsed())
        }));
    }
    let mut all = Vec::new();
    let mut longest = Duration::ZERO;
    for task in tasks {
        let (samples, elapsed) = task.await.unwrap();
        all.extend(samples);
        longest = longest.max(elapsed);
    }
    all.sort_unstable();
    let at = |q: f64| all[((all.len() as f64 * q) as usize).min(all.len() - 1)] as f64 / 1000.0;
    Run { p50: at(0.50), p95: at(0.95), p99: at(0.99), rps: all.len() as f64 / longest.as_secs_f64() }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let args = args();
    oxarium_http_router_testkit::init_crypto();
    let fleet = TestPki::new();
    let sites = TestPki::with_name("Oxarium Bench Public CA");
    let cp = FakeCp::start(&fleet).await;
    // A small JSON answer, as an API endpoint would give.
    let app = Upstream::start(handler(|_| async { upstream::text(200, &"x".repeat(1024)) })).await;
    let wildcard = sites.site(&["*.apps.oxarium.test"]);
    cp.update(|r| {
        r.certificate(CertSpec::new("wild", &["*.apps.oxarium.test"], &wildcard));
        r.service(ServiceSpec::new("bench", "env-a", "bench").upstream(UpstreamSpec::running("bench-1", app.addr)));
        r.service(
            ServiceSpec::new("bench-api", "env-a", "bench-api").upstream(UpstreamSpec::running("api-1", app.addr)),
        );
        r.host(HOST, "bench", Some("wild"));
        r.path(HOST, "/api", "bench-api");
        r.environment("env-a", &["127.0.0.1"]);
        for i in 0..args.extra_hosts {
            let (id, instance) = (format!("svc-{i}"), format!("inst-{i}"));
            let address = SocketAddr::from(([10, 96, (i / 250) as u8, (i % 250) as u8 + 1], 8080));
            let wake_url = format!("https://10.90.0.7:8491/node/v1/instances/{instance}/wake");
            let upstream = UpstreamSpec::sleeping(&instance, "node-bench", address, wake_url);
            r.service(ServiceSpec::new(&id, &format!("env-{}", i / 3), &format!("web{i}")).upstream(upstream));
            let hostname = format!("web{i}-p4k9x2m7qa.apps.oxarium.test");
            r.host(&hostname, &id, Some("wild"));
            if i % 4 == 3 {
                r.path(&hostname, "/api", &format!("svc-{}", i - 1));
            }
            r.environment(&format!("env-{}", i / 3), &[&address.ip().to_string()]);
        }
    });

    let dir = std::env::temp_dir().join(format!("oxarium-http-router-loadtest-{}", std::process::id()));
    fleet.write_identity(&dir, &fleet.service("http-router-bench"));
    let addr = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
    let (https, http, internal, health_addr) =
        (addr(free_port()), addr(free_port()), addr(free_port()), addr(free_port()));
    let mut router = tokio::process::Command::new(&args.router_bin)
        .arg("serve")
        .env_clear()
        .env("OXARIUM_NODE_ID", "node-bench")
        .env("OXARIUM_INSTANCE_ID", "http-router-bench")
        .env("OXARIUM_CONTROL_PLANE_URL", cp.url())
        .env("OXARIUM_IDENTITY_DIR", &dir)
        .env("OXARIUM_HTTP_ROUTER_HTTPS_LISTEN", https.to_string())
        .env("OXARIUM_HTTP_ROUTER_HTTP_LISTEN", http.to_string())
        .env("OXARIUM_HTTP_ROUTER_INTERNAL_LISTEN", internal.to_string())
        .env("OXARIUM_HTTP_ROUTER_HEALTH_LISTEN", health_addr.to_string())
        .env("OXARIUM_HTTP_ROUTER_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("start the router binary");
    let pid = router.id().expect("router pid");

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if health(health_addr).await.is_some_and(|h| h["routes_loaded"] == true) {
            break;
        }
        assert!(Instant::now() < deadline, "the router did not load its routes");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Idle: routes, certificate and listeners loaded, no client yet. Wait
    // for one report interval so every background task has run.
    tokio::time::sleep(Duration::from_secs(12)).await;
    let (idle_rss, idle_hwm) = memory(pid);
    println!("router: {} ({} hosts in the routes)", args.router_bin, args.extra_hosts + 1);
    println!("idle RSS: {:.2} MiB (peak {:.2} MiB)", idle_rss as f64 / 1024.0, idle_hwm as f64 / 1024.0);

    let tls = TlsOptions::new(sites.roots());
    let targets = [
        ("direct to the upstream (plain HTTP/1.1)", Target::Plain { addr: app.addr, host: "bench.internal" }),
        ("via internal listener (plain HTTP/1.1)", Target::Plain { addr: internal, host: "bench.internal" }),
        ("via https listener (HTTP/1.1)", Target::Tls { addr: https, options: tls.clone(), path: "/bench" }),
        (
            "via https listener (HTTP/1.1), path route",
            Target::Tls { addr: https, options: tls.clone(), path: "/api/bench" },
        ),
        ("via https listener (HTTP/2)", Target::H2 { addr: https, options: tls.clone().h2() }),
    ];
    println!(
        "{} requests per run after {} warm-up, {} keep-alive connections, 1 KiB response",
        args.requests, args.warmup, args.connections
    );
    println!("{:<42} {:>9} {:>9} {:>9} {:>10} {:>12}", "", "p50 µs", "p95 µs", "p99 µs", "req/s", "added p50 µs");
    let mut direct = 0.0;
    for (i, (name, target)) in targets.iter().enumerate() {
        let r = run(target, &args).await;
        if i == 0 {
            direct = r.p50;
        }
        let added = if i == 0 { "-".to_owned() } else { format!("{:.0}", r.p50 - direct) };
        println!("{name:<42} {:>9.0} {:>9.0} {:>9.0} {:>10.0} {added:>12}", r.p50, r.p95, r.p99, r.rps);
    }

    let (rss, hwm) = memory(pid);
    println!("RSS after the runs: {:.2} MiB (peak {:.2} MiB)", rss as f64 / 1024.0, hwm as f64 / 1024.0);
    // After the clients are gone and the upstream connections have idled out.
    tokio::time::sleep(Duration::from_secs(35)).await;
    let (rss, _) = memory(pid);
    println!("RSS 35 s later: {:.2} MiB", rss as f64 / 1024.0);

    let _ = router.kill().await;
    let _ = std::fs::remove_dir_all(&dir);
}
