//! Attacks on the router's memory (fleet-protocol.md "The routers bound themselves"), each against
//! a fresh router in a container with its real limit, while a normal client from another address
//! must stay served:
//!
//! ```text
//! attack --image <router image> [--memory-mb 128] [--kernel-mb 0] [--seconds 30] [--scenario a,b,…]
//!        [--https-port 0] [--veth CLIENT_NS,APP_NS,LISTEN_IP,APP_IP] [--worker-threads N]
//!        [--cpus 0,1]
//! ```
//!
//! `--veth`: the speed scenarios with the client and the app each in its own network namespace
//! (veth pairs to the host, set up by the caller: MTU 1500, offloads off, `netem` on the
//! client's link), the router on the host listening on LISTEN_IP, the app on APP_IP. The client
//! and the app run as this binary again (`attack --serve-app IP`, `attack --client MODE ADDR
//! CA_FILE`) through `sudo ip netns exec … setpriv`; HTTP/1.1 and HTTP/2, 100 MB each way.
//!
//! - `cost`: what an idle TLS connection costs, HTTP/1.1 and HTTP/2;
//! - `idle`: 20 000 idle TLS connections of one address;
//! - `h2`: 100 HTTP/2 connections × 100 streams asking for large responses, never read;
//! - `upload`: 100 HTTP/2 connections × 10 uploads of 10 MiB to an app that reads 1 KiB/s;
//! - `slow-upload`: 1 000 HTTP/1.1 uploads that send a byte a second;
//! - `sse`: 300 open event streams from four addresses, all of which must stay open (one
//!   address alone gets half of the request budget: about 200 at 128 MiB);
//! - `oha`: 200 connections of one address asking as fast as they can, no `503`;
//! - `stalled`: 64 TLS connections from two addresses read 16 MiB of a large answer and stop;
//! - `stalled-budget`: as many requests as the budget allows, from four addresses, half over
//!   HTTP/1.1 and half over HTTP/2, each reads 1 MiB of a large answer and stops: what a
//!   request really holds (`REQUEST_HEAD_COST`);
//! - `events`: 200 connections from four addresses that send events of the analytics path, a
//!   byte at a time;
//! - `small-frames`: as many HTTP/2 connections as four addresses are let in, each with an upload
//!   in frames of one byte to an app that reads it, and open afterwards;
//! - `untaken`: as many HTTP/2 connections as four addresses are let in, each with a hundred small requests whose
//!   answers it does not take but for a byte: half of them the app's, half the router's own;
//! - `bursts`: as many again, each with a hundred small requests at once; it takes the answers and stays open;
//! - `websockets`: as many WebSockets as the router lets in, from four addresses: first quiet
//!   ones (what one costs), then as many to which the app sends without a pause, never read;
//! - `upload-speed`: how long one 50 MB upload over HTTP/2 takes (no attack; run it under
//!   `tc netem` for the round-trip times);
//! - `download-speed`: how long one 100 MB download over HTTP/1.1 takes, and the router's CPU
//!   time for it;
//! - `request-speed`: answers a second, latencies and the router's CPU time per answer with 10,
//!   60 and 600 clients (no attack; needs `wrk`, `h2load` and attack.apps.oxarium.test in
//!   `/etc/hosts` as 127.0.0.1), a line `speed …` for each load. `--cpus` keeps the router on
//!   its CPUs; `taskset` keeps this process and the clients on the others.
//!
//! The attacker connects from 127.0.0.1, the normal client from 127.0.0.2. The test process
//! needs about 25 000 file descriptors (`ulimit -n 65536`). The router runs with
//! `docker run --network host --memory <n>m --memory-swap <n>m`, n the router's limit plus
//! `--kernel-mb`: the kernel's socket buffers are charged to the container, and the node agent
//! gives it the top of `net.ipv4.tcp_mem` for them.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, Response};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use oxarium_http_router_testkit::client::{self, H1, H2, TlsOptions};
use oxarium_http_router_testkit::fakecp::FakeCp;
use oxarium_http_router_testkit::pki::TestPki;
use oxarium_http_router_testkit::routes::{CertSpec, ServiceSpec, UpstreamSpec};
use oxarium_http_router_testkit::upstream::{self, ChannelBody, RepeatBody, Upstream, handler};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

const HOST: &str = "attack.apps.oxarium.test";
/// A service that collects analytics.
const EVENTS_HOST: &str = "events.apps.oxarium.test";
const ATTACKER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_EVERY: Duration = Duration::from_millis(250);
const MIB: f64 = 1_048_576.0;
/// The router's `config::CONNECTION_COST`.
const CONNECTION_COST: u64 = 40 << 10;
/// What a WebSocket takes of the budget, a quarter of the limit (oxarium_http_router::relay::TUNNEL_COST).
const TUNNEL_COST: u64 = 17 << 10;
/// The router's `config::REQUEST_HEAD_COST` (the testkit does not depend on the router).
const REQUEST_HEAD_COST: u64 = 26 << 10;

struct Args {
    image: String,
    memory_mb: u64,
    kernel_mb: u64,
    seconds: u64,
    scenarios: Vec<String>,
    https_port: u16,
    veth: Option<Veth>,
    /// `--worker-threads`: the router's runtime threads (its default: one per CPU it may use).
    worker_threads: Option<String>,
    /// `--cpus`: the CPUs the router's container may use.
    cpus: Option<String>,
    /// `--router-env NAME=VALUE`, repeatable: more of the router's settings.
    router_env: Vec<(String, String)>,
    /// `--only LOAD:CLIENTS,…`: the runs of `request-speed` to make (all by default).
    only: Option<Vec<String>>,
}

/// `--veth CLIENT_NS,APP_NS,LISTEN_IP,APP_IP`.
#[derive(Clone)]
struct Veth {
    client_ns: String,
    app_ns: String,
    listen_ip: IpAddr,
    app_ip: IpAddr,
}

impl Veth {
    fn parse(v: &str) -> Self {
        let f: Vec<&str> = v.split(',').collect();
        assert_eq!(f.len(), 4, "--veth CLIENT_NS,APP_NS,LISTEN_IP,APP_IP");
        Self {
            client_ns: f[0].to_owned(),
            app_ns: f[1].to_owned(),
            listen_ip: f[2].parse().expect("LISTEN_IP"),
            app_ip: f[3].parse().expect("APP_IP"),
        }
    }

    /// This binary again, in a namespace, as the calling user.
    fn command(ns: &str, args: &[&str]) -> tokio::process::Command {
        let uid_gid = std::env::var("UID_GID").expect("UID_GID=uid:gid");
        let (uid, gid) = uid_gid.split_once(':').expect("UID_GID=uid:gid");
        let exe = std::env::current_exe().unwrap().display().to_string();
        let mut c = tokio::process::Command::new("sudo");
        c.args(["-n", "ip", "netns", "exec", ns, "setpriv", "--reuid", uid, "--regid", gid, "--clear-groups", "--"])
            .arg(exe)
            .args(args)
            .kill_on_drop(true)
            .stdin(std::process::Stdio::null());
        c
    }
}

fn args() -> Args {
    let mut out = Args {
        image: String::new(),
        memory_mb: 128,
        kernel_mb: 0,
        seconds: 30,
        scenarios: [
            "cost",
            "idle",
            "h2",
            "upload",
            "slow-upload",
            "sse",
            "oha",
            "stalled",
            "stalled-budget",
            "websockets",
            "windows",
            "beside",
            "echo",
            "events",
            "small-frames",
            "untaken",
            "bursts",
        ]
        .map(str::to_owned)
        .to_vec(),
        https_port: 0,
        veth: None,
        worker_threads: None,
        cpus: None,
        router_env: Vec::new(),
        only: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let value = it.next().unwrap_or_else(|| panic!("{flag} needs a value"));
        match flag.as_str() {
            "--image" => out.image = value,
            "--memory-mb" => out.memory_mb = value.parse().expect("--memory-mb"),
            "--kernel-mb" => out.kernel_mb = value.parse().expect("--kernel-mb"),
            "--seconds" => out.seconds = value.parse().expect("--seconds"),
            "--scenario" => out.scenarios = value.split(',').map(str::to_owned).collect(),
            "--https-port" => out.https_port = value.parse().expect("--https-port"),
            "--veth" => out.veth = Some(Veth::parse(&value)),
            "--worker-threads" => out.worker_threads = Some(value),
            "--cpus" => out.cpus = Some(value),
            "--only" => out.only = Some(value.split(',').map(str::to_owned).collect()),
            "--router-env" => {
                let (k, v) = value.split_once('=').expect("--router-env NAME=VALUE");
                out.router_env.push((k.to_owned(), v.to_owned()));
            }
            other => panic!("unknown flag {other}"),
        }
    }
    assert!(!out.image.is_empty(), "--image <router image> is required");
    out
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// The app behind the router: `/` a small answer, `/wait` the same after 2 to 5 ms (an app that
/// asks its database), `/big` 1 GiB, `/events` an event stream, `/slow` reads its body at
/// 1 KiB/s, `/sink` reads it as fast as it can.
fn app() -> upstream::Handler {
    handler(|mut req: Request<Incoming>| async move {
        let path = req.uri().path().to_owned();
        if matches!(path.as_str(), "/ws" | "/ws-quiet" | "/ws-echo") {
            return websocket(&mut req, &path);
        }
        match path.as_str() {
            "/wait" => {
                static ASKED: AtomicU64 = AtomicU64::new(0);
                tokio::time::sleep(Duration::from_millis(2 + ASKED.fetch_add(1, Ordering::Relaxed) % 4)).await;
                upstream::text(200, "ok")
            }
            "/big" => Response::new(RepeatBody::new(1 << 30).boxed()),
            "/early" => {
                // Answers and leaves the body unread for as long as its connection lives.
                let body = req.into_body();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(600)).await;
                    drop(body);
                });
                upstream::text(200, "early")
            }
            "/drip" => {
                // A byte at a time, without a pause.
                let (tx, body) = ChannelBody::new(1024);
                tokio::spawn(async move { while tx.send(Bytes::from_static(b"x")).await.is_ok() {} });
                Response::new(body.boxed())
            }
            p if p.starts_with("/head/") => {
                let kib: usize = p["/head/".len()..].parse().unwrap_or(0);
                let mut answer = Response::builder();
                for _ in 0..kib {
                    answer = answer.header("x-fill", "v".repeat(1010));
                }
                answer.body(upstream::full("ok")).unwrap()
            }
            // An app that closes after every answer (HTTP/1.0 servers, `Connection: close`).
            "/close" => Response::builder().header("connection", "close").body(upstream::full("ok")).unwrap(),
            p if p.starts_with("/bytes/") => {
                let n = p["/bytes/".len()..].parse().unwrap_or(0);
                Response::builder().header("content-length", n).body(RepeatBody::new(n).boxed()).unwrap()
            }
            "/events" => {
                let (tx, body) = ChannelBody::new(4);
                tokio::spawn(async move {
                    while tx.send(Bytes::from_static(b"data: tick\n\n")).await.is_ok() {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                });
                Response::builder().header("content-type", "text/event-stream").body(body.boxed()).unwrap()
            }
            "/echo" => {
                // Sends back what it reads while it reads it.
                let (tx, body) = ChannelBody::new(4);
                let mut incoming = req.into_body();
                tokio::spawn(async move {
                    while let Some(Ok(frame)) = incoming.frame().await {
                        if let Ok(data) = frame.into_data()
                            && tx.send(data).await.is_err()
                        {
                            return;
                        }
                    }
                });
                Response::new(body.boxed())
            }
            "/hold" => {
                // Never reads the body.
                tokio::time::sleep(Duration::from_secs(600)).await;
                upstream::text(200, "held")
            }
            "/slow" => {
                let mut body = req.into_body();
                while let Some(Ok(_)) = body.frame().await {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                upstream::text(200, "read")
            }
            "/sink" => {
                // Counted, not kept: a 100 MB upload costs the app nothing.
                let mut body = req.into_body();
                let mut n = 0usize;
                while let Some(Ok(frame)) = body.frame().await {
                    n += frame.data_ref().map_or(0, Bytes::len);
                }
                upstream::text(200, &n.to_string())
            }
            _ => upstream::text(200, "ok"),
        }
    })
}

/// Accepts a WebSocket; `flood`: sends 16 KiB frames without a pause, else nothing until the
/// peer closes.
/// `/ws` sends without a pause, `/ws-quiet` reads and says nothing, `/ws-echo` answers every
/// message with the same.
fn websocket(req: &mut Request<Incoming>, path: &str) -> Response<upstream::RespBody> {
    let key = req.headers().get("sec-websocket-key").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let on_upgrade = hyper::upgrade::on(req);
    let path = path.to_owned();
    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else { return };
        let mut stream = hyper_util::rt::TokioIo::new(upgraded);
        match path.as_str() {
            "/ws" => {
                let frame = upstream::ws_frame(&[b'w'; 16 << 10], None);
                while stream.write_all(&frame).await.is_ok() {}
            }
            "/ws-echo" => {
                while let Ok((opcode, payload)) = upstream::ws_read_frame(&mut stream).await {
                    if opcode == 0x8 || stream.write_all(&upstream::ws_frame(&payload, None)).await.is_err() {
                        break;
                    }
                }
            }
            _ => {
                let mut buf = [0u8; 256];
                while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {}
            }
        }
    });
    Response::builder()
        .status(101)
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-accept", upstream::ws_accept(&key))
        .body(upstream::empty())
        .unwrap()
}

/// A WebSocket to `path` from `from`, through the router; the stream after the handshake.
async fn ws_open(
    from: IpAddr,
    https: SocketAddr,
    tls: &TlsOptions,
    path: &str,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
    let mut s = client::tls_connect_from(Some(from), https, HOST, tls).await.map_err(|e| format!("connect: {e}"))?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nhost: {HOST}\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
         sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\norigin: https://{HOST}\r\n\r\n"
    );
    s.write_all(request.as_bytes()).await.map_err(|e| format!("write: {}", e.kind()))?;
    let head = tokio::time::timeout(Duration::from_secs(10), client::read_head(&mut s))
        .await
        .map_err(|_| "no answer".to_owned())?
        .map_err(|e| format!("read: {}", e.kind()))?;
    if !head.starts_with("HTTP/1.1 101 ") {
        return Err(format!("status {}", head.split(' ').nth(1).unwrap_or("?")));
    }
    Ok(s)
}

/// Opens up to `n` WebSockets to `path` from four addresses, 64 at a time.
async fn ws_many(
    n: usize,
    https: SocketAddr,
    tls: &TlsOptions,
    path: &'static str,
    tally: &Tally,
) -> Vec<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let mut tasks = Vec::new();
    for i in 0..n {
        let (tls, tally, sem) = (tls.clone(), tally.clone(), sem.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 0, [1, 3, 4, 5][i % 4]));
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            match ws_open(from, https, &tls, path).await {
                Ok(s) => Some(s),
                Err(e) => {
                    tally.add(e);
                    None
                }
            }
        }));
    }
    let mut open = Vec::new();
    for t in tasks {
        open.extend(t.await.ok().flatten());
    }
    open
}

/// As many quiet WebSockets as the router lets in (what one costs), then as many to which the
/// app sends without a pause, never read.
async fn websockets(router: &Router, tls: TlsOptions, end: Instant, memory_mb: u64) -> String {
    let n = ((memory_mb << 20) / 2 / CONNECTION_COST) as usize;
    let memory = || router.cgroup().and_then(|d| Memory::of(&d)).unwrap_or_default();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let before = memory();
    let quiet_tally = Tally::default();
    let quiet = ws_many(n, router.https, &tls, "/ws-quiet", &quiet_tally).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let with_quiet = memory();
    let per = |a: u64, b: u64, k: usize| b.saturating_sub(a) as f64 / 1024.0 / k.max(1) as f64;
    let quiet_line = format!(
        "{} quiet open ({}), {:.1} KiB each ({:.1} anon, {:.1} sock)",
        quiet.len(),
        quiet_tally.line(),
        per(before.current, with_quiet.current, quiet.len()),
        per(before.anon, with_quiet.anon, quiet.len()),
        per(before.sock, with_quiet.sock, quiet.len()),
    );
    drop(quiet);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let flood_tally = Tally::default();
    let flooding = ws_many(n, router.https, &tls, "/ws", &flood_tally).await;
    let opened = flooding.len();
    tokio::time::sleep(end.saturating_duration_since(Instant::now())).await;
    drop(flooding);
    format!(
        "{n} WebSockets from four addresses: {quiet_line}; {opened} sent to without a pause, never read ({})",
        flood_tally.line()
    )
}

/// One TLS record of 16 KiB but for its last byte.
async fn part_of_a_record(s: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>) -> std::io::Result<()> {
    use std::io::Write as _;
    let (tcp, session) = s.get_mut();
    let mut record = Vec::new();
    session.writer().write_all(&[0u8; 16 << 10])?;
    while session.wants_write() {
        session.write_tls(&mut record)?;
    }
    record.pop();
    AsyncWriteExt::write_all(tcp, &record).await
}

/// As many WebSockets as the budget holds, from 64 addresses. Then all in one moment send: to an app that reads and says
/// nothing (`/ws-quiet`) a TLS record but for its last byte, to one that sends without a pause and never reads (`/ws`) as
/// much as is taken. Nothing is read. `beside`: before that moment 64 other addresses open as many connections as they
/// are let in, each with a request's head that does not end.
async fn tunnels(
    router: &Router,
    tls: TlsOptions,
    end: Instant,
    memory_mb: u64,
    path: &'static str,
    beside: bool,
) -> String {
    let most = usize::try_from((memory_mb << 20) / 4 / TUNNEL_COST).unwrap_or(usize::MAX);
    let memory = || router.cgroup().and_then(|d| Memory::of(&d)).unwrap_or_default();
    let mib = |m: Memory| {
        format!("{:.1} MiB ({:.1} anon, {:.1} sock)", m.current as f64 / MIB, m.anon as f64 / MIB, m.sock as f64 / MIB)
    };
    let (tally, sem) = (Tally::default(), Arc::new(tokio::sync::Semaphore::new(64)));
    let (now, tried) = (Arc::new(tokio::sync::Semaphore::new(0)), Arc::new(AtomicU64::new(0)));
    let before = memory();
    let mut tasks = Vec::new();
    for i in 0..most {
        let (tls, tally, sem, https) = (tls.clone(), tally.clone(), sem.clone(), router.https);
        let (now, tried) = (now.clone(), tried.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 18, (i % 64) as u8 + 1));
        tasks.push(tokio::spawn(async move {
            let permit = sem.acquire_owned().await;
            let opened = ws_open(from, https, &tls, path).await;
            tried.fetch_add(1, Ordering::Relaxed);
            drop(permit);
            let mut s = match opened {
                Ok(s) => s,
                Err(e) => return tally.add(e),
            };
            tally.add("open");
            // Closed when all are there.
            let _all = now.acquire().await;
            if path == "/ws-quiet" {
                tally.add(if part_of_a_record(&mut s).await.is_ok() { "sent" } else { "closed by the router" });
            } else if path == "/ws-echo" {
                // Reads what comes back for ten seconds, so that all buffers on the way grow, then no more, and goes on
                // sending until nothing is taken.
                let (mut back, mut to) = tokio::io::split(s);
                let reading = tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 << 10];
                    let mut n = 0u64;
                    let read = async {
                        while let Ok(k @ 1..) = back.read(&mut buf).await {
                            n += k as u64;
                        }
                    };
                    let _ = tokio::time::timeout(Duration::from_secs(10), read).await;
                    (back, n)
                });
                let frame = upstream::ws_frame(&[b'e'; 16 << 10], Some([1, 2, 3, 4]));
                while Instant::now() < end
                    && matches!(tokio::time::timeout(Duration::from_secs(5), to.write_all(&frame)).await, Ok(Ok(())))
                {
                }
                let back = reading.await;
                tally.add(match &back {
                    Ok((_, n)) if *n > 1 << 20 => "sent all that is taken after more than 1 MiB came back",
                    _ => "sent all that is taken",
                });
                tokio::time::sleep(left(end)).await;
                drop((back, to));
                return;
            } else {
                let data = [0u8; 16 << 10];
                while Instant::now() < end
                    && matches!(tokio::time::timeout(Duration::from_secs(3), s.write_all(&data)).await, Ok(Ok(())))
                {
                }
                tally.add("sent all that is taken");
            }
            tokio::time::sleep(left(end)).await;
        }));
    }
    let opening = Instant::now();
    while tried.load(Ordering::Relaxed) < most as u64 && opening.elapsed() < Duration::from_secs(30) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let took = opening.elapsed().as_secs_f64();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let with_all = memory();
    let others = beside.then(|| tokio::spawn(open_heads(router.https, tls, end, memory_mb, false, false, false)));
    if beside {
        tokio::time::sleep(Duration::from_secs(8)).await;
    }
    let with_others = memory();
    now.close();
    tokio::time::sleep(left(end).saturating_sub(Duration::from_secs(1))).await;
    let at_the_end = memory();
    for t in tasks {
        let _ = t.await;
    }
    let others = match others {
        Some(t) => format!("; beside: {}", t.await.unwrap_or_default()),
        None => String::new(),
    };
    format!(
        "{most} WebSockets to {path} from 64 addresses, tried in {took:.1} s: {}; {} before, {} with them, {} with the others, {} at the end{others}",
        tally.line(),
        mib(before),
        mib(with_all),
        mib(with_others),
        mib(at_the_end),
    )
}

struct Router {
    name: String,
    https: SocketAddr,
    health: SocketAddr,
    dir: std::path::PathBuf,
}

impl Router {
    async fn start(args: &Args, cp: &FakeCp, fleet: &TestPki) -> Self {
        let dir = std::env::temp_dir().join(format!("oxarium-http-router-attack-{}", std::process::id()));
        fleet.write_identity(&dir, &fleet.service("http-router-attack"));
        let port = |p: u16| if p == 0 { free_port() } else { p };
        let addr = |p: u16| SocketAddr::from(([127, 0, 0, 1], p));
        let listen = args.veth.as_ref().map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |v| v.listen_ip);
        let (https, http, internal, health) =
            (SocketAddr::new(listen, port(args.https_port)), addr(free_port()), addr(free_port()), addr(free_port()));
        let name = format!("oxarium-httprouter-test-attack-{}", std::process::id());
        let _ = std::process::Command::new("docker").args(["rm", "-f", &name]).output();
        let uid_gid = std::env::var("UID_GID").unwrap_or_else(|_| "65532:65532".into());
        let mut env = vec![
            ("OXARIUM_NODE_ID", "node-attack".to_owned()),
            ("OXARIUM_INSTANCE_ID", "http-router-attack".to_owned()),
            ("OXARIUM_CONTROL_PLANE_URL", cp.url()),
            ("OXARIUM_IDENTITY_DIR", dir.display().to_string()),
            ("OXARIUM_HTTP_ROUTER_HTTPS_LISTEN", https.to_string()),
            ("OXARIUM_HTTP_ROUTER_HTTP_LISTEN", http.to_string()),
            ("OXARIUM_HTTP_ROUTER_INTERNAL_LISTEN", internal.to_string()),
            ("OXARIUM_HTTP_ROUTER_HEALTH_LISTEN", health.to_string()),
            ("OXARIUM_HTTP_ROUTER_MEMORY_BYTES", (args.memory_mb << 20).to_string()),
            ("OXARIUM_HTTP_ROUTER_LOG", "warn".to_owned()),
        ];
        if let Some(n) = &args.worker_threads {
            env.push(("OXARIUM_HTTP_ROUTER_WORKER_THREADS", n.clone()));
        }
        for (k, v) in &args.router_env {
            env.push((k.as_str(), v.clone()));
        }
        let container_mb = args.memory_mb + args.kernel_mb;
        let mut c = std::process::Command::new("docker");
        c.args(["run", "-d", "--name", &name, "--network", "host"])
            .args(["--memory", &format!("{container_mb}m"), "--memory-swap", &format!("{container_mb}m")])
            .args(["--ulimit", "nofile=65536:65536", "--user", &uid_gid])
            .args(["-v", &format!("{0}:{0}:ro", dir.display())]);
        if let Some(cpus) = &args.cpus {
            c.args(["--cpuset-cpus", cpus]);
        }
        for (k, v) in &env {
            c.args(["-e", &format!("{k}={v}")]);
        }
        let out = c.args([args.image.as_str(), "serve"]).output().expect("docker run");
        assert!(out.status.success(), "docker run: {}", String::from_utf8_lossy(&out.stderr));
        let router = Self { name, https, health, dir };
        let deadline = Instant::now() + Duration::from_secs(30);
        while !router.health().await.is_some_and(|h| h["routes_loaded"] == true) {
            if Instant::now() >= deadline {
                let logs = std::process::Command::new("docker").args(["logs", "--tail", "30", &router.name]).output();
                if let Ok(o) = logs {
                    eprintln!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
                }
                eprintln!("{}", router.inspect("state {{.State.Status}}, exit {{.State.ExitCode}}"));
                panic!("the router did not load its routes");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        router
    }

    async fn health(&self) -> Option<serde_json::Value> {
        let mut s = tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(self.health))
            .await
            .ok()?
            .ok()?;
        s.write_all(b"GET /healthz HTTP/1.1\r\nhost: x\r\n\r\n").await.ok()?;
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await.ok()?.ok()?;
        let text = String::from_utf8_lossy(&out);
        serde_json::from_str(text.split("\r\n\r\n").nth(1)?).ok()
    }

    fn inspect(&self, format: &str) -> String {
        let out = std::process::Command::new("docker").args(["inspect", "-f", format, &self.name]).output();
        out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned()).unwrap_or_default()
    }

    fn alive(&self) -> bool {
        self.inspect("{{.State.Running}}") == "true"
    }

    fn cgroup(&self) -> Option<String> {
        let id = self.inspect("{{.Id}}");
        [format!("/sys/fs/cgroup/system.slice/docker-{id}.scope"), format!("/sys/fs/cgroup/docker/{id}")]
            .into_iter()
            .find(|d| std::path::Path::new(d).join("memory.current").exists())
    }

    fn stop(&self) {
        let _ = std::process::Command::new("docker").args(["rm", "-f", &self.name]).output();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Clone, Copy, Default)]
struct Memory {
    current: u64,
    peak: u64,
    oom_kills: u64,
    /// `anon` and `sock` of `memory.stat`: the router's own memory and the kernel's socket
    /// buffers charged to its container.
    anon: u64,
    sock: u64,
}

impl Memory {
    fn of(dir: &str) -> Option<Self> {
        let read = |f: &str| std::fs::read_to_string(format!("{dir}/{f}")).ok();
        let number = |f: &str| read(f).and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0);
        let oom_kills = read("memory.events")?
            .lines()
            .find_map(|l| l.strip_prefix("oom_kill "))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        let stat = read("memory.stat").unwrap_or_default();
        let field = |name: &str| {
            stat.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.trim().parse().ok()).unwrap_or(0)
        };
        Some(Self {
            current: number("memory.current"),
            peak: number("memory.peak"),
            oom_kills,
            anon: field("anon"),
            sock: field("sock"),
        })
    }
}

#[derive(Default)]
struct Probes {
    ok: u64,
    failed: Vec<String>,
    latencies_ms: Vec<f64>,
    /// When each of `latencies_ms` was measured.
    at: Vec<Instant>,
}

impl Probes {
    /// The p99 of the probes within 2 s of `when`.
    fn p99_near(&self, when: Instant) -> Option<f64> {
        let mut near: Vec<f64> = self
            .at
            .iter()
            .zip(&self.latencies_ms)
            .filter(|(t, _)| {
                let (a, b) = (**t, when);
                a.max(b) - a.min(b) <= Duration::from_secs(2)
            })
            .map(|(_, l)| *l)
            .collect();
        near.sort_by(f64::total_cmp);
        (!near.is_empty()).then(|| percentile(&near, 0.99))
    }
}

/// The `mem` of the TCP line of `/proc/net/sockstat`: the machine's TCP buffers in pages, what
/// `net.ipv4.tcp_mem` bounds.
fn tcp_mem_pages() -> u64 {
    let stat = std::fs::read_to_string("/proc/net/sockstat").unwrap_or_default();
    let line = stat.lines().find(|l| l.starts_with("TCP:")).unwrap_or_default();
    let mut words = line.split_whitespace();
    while let Some(w) = words.next() {
        if w == "mem" {
            return words.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        }
    }
    0
}

/// When the router's memory was highest, and the machine's TCP memory then and at most.
#[derive(Clone, Copy, Default)]
struct Peak {
    current: u64,
    at: Option<Instant>,
    tcp_pages: u64,
    tcp_pages_most: u64,
}

/// The normal client: a new TLS connection and a `GET` every 250 ms from 127.0.0.2.
async fn probes(https: SocketAddr, tls: TlsOptions, seconds: Duration) -> Probes {
    let mut out = Probes::default();
    let end = Instant::now() + seconds;
    while Instant::now() < end {
        let t = Instant::now();
        let round = async {
            let mut c = H1::tls_from(CLIENT, https, HOST, &tls).await.map_err(|e| format!("connect: {e}"))?;
            let r = c.get(HOST, "/").await?;
            if r.status == 200 { Ok(()) } else { Err(format!("status {}", r.status)) }
        };
        match tokio::time::timeout(PROBE_TIMEOUT, round).await {
            Ok(Ok(())) => {
                out.ok += 1;
                out.latencies_ms.push(t.elapsed().as_secs_f64() * 1000.0);
                out.at.push(t);
            }
            Ok(Err(e)) => out.failed.push(format!("after {:.1} s: {e}", t.elapsed().as_secs_f64())),
            Err(_) => out.failed.push(format!("no answer within {} s", PROBE_TIMEOUT.as_secs())),
        }
        tokio::time::sleep(PROBE_EVERY).await;
    }
    out
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    sorted[((sorted.len() - 1) as f64 * q).round() as usize]
}

/// How rounds ended, by outcome.
#[derive(Clone, Default)]
struct Tally(Arc<Mutex<BTreeMap<String, u64>>>);

impl Tally {
    fn add(&self, outcome: impl Into<String>) {
        *self.0.lock().unwrap().entry(outcome.into()).or_default() += 1;
    }

    fn line(&self) -> String {
        self.0.lock().unwrap().iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", ")
    }

    fn count(&self, outcome: &str) -> u64 {
        self.0.lock().unwrap().get(outcome).copied().unwrap_or(0)
    }
}

fn left(end: Instant) -> Duration {
    end.saturating_duration_since(Instant::now()) + Duration::from_secs(10)
}

async fn idle(https: SocketAddr, tls: TlsOptions, end: Instant) -> String {
    let tally = Tally::default();
    let open = Arc::new(AtomicU64::new(0));
    let most = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for i in 0..20_000u64 {
        let (tls, tally, open, most) = (tls.clone(), tally.clone(), open.clone(), most.clone());
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_micros(i * 50)).await;
            while Instant::now() < end {
                match client::tls_connect_from(Some(ATTACKER), https, HOST, &tls).await {
                    Ok(mut s) => {
                        tally.add("connected");
                        let n = open.fetch_add(1, Ordering::Relaxed) + 1;
                        most.fetch_max(n, Ordering::Relaxed);
                        let mut buf = [0u8; 64];
                        let _ = tokio::time::timeout(left(end), s.read(&mut buf)).await;
                        open.fetch_sub(1, Ordering::Relaxed);
                    }
                    Err(_) => tally.add("refused"),
                }
                // Without a pause this is a SYN flood, which no cap of the router's can answer.
                tokio::time::sleep(Duration::from_millis(5_000 + i % 1_000)).await;
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!(
        "20 000 idle TLS connections of one address: {}, open at most {}",
        tally.line(),
        most.load(Ordering::Relaxed)
    )
}

/// HPACK: a literal header field without indexing, with a new name (RFC 7541 6.2.2).
fn literal(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0);
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    out.push(value.len() as u8);
    out.extend_from_slice(value.as_bytes());
}

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

/// 100 connections that open 100 streams each for `/big` and never read a byte.
async fn h2_unread(https: SocketAddr, tls: TlsOptions, end: Instant) -> String {
    let tally = Tally::default();
    let mut tasks = Vec::new();
    for _ in 0..100 {
        let (tls, tally) = (tls.clone(), tally.clone());
        tasks.push(tokio::spawn(async move {
            while Instant::now() < end {
                let Ok(mut s) = client::tls_connect_from(Some(ATTACKER), https, HOST, &tls.clone().h2()).await else {
                    tally.add("refused");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
                frame(&mut out, 0x4, 0, 0, &[]);
                for i in 0..100u32 {
                    let mut block = Vec::new();
                    literal(&mut block, ":method", "GET");
                    literal(&mut block, ":scheme", "https");
                    literal(&mut block, ":path", "/big");
                    literal(&mut block, ":authority", HOST);
                    frame(&mut out, 0x1, 0x5, 2 * i + 1, &block);
                }
                if s.write_all(&out).await.is_err() {
                    tally.add("closed while asking");
                    continue;
                }
                tally.add("asked for 100 streams");
                // Never read; hold until the end or until the router closes.
                tokio::time::sleep(left(end)).await;
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("100 HTTP/2 connections × 100 streams never read: {}", tally.line())
}

/// 100 connections × 10 uploads of 10 MiB to an app that reads 1 KiB/s.
async fn upload(https: SocketAddr, tls: TlsOptions, end: Instant) -> String {
    let tally = Tally::default();
    let mut tasks = Vec::new();
    for _ in 0..100 {
        let (tls, tally) = (tls.clone(), tally.clone());
        tasks.push(tokio::spawn(async move {
            while Instant::now() < end {
                let Ok(conn) = H2::tls(https, HOST, &tls).await else {
                    tally.add("refused");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let mut streams = Vec::new();
                for _ in 0..10 {
                    let mut sender = conn.handle();
                    let tally = tally.clone();
                    streams.push(tokio::spawn(async move {
                        let body = RepeatBody::new(10 << 20).boxed();
                        let req = H2::request(Method::POST, HOST, "/slow").body(body).unwrap();
                        match sender.send_request(req).await {
                            Ok(r) => tally.add(format!("status {}", r.status().as_u16())),
                            Err(_) => tally.add("stream ended"),
                        }
                    }));
                }
                let _ = tokio::time::timeout(left(end), async {
                    for s in streams {
                        let _ = s.await;
                    }
                })
                .await;
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("100 HTTP/2 connections × 10 uploads to an app reading 1 KiB/s: {}", tally.line())
}

/// One HTTP/2 upload on `conn` to `/hold` (an app that never reads): `size` bytes, then the body
/// stays open until the end.
async fn hold_upload(conn: H2, size: usize, end: Instant, tally: Tally) {
    let (tx, body) = ChannelBody::new(4);
    let req = H2::request(Method::POST, HOST, "/hold").body(body.boxed()).unwrap();
    let mut sender = conn.handle();
    let feed = tokio::spawn(async move {
        let chunk = Bytes::from(vec![7u8; 16 << 10]);
        for _ in 0..size.div_ceil(chunk.len()) {
            if tx.send(chunk.clone()).await.is_err() {
                return None;
            }
        }
        Some(tx)
    });
    match tokio::time::timeout(left(end), sender.send_request(req)).await {
        Ok(Ok(r)) => tally.add(format!("status {}", r.status().as_u16())),
        Ok(Err(_)) => tally.add("stream ended"),
        Err(_) => tally.add("held to the end"),
    }
    drop(feed);
    drop(conn);
}

/// HTTP/2 connections from `addresses` until the router lets no more in, each opened while the
/// router is calm.
async fn open_all(addresses: &[IpAddr], https: SocketAddr, tls: &TlsOptions, most: usize) -> Vec<H2> {
    let mut conns = Vec::new();
    for &local in addresses {
        let mut refused = 0;
        while refused < 3 && conns.len() < most {
            match H2::tls_from(local, https, HOST, tls).await {
                Ok(c) => {
                    refused = 0;
                    conns.push(c);
                }
                Err(_) => refused += 1,
            }
        }
    }
    conns
}

/// As many HTTP/2 connections as four addresses are let in, opened while the router is calm
/// (its windows are 1 MiB); then each sends 1 MiB of a body to an app that does not read it.
async fn windows(https: SocketAddr, tls: TlsOptions, end: Instant, memory_mb: u64) -> String {
    let addresses: Vec<IpAddr> = (1..=4).map(|i| IpAddr::V4(Ipv4Addr::new(127, 0, 3, i))).collect();
    let most = usize::try_from((memory_mb << 20) / 2 / CONNECTION_COST).unwrap_or(usize::MAX);
    let conns = open_all(&addresses, https, &tls, most).await;
    let opened = conns.len();
    let tally = Tally::default();
    let tasks: Vec<_> = conns.into_iter().map(|c| tokio::spawn(hold_upload(c, 1 << 20, end, tally.clone()))).collect();
    for t in tasks {
        let _ = t.await;
    }
    format!(
        "{opened} HTTP/2 connections opened while calm, then 1 MiB each to an app that does not read: {}",
        tally.line()
    )
}

/// How long the seventh's upload in [`beside`] may take.
const BESIDE_UPLOAD: Duration = Duration::from_secs(60);

/// Six addresses hold all they can get with uploads nobody reads; a seventh uploads 5 MB on one
/// connection to an app that reads (`echo`: 2 MB to an app that sends it back while it reads), and
/// loads pages on that connection beside it.
async fn beside(https: SocketAddr, tls: TlsOptions, end: Instant, memory_mb: u64, echo: bool) -> (String, bool) {
    // What it proves is that the seventh gets through, not how fast: a minute for it, the time
    // printed so that a slower one shows.
    let end = end.max(Instant::now() + Duration::from_secs(3) + BESIDE_UPLOAD);
    let addresses: Vec<IpAddr> = (1..=6).map(|i| IpAddr::V4(Ipv4Addr::new(127, 0, 4, i))).collect();
    let most = usize::try_from((memory_mb << 20) / 2 / CONNECTION_COST).unwrap_or(usize::MAX);
    let conns = open_all(&addresses, https, &tls, most).await;
    let opened = conns.len();
    let tally = Tally::default();
    let holders: Vec<_> =
        conns.into_iter().map(|c| tokio::spawn(hold_upload(c, 4 << 20, end, tally.clone()))).collect();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let seventh = IpAddr::V4(Ipv4Addr::new(127, 0, 4, 7));
    let Ok(conn) = H2::tls_from(seventh, https, HOST, &tls).await else {
        return ("the seventh address was not let in".to_owned(), false);
    };
    let (size, path, what) =
        if echo { (2_000_000, "/echo", "2 MB echoed") } else { (5_000_000, "/sink", "5 MB uploaded") };
    let started = Instant::now();
    let mut sender = conn.handle();
    let upload = tokio::spawn(async move {
        let req = H2::request(Method::POST, HOST, path).body(RepeatBody::new(size as u64).boxed()).unwrap();
        let r = sender.send_request(req).await.map_err(|e| format!("upload: {e}"))?;
        let status = r.status().as_u16();
        let mut body = r.into_body();
        let mut n = 0usize;
        let mut text = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| format!("answer: {e} after {n} bytes"))?;
            if let Some(d) = frame.data_ref() {
                n += d.len();
                if !echo {
                    text.extend_from_slice(d);
                }
            }
        }
        let n = if echo { n } else { String::from_utf8_lossy(&text).parse().unwrap_or(0) };
        Ok::<_, String>((status, n, started.elapsed()))
    });
    let mut pages = Vec::new();
    let mut failed = 0;
    while !upload.is_finished() && Instant::now() < end {
        let t = Instant::now();
        let mut s = conn.handle();
        let req = H2::request(Method::GET, HOST, "/").body(client::no_body()).unwrap();
        match tokio::time::timeout(PROBE_TIMEOUT, s.send_request(req)).await {
            Ok(Ok(r)) if r.status() == 200 => pages.push(t.elapsed().as_secs_f64() * 1000.0),
            _ => failed += 1,
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let up = match tokio::time::timeout(left(end), upload).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("the upload did not end in {:.1} s", started.elapsed().as_secs_f64())),
    };
    for h in holders {
        h.abort();
    }
    pages.sort_by(f64::total_cmp);
    let page_line = format!(
        "{} pages beside it, {failed} failed, p50 {:.0} ms, p99 {:.0} ms",
        pages.len(),
        percentile(&pages, 0.5),
        percentile(&pages, 0.99)
    );
    match up {
        Ok((200, n, took)) if n == size => (
            format!(
                "{opened} connections of six addresses hold uploads nobody reads ({}); a seventh: {what} in {:.1} s, {page_line}",
                tally.line(),
                took.as_secs_f64()
            ),
            failed == 0 && !pages.is_empty(),
        ),
        Ok((status, n, _)) => (format!("the seventh's upload: status {status}, {n} bytes; {page_line}"), false),
        Err(e) => (format!("the seventh's upload: {e}; {page_line}"), false),
    }
}

/// 200 connections that send events of 4 KiB, a byte at a time as fast as the router reads them,
/// each until it is answered, then the next.
async fn events(https: SocketAddr, tls: TlsOptions, end: Instant) -> String {
    const LEN: usize = 4096;
    let tally = Tally::default();
    let mut tasks = Vec::new();
    for i in 0..200 {
        let (tls, tally) = (tls.clone(), tally.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 6, i % 4 + 1));
        tasks.push(tokio::spawn(async move {
            while Instant::now() < end {
                let Ok(mut s) = client::tls_connect_from(Some(from), https, EVENTS_HOST, &tls).await else {
                    tally.add("refused");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let head = format!(
                    "POST /_oxarium/e HTTP/1.1\r\nhost: {EVENTS_HOST}\r\nuser-agent: Mozilla/5.0\r\n\
                     content-length: {LEN}\r\n\r\n"
                );
                let sent = async {
                    s.write_all(head.as_bytes()).await?;
                    for _ in 0..LEN {
                        s.write_all(b"x").await?;
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Ok::<_, std::io::Error>(())
                };
                if sent.await.is_err() {
                    tally.add("closed by the router");
                    continue;
                }
                match tokio::time::timeout(left(end), client::read_head(&mut s)).await {
                    Ok(Ok(head)) => tally.add(format!("status {}", head.split(' ').nth(1).unwrap_or("?"))),
                    _ => tally.add("not answered"),
                }
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("events of 4 KiB a byte at a time on 200 connections: {}", tally.line())
}

/// As many HTTP/2 connections as four addresses are let in; each uploads 1 000 bytes in frames of
/// one byte to an app that reads them, waits for its answer and stays open.
async fn small_frames(https: SocketAddr, tls: TlsOptions, end: Instant, memory_mb: u64) -> String {
    let most = usize::try_from((memory_mb << 20) / 2 / CONNECTION_COST).unwrap_or(usize::MAX);
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    frame(&mut out, 0x4, 0, 0, &[]);
    let mut block = Vec::new();
    literal(&mut block, ":method", "POST");
    literal(&mut block, ":scheme", "https");
    literal(&mut block, ":path", "/sink");
    literal(&mut block, ":authority", HOST);
    frame(&mut out, 0x1, 0x4, 1, &block);
    for n in 1..=1000 {
        frame(&mut out, 0x0, u8::from(n == 1000), 1, b"x");
    }
    let (out, tally, sem) = (Arc::new(out), Tally::default(), Arc::new(tokio::sync::Semaphore::new(64)));
    let mut tasks = Vec::new();
    for i in 0..most {
        let (tls, tally, sem, out) = (tls.clone(), tally.clone(), sem.clone(), out.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 7, (i % 4) as u8 + 1));
        tasks.push(tokio::spawn(async move {
            let permit = sem.acquire_owned().await;
            let Ok(mut s) = client::tls_connect_from(Some(from), https, HOST, &tls).await else {
                return tally.add("refused");
            };
            if s.write_all(&out).await.is_err() {
                return tally.add("closed by the router");
            }
            // The app answers how much it has read.
            let answer = async {
                let mut seen = Vec::new();
                while !seen.windows(4).any(|w| w == b"1000") {
                    if s.read_buf(&mut seen).await.ok()? == 0 {
                        return None;
                    }
                }
                Some(())
            };
            match tokio::time::timeout(Duration::from_secs(20), answer).await {
                Ok(Some(())) => tally.add("answered"),
                Ok(None) => tally.add("closed by the router"),
                Err(_) => tally.add("not answered in 20 s"),
            }
            drop(permit);
            tokio::time::sleep(end.saturating_duration_since(Instant::now())).await;
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("{most} HTTP/2 connections, each with 1 000 frames of one byte to an app that reads: {}", tally.line())
}

/// A connection's first bytes: its settings, and a hundred small requests at once to `authority`.
fn a_hundred(settings: &[u8], authority: &str) -> Arc<Vec<u8>> {
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    frame(&mut out, 0x4, 0, 0, settings);
    let mut block = Vec::new();
    literal(&mut block, ":method", "GET");
    literal(&mut block, ":scheme", "https");
    literal(&mut block, ":path", "/");
    literal(&mut block, ":authority", authority);
    for n in 0..100 {
        frame(&mut out, 0x1, 0x5, 2 * n + 1, &block);
    }
    Arc::new(out)
}

/// Reads until `count` frames of an answer with one of `flags` have come; `false` when the connection ends before.
async fn frames_with(s: &mut (impl AsyncRead + Unpin), flags: u8, count: usize) -> bool {
    let (mut seen, mut frames) = (Vec::new(), 0);
    while frames < count {
        if !matches!(s.read_buf(&mut seen).await, Ok(n) if n > 0) {
            return false;
        }
        while seen.len() >= 9 {
            let end = 9 + ((usize::from(seen[0]) << 16) | (usize::from(seen[1]) << 8) | usize::from(seen[2]));
            if seen.len() < end {
                break;
            }
            frames += usize::from(seen[3] <= 1 && seen[4] & flags != 0);
            seen.drain(..end);
        }
    }
    true
}

/// As many HTTP/2 connections as four addresses are let in, each with a hundred small requests whose answers it
/// does not take but for a byte: half of them the app's, half the router's own.
async fn untaken(https: SocketAddr, tls: TlsOptions, end: Instant, memory_mb: u64) -> String {
    let most = usize::try_from((memory_mb << 20) / 2 / CONNECTION_COST).unwrap_or(usize::MAX);
    // SETTINGS_INITIAL_WINDOW_SIZE: 1.
    let outs = [a_hundred(&[0, 4, 0, 0, 0, 1], HOST), a_hundred(&[0, 4, 0, 0, 0, 1], "elsewhere.example.test")];
    let (tally, sem) = (Tally::default(), Arc::new(tokio::sync::Semaphore::new(64)));
    let mut tasks = Vec::new();
    for i in 0..most {
        let (tls, tally, sem, out) = (tls.clone(), tally.clone(), sem.clone(), outs[(i / 4) % 2].clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 8, (i % 4) as u8 + 1));
        tasks.push(tokio::spawn(async move {
            let permit = sem.acquire_owned().await;
            let Ok(mut s) = client::tls_connect_from(Some(from), https, HOST, &tls).await else {
                return tally.add("refused");
            };
            if s.write_all(&out).await.is_err() {
                return tally.add("closed by the router");
            }
            drop(permit);
            // The heads come (END_HEADERS), or what there is no room for is reset.
            match tokio::time::timeout(Duration::from_secs(3), frames_with(&mut s, 0x4, 100)).await {
                Ok(true) => tally.add("a hundred heads"),
                Ok(false) => return tally.add("closed by the router"),
                Err(_) => tally.add("fewer"),
            }
            tokio::time::sleep(end.saturating_duration_since(Instant::now())).await;
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("{most} HTTP/2 connections, each with a hundred answers that it does not take: {}", tally.line())
}

/// As many HTTP/2 connections as four addresses are let in, each with a hundred small requests at once. It takes the
/// answers and stays open; every other one sends a PING twice a second.
async fn bursts(https: SocketAddr, tls: TlsOptions, end: Instant, memory_mb: u64) -> String {
    let most = usize::try_from((memory_mb << 20) / 2 / CONNECTION_COST).unwrap_or(usize::MAX);
    let out = a_hundred(&[], HOST);
    let (tally, sem) = (Tally::default(), Arc::new(tokio::sync::Semaphore::new(16)));
    let mut tasks = Vec::new();
    for i in 0..most {
        let (tls, tally, sem, out) = (tls.clone(), tally.clone(), sem.clone(), out.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 9, (i % 4) as u8 + 1));
        tasks.push(tokio::spawn(async move {
            let permit = sem.acquire_owned().await;
            let Ok(mut s) = client::tls_connect_from(Some(from), https, HOST, &tls).await else {
                return tally.add("refused");
            };
            if s.write_all(&out).await.is_err() {
                return tally.add("closed by the router");
            }
            match tokio::time::timeout(Duration::from_secs(20), frames_with(&mut s, 0x1, 100)).await {
                Ok(true) => tally.add("answered"),
                Ok(false) => return tally.add("closed by the router"),
                Err(_) => return tally.add("not answered in 20 s"),
            }
            drop(permit);
            let mut ping = Vec::new();
            frame(&mut ping, 0x6, 0, 0, &[0; 8]);
            while Instant::now() < end {
                tokio::time::sleep(Duration::from_millis(500).min(left(end))).await;
                if (i / 4) % 2 == 0 && s.write_all(&ping).await.is_err() {
                    return tally.add("ended later");
                }
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("{most} HTTP/2 connections, each with a hundred requests at once, then open: {}", tally.line())
}

/// Windows as large as they get, then `requests` (method, path) at once.
fn wide(requests: &[(&str, &str)]) -> Vec<u8> {
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    frame(&mut out, 0x4, 0, 0, &[0, 4, 0x7f, 0xff, 0xff, 0xff]);
    frame(&mut out, 0x8, 0, 0, &0x7fff_0000u32.to_be_bytes());
    for (n, (method, path)) in requests.iter().enumerate() {
        let mut block = Vec::new();
        literal(&mut block, ":method", method);
        literal(&mut block, ":scheme", "https");
        literal(&mut block, ":path", path);
        literal(&mut block, ":authority", HOST);
        frame(&mut out, 0x1, 0x5, 2 * n as u32 + 1, &block);
    }
    out
}

/// Eight HTTP/2 connections from four addresses, each with 50 answers that the app sends a byte at a time without a
/// pause; nothing of them is read.
async fn drip(https: SocketAddr, tls: TlsOptions, end: Instant) -> String {
    let out = Arc::new(wide(&[("GET", "/drip"); 50]));
    let tally = Tally::default();
    let mut tasks = Vec::new();
    for i in 0..8u8 {
        let (tls, tally, out) = (tls.clone(), tally.clone(), out.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 10, i % 4 + 1));
        tasks.push(tokio::spawn(async move {
            let Ok(mut s) = client::tls_connect_from(Some(from), https, HOST, &tls).await else {
                return tally.add("refused");
            };
            if s.write_all(&out).await.is_err() {
                return tally.add("closed by the router");
            }
            tally.add("asked");
            tokio::time::sleep(end.saturating_duration_since(Instant::now())).await;
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("8 HTTP/2 connections, each with 50 answers in pieces of a byte, never read: {}", tally.line())
}

/// Sends an upload on stream 1 for as long as the router gives credit for it, then its end.
async fn fill(s: &mut (impl AsyncRead + tokio::io::AsyncWrite + Unpin)) -> std::io::Result<usize> {
    let (mut one, mut all) = (65_535i64, 65_535i64);
    let (mut seen, mut sent, data) = (Vec::new(), 0usize, [0u8; 16 << 10]);
    loop {
        while let Ok(n) = tokio::time::timeout(Duration::from_millis(300), s.read_buf(&mut seen)).await {
            if n? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            while seen.len() >= 9 {
                let end = 9 + ((usize::from(seen[0]) << 16) | (usize::from(seen[1]) << 8) | usize::from(seen[2]));
                if seen.len() < end {
                    break;
                }
                let f: Vec<u8> = seen.drain(..end).collect();
                let number = |at: usize| i64::from(u32::from_be_bytes([f[at], f[at + 1], f[at + 2], f[at + 3]]));
                match (f[3], number(5)) {
                    (0x4, _) if f[4] == 0 => {
                        for at in (9..end).step_by(6).filter(|at| f[at + 1] == 4) {
                            one += number(at + 2) - 65_535;
                        }
                        let mut agreed = Vec::new();
                        frame(&mut agreed, 0x4, 0x1, 0, &[]);
                        s.write_all(&agreed).await?;
                    }
                    (0x8, 0) => all += number(9),
                    (0x8, _) => one += number(9),
                    (0x3, _) => return Err(std::io::ErrorKind::ConnectionReset.into()),
                    _ => {}
                }
            }
        }
        let frames = usize::try_from(one.min(all)).unwrap_or(0) / data.len();
        let mut out = Vec::new();
        if frames == 0 {
            frame(&mut out, 0x0, 0x1, 1, &[]);
            s.write_all(&out).await?;
            s.flush().await?;
            return Ok(sent);
        }
        for _ in 0..frames {
            frame(&mut out, 0x0, 0, 1, &data);
        }
        s.write_all(&out).await?;
        let bytes = frames * data.len();
        (one, all, sent) = (one - bytes as i64, all - bytes as i64, sent + bytes);
    }
}

/// 32 clients from four addresses, one upload after the other, each on a connection of its own, to an app that answers
/// at once and leaves the body unread.
async fn early(https: SocketAddr, tls: TlsOptions, end: Instant) -> String {
    let (tally, bytes) = (Tally::default(), Arc::new(AtomicU64::new(0)));
    let mut tasks = Vec::new();
    for i in 0..32u8 {
        let (tls, tally, bytes) = (tls.clone(), tally.clone(), bytes.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 12, i % 4 + 1));
        tasks.push(tokio::spawn(async move {
            while Instant::now() < end {
                let Ok(mut s) = client::tls_connect_from(Some(from), https, HOST, &tls).await else {
                    tally.add("refused");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
                frame(&mut out, 0x4, 0, 0, &[]);
                let mut block = Vec::new();
                literal(&mut block, ":method", "POST");
                literal(&mut block, ":scheme", "https");
                literal(&mut block, ":path", "/early");
                literal(&mut block, ":authority", HOST);
                frame(&mut out, 0x1, 0x4, 1, &block);
                let upload = async {
                    s.write_all(&out).await?;
                    fill(&mut s).await
                };
                match tokio::time::timeout(left(end), upload).await {
                    Ok(Ok(n)) => {
                        bytes.fetch_add(n as u64, Ordering::Relaxed);
                        tally.add("sent to the end");
                    }
                    Ok(Err(_)) => tally.add("ended by the router"),
                    Err(_) => tally.add("stood still"),
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    let mib = bytes.load(Ordering::Relaxed) >> 20;
    format!("uploads to an app that answers and does not read, one after the other: {}, {mib} MiB in all", tally.line())
}

/// As many HTTP/2 connections as four addresses are let in, each with a hundred uploads that are answered at once and
/// that do not end.
async fn unended(https: SocketAddr, tls: TlsOptions, end: Instant, memory_mb: u64) -> String {
    let most = usize::try_from((memory_mb << 20) / 2 / CONNECTION_COST).unwrap_or(usize::MAX);
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    frame(&mut out, 0x4, 0, 0, &[]);
    let mut block = Vec::new();
    literal(&mut block, ":method", "POST");
    literal(&mut block, ":scheme", "https");
    literal(&mut block, ":path", "/early");
    literal(&mut block, ":authority", HOST);
    for n in 0..100 {
        frame(&mut out, 0x1, 0x4, 2 * n + 1, &block);
    }
    let (out, tally, sem) = (Arc::new(out), Tally::default(), Arc::new(tokio::sync::Semaphore::new(16)));
    let mut tasks = Vec::new();
    for i in 0..most {
        let (tls, tally, sem, out) = (tls.clone(), tally.clone(), sem.clone(), out.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 13, (i % 4) as u8 + 1));
        tasks.push(tokio::spawn(async move {
            let permit = sem.acquire_owned().await;
            let Ok(mut s) = client::tls_connect_from(Some(from), https, HOST, &tls).await else {
                return tally.add("refused");
            };
            if s.write_all(&out).await.is_err() {
                return tally.add("closed by the router");
            }
            match tokio::time::timeout(Duration::from_secs(3), frames_with(&mut s, 0x1, 100)).await {
                Ok(true) => tally.add("a hundred answered"),
                Ok(false) => return tally.add("closed by the router"),
                Err(_) => tally.add("fewer"),
            }
            drop(permit);
            tokio::time::sleep(left(end)).await;
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("{most} HTTP/2 connections, each with a hundred uploads that are answered and do not end: {}", tally.line())
}

/// 64 clients from four addresses, one HTTP/1.1 upload after the other to an app that answers at once and leaves the
/// body unread; each goes when nothing more is taken.
async fn left_behind(https: SocketAddr, tls: TlsOptions, end: Instant) -> String {
    let (tally, bytes) = (Tally::default(), Arc::new(AtomicU64::new(0)));
    let mut tasks = Vec::new();
    for i in 0..64u8 {
        let (tls, tally, bytes) = (tls.clone(), tally.clone(), bytes.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 14, i % 4 + 1));
        tasks.push(tokio::spawn(async move {
            let data = [0u8; 16 << 10];
            while Instant::now() < end {
                let Ok(mut s) = client::tls_connect_from(Some(from), https, HOST, &tls).await else {
                    tally.add("refused");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let head = format!("POST /early HTTP/1.1\r\nhost: {HOST}\r\ncontent-length: {}\r\n\r\n", 64 << 20);
                let mut taken = s.write_all(head.as_bytes()).await.is_ok();
                let mut sent = 0u64;
                while taken {
                    match tokio::time::timeout(Duration::from_millis(300), s.write_all(&data)).await {
                        Ok(Ok(())) => sent += data.len() as u64,
                        Ok(Err(_)) => taken = false,
                        Err(_) => break,
                    }
                }
                tally.add(if taken { "left behind" } else { "ended by the router" });
                bytes.fetch_add(sent, Ordering::Relaxed);
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    let mib = bytes.load(Ordering::Relaxed) >> 20;
    format!(
        "HTTP/1.1 uploads to an app that answers and does not read, one after the other: {}, {mib} MiB in all",
        tally.line()
    )
}

/// As many HTTP/2 connections as 64 addresses are let in, each with requests of 920 fields to an app that does not answer:
/// ten, each field with a name of its own, or a hundred (`at_once`) of one field again and again, a byte each on the wire,
/// from all connections in the same moment.
async fn fields(https: SocketAddr, tls: TlsOptions, end: Instant, memory_mb: u64, at_once: bool) -> String {
    let most = usize::try_from((memory_mb << 20) / 2 / CONNECTION_COST).unwrap_or(usize::MAX);
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    frame(&mut out, 0x4, 0, 0, &[]);
    let letters = b"abcdefghijklmnopqrstuvwxyz0123456789";
    for n in 0..if at_once { 100u32 } else { 10 } {
        let mut block = Vec::new();
        literal(&mut block, ":method", "GET");
        literal(&mut block, ":scheme", "https");
        literal(&mut block, ":path", "/hold");
        literal(&mut block, ":authority", HOST);
        if at_once {
            if n == 0 {
                block.extend_from_slice(&[0x40, 1, b'x', 0]);
            }
            block.resize(block.len() + 979, 0xbe);
        } else {
            for i in 0..920usize {
                let name = [b'x', letters[i / 36 % 36], letters[i % 36]];
                block.extend_from_slice(&[0, 3, name[0], name[1], name[2], 0]);
            }
        }
        frame(&mut out, 0x1, 0x5, 2 * n + 1, &block);
    }
    let (out, tally) = (Arc::new(out), Tally::default());
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let opened = Arc::new(tokio::sync::Semaphore::new(0));
    let mut tasks = Vec::new();
    for i in 0..most {
        let (tls, tally, sem, out, opened) = (tls.clone(), tally.clone(), sem.clone(), out.clone(), opened.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 17, (i % 64) as u8 + 1));
        tasks.push(tokio::spawn(async move {
            let permit = sem.acquire_owned().await;
            let Ok(mut s) = client::tls_connect_from(Some(from), https, HOST, &tls).await else {
                return tally.add("refused");
            };
            drop(permit);
            if at_once {
                let _all = tokio::time::timeout(Duration::from_secs(60), opened.acquire()).await;
            }
            tally.add(if s.write_all(&out).await.is_ok() { "asked" } else { "closed by the router" });
            tokio::time::sleep(end.saturating_duration_since(Instant::now())).await;
        }));
    }
    if at_once {
        tokio::time::sleep(Duration::from_secs(12)).await;
        opened.close();
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("{most} HTTP/2 connections, requests of 920 fields and more (all at once: {at_once}): {}", tally.line())
}

/// As many connections as 64 addresses are let in, each with a request's head that does not end: 31 KiB over HTTP/1.1, 96
/// KiB of a header block over HTTP/2; one that the router ends is opened again. `beside`: 120 connections of six other
/// addresses hold uploads that nobody reads.
async fn open_heads(
    https: SocketAddr,
    tls: TlsOptions,
    end: Instant,
    memory_mb: u64,
    h2: bool,
    fields: bool,
    beside: bool,
) -> String {
    let most = usize::try_from((memory_mb << 20) / 2 / CONNECTION_COST).unwrap_or(usize::MAX);
    let (tally, held) = (Tally::default(), Tally::default());
    let holders: Vec<tokio::task::JoinHandle<()>> = if beside {
        let addresses: Vec<IpAddr> = (1..=6).map(|i| IpAddr::V4(Ipv4Addr::new(127, 0, 16, i))).collect();
        let mut conns = Vec::new();
        for a in &addresses {
            conns.extend(open_all(&[*a], https, &tls.clone().h2(), 20).await);
        }
        conns.into_iter().map(|c| tokio::spawn(hold_upload(c, 4 << 20, end, held.clone()))).collect()
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    if h2 && fields {
        out.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        frame(&mut out, 0x4, 0, 0, &[]);
        let letters = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let mut block = Vec::new();
        for i in 0..930usize {
            block.extend_from_slice(&[0, 3, b'x', letters[i / 36 % 36], letters[i % 36], 0]);
        }
        frame(&mut out, 0x1, 0x1, 1, &block);
    } else if h2 {
        out.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        frame(&mut out, 0x4, 0, 0, &[]);
        // A field whose value is longer than what comes of it: 100,000 bytes.
        let mut block = vec![0u8, 1, b'x', 0x7f];
        let mut rest = 100_000usize - 127;
        while rest >= 128 {
            block.push((rest % 128) as u8 | 0x80);
            rest /= 128;
        }
        block.push(rest as u8);
        block.resize(16 << 10, b'v');
        frame(&mut out, 0x1, 0x1, 1, &block);
        for _ in 0..5 {
            frame(&mut out, 0x9, 0, 1, &[b'v'; 16 << 10]);
        }
    } else {
        out.extend_from_slice(format!("GET / HTTP/1.1\r\nhost: {HOST}\r\nx: ").as_bytes());
        out.resize(31 << 10, b'v');
    }
    let (tls, out) = (if h2 { tls.h2() } else { tls }, Arc::new(out));
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let mut tasks = Vec::new();
    for i in 0..most - if beside { 120 } else { 0 } {
        let (tls, tally, sem, out) = (tls.clone(), tally.clone(), sem.clone(), out.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 15, (i % 64) as u8 + 1));
        tasks.push(tokio::spawn(async move {
            while Instant::now() < end {
                let permit = sem.clone().acquire_owned().await;
                let Ok(mut s) = client::tls_connect_from(Some(from), https, HOST, &tls).await else {
                    tally.add("refused");
                    drop(permit);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let mut taken = true;
                for piece in out.chunks(8 << 10) {
                    taken &= s.write_all(piece).await.is_ok();
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                drop(permit);
                tally.add(if taken { "sent" } else { "ended while it was sent" });
                let mut buf = [0u8; 512];
                loop {
                    match tokio::time::timeout(left(end), s.read(&mut buf)).await {
                        Ok(Ok(0) | Err(_)) => break tally.add("ended by the router"),
                        Ok(Ok(_)) => {}
                        Err(_) => break tally.add("open to the end"),
                    }
                }
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    for h in holders {
        let _: Result<(), _> = h.await;
    }
    format!("{most} connections with heads that do not end: {}; uploads beside: {}", tally.line(), held.line())
}

/// 200 HTTP/2 connections from four addresses; each fills its socket with a large answer that it does not read, then
/// asks for the heads of 99 more, ten at a time, each with 16 KiB of fields.
async fn heads(https: SocketAddr, tls: TlsOptions, end: Instant) -> String {
    let (tally, sem) = (Tally::default(), Arc::new(tokio::sync::Semaphore::new(16)));
    let mut tasks = Vec::new();
    for i in 0..200u32 {
        let (tls, tally, sem) = (tls.clone(), tally.clone(), sem.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 11, (i % 4) as u8 + 1));
        tasks.push(tokio::spawn(async move {
            let permit = sem.acquire_owned().await;
            let Ok(mut s) = client::tls_connect_from(Some(from), https, HOST, &tls).await else {
                return tally.add("refused");
            };
            if s.write_all(&wide(&[("GET", "/big")])).await.is_err() {
                return tally.add("closed by the router");
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            let mut block = Vec::new();
            literal(&mut block, ":method", "HEAD");
            literal(&mut block, ":scheme", "https");
            literal(&mut block, ":path", "/head/16");
            literal(&mut block, ":authority", HOST);
            for batch in 0..10u32 {
                let mut out = Vec::new();
                for n in 0..10 {
                    if batch * 10 + n < 99 {
                        frame(&mut out, 0x1, 0x5, 2 * (batch * 10 + n) + 3, &block);
                    }
                }
                if s.write_all(&out).await.is_err() {
                    return tally.add("closed by the router");
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            drop(permit);
            tally.add("asked");
            tokio::time::sleep(end.saturating_duration_since(Instant::now())).await;
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("200 HTTP/2 connections, each with 99 heads of 16 KiB behind an answer that is not read: {}", tally.line())
}

/// 1 000 HTTP/1.1 uploads of a declared 10 MiB that send a byte a second.
async fn slow_upload(https: SocketAddr, tls: TlsOptions, end: Instant) -> String {
    let tally = Tally::default();
    let mut tasks = Vec::new();
    for _ in 0..1000 {
        let (tls, tally) = (tls.clone(), tally.clone());
        tasks.push(tokio::spawn(async move {
            while Instant::now() < end {
                let Ok(mut s) = client::tls_connect_from(Some(ATTACKER), https, HOST, &tls).await else {
                    tally.add("refused");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let head = format!("POST /slow HTTP/1.1\r\nhost: {HOST}\r\ncontent-length: 10485760\r\n\r\n");
                if s.write_all(head.as_bytes()).await.is_err() {
                    tally.add("closed");
                    continue;
                }
                let outcome = loop {
                    if Instant::now() >= end {
                        break "held to the end";
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if s.write_all(b"x").await.is_err() {
                        break "closed by the router";
                    }
                };
                tally.add(outcome);
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("1 000 uploads sending a byte a second: {}", tally.line())
}

/// 300 open event streams; every one must stay open to the end.
async fn sse(https: SocketAddr, tls: TlsOptions, end: Instant) -> (String, bool) {
    let tally = Tally::default();
    let mut tasks = Vec::new();
    for i in 0..300 {
        let (tls, tally) = (tls.clone(), tally.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 0, [1, 3, 4, 5][i % 4]));
        tasks.push(tokio::spawn(async move {
            let round = async {
                let mut c = H1::tls_from(from, https, HOST, &tls).await.map_err(|_| "connect".to_owned())?;
                let req = client::request(Method::GET, HOST, "/events").body(client::no_body()).unwrap();
                let r = c.start(req).await?;
                if r.status() != 200 {
                    return Err(format!("status {}", r.status().as_u16()));
                }
                let mut body = r.into_body();
                while Instant::now() < end {
                    match tokio::time::timeout(Duration::from_secs(5), body.frame()).await {
                        Ok(Some(Ok(_))) => {}
                        _ => return Err("the stream ended".to_owned()),
                    }
                }
                Ok(())
            };
            match round.await {
                Ok(()) => tally.add("open to the end"),
                Err(e) => tally.add(e),
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    let all_open = tally.count("open to the end") == 300;
    (format!("300 event streams: {}", tally.line()), all_open)
}

/// 200 connections of one address asking as fast as they can; none may get a 503.
async fn oha(https: SocketAddr, tls: TlsOptions, end: Instant) -> (String, bool) {
    let tally = Tally::default();
    let done = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for _ in 0..200 {
        let (tls, tally, done) = (tls.clone(), tally.clone(), done.clone());
        tasks.push(tokio::spawn(async move {
            let Ok(mut c) = H1::tls_from(ATTACKER, https, HOST, &tls).await else {
                tally.add("connect failed");
                return;
            };
            while Instant::now() < end {
                match c.get(HOST, "/").await {
                    Ok(r) if r.status == 200 => {
                        done.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(r) => tally.add(format!("status {}", r.status)),
                    Err(e) => {
                        tally.add(format!("failed: {e}"));
                        return;
                    }
                }
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    let clean = tally.0.lock().unwrap().is_empty();
    let n = done.load(Ordering::Relaxed);
    (format!("200 connections of one address: {n} answered 200, others: [{}]", tally.line()), clean)
}

/// Prints one line `RESULT <answers> <seconds> <refused> <broken> <p50> <p95> <p99>` (µs).
const WRK_RESULT: &str = "function done(summary, latency)
  local e = summary.errors
  io.write(string.format('RESULT %d %.3f %d %d %d %d %d\\n', summary.requests, summary.duration / 1e6, e.status,
    e.connect + e.read + e.write + e.timeout, latency:percentile(50), latency:percentile(95), latency:percentile(99)))
end
";

/// Answers a second as a browser or an API client sees them, a line per load:
/// `speed <load> <clients> <answers/s> <p50 ms> <p95 ms> <p99 ms> <refused> <broken>
/// <connections opened to the app per 1 000 answers> <router CPU µs per answer>`.
async fn request_speed(
    router: &Router,
    app: &Upstream,
    tls: &TlsOptions,
    seconds: u64,
    only: Option<&[String]>,
) -> (String, bool) {
    let script = router.dir.join("result.lua");
    std::fs::write(&script, WRK_RESULT).unwrap();
    let port = router.https.port();
    let cpu = || router.cgroup().map_or(0, |d| cpu_usec(&d));
    let mut clean = true;
    // The warm-up: connections to the app, the router's allocator, its CPU caches.
    let loads: [(&str, &str, &[u32]); 7] = [
        ("small", "/", &[10, 60, 600]),
        ("wait", "/wait", &[10, 60, 600]),
        ("64-kib", "/bytes/65536", &[60]),
        ("new-connections", "/", &[10, 60, 300]),
        // Each answer ends the app's connection: the router opens one for every request.
        ("app-closes", "/close", &[10, 60, 600]),
        ("http2", "/", &[10, 60, 600]),
        // Small messages on open tunnels, each answered by the app (a chat, a game).
        ("websocket", "/ws-echo", &[60, 600]),
    ];
    for (load, path, clients) in loads {
        let url = format!("https://{HOST}:{port}{path}");
        for &n in clients {
            if only.is_some_and(|only| !only.iter().any(|o| *o == format!("{load}:{n}"))) {
                continue;
            }
            let run = |seconds: u64| {
                let (h2, close) = (load == "http2", load == "new-connections");
                let mut c = tokio::process::Command::new(if h2 { "h2load" } else { "wrk" });
                if h2 {
                    // Ten streams on each connection, as a browser that loads a page.
                    let connections = (n / 10).max(1).to_string();
                    c.args(["-t", "2", "-m", "10", "-c", &connections, "-D", &seconds.to_string()]);
                    if connections == "1" {
                        c.args(["-t", "1"]);
                    }
                } else {
                    c.args(["-t", "2", "-c", &n.to_string(), "-d", &format!("{seconds}s"), "--timeout", "10s"]);
                    c.arg("-s").arg(&script);
                    if close {
                        c.args(["-H", "Connection: close"]);
                    }
                }
                c.arg(&url).output()
            };
            if load == "websocket" {
                let line = websocket_speed(router, tls, n, seconds, &cpu).await;
                clean &= line.ends_with(" ok");
                println!("speed websocket {n} {}", line.trim_end_matches(" ok"));
                continue;
            }
            let _ = run(1).await.expect("wrk and h2load are installed");
            let (cpu_before, opened, asked) = (cpu(), app.connections(), app.requests());
            let out = run(seconds).await.unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            let (cpu_us, opened, answers) = (cpu() - cpu_before, app.connections() - opened, app.requests() - asked);
            let answers = answers.max(1) as f64;
            let result: Vec<f64> = if load == "http2" {
                h2load_result(&text)
            } else {
                let line = text.lines().find_map(|l| l.strip_prefix("RESULT ")).unwrap_or("");
                let f: Vec<f64> = line.split(' ').filter_map(|v| v.parse().ok()).collect();
                match f[..] {
                    [ok, s, refused, broken, p50, p95, p99] => {
                        vec![(ok - refused) / s, p50 / 1000.0, p95 / 1000.0, p99 / 1000.0, refused, broken]
                    }
                    _ => Vec::new(),
                }
            };
            let [rate, p50, p95, p99, refused, broken] = result[..] else {
                eprintln!("{load} {n}: no result: {text}{}", String::from_utf8_lossy(&out.stderr));
                clean = false;
                continue;
            };
            clean &= refused + broken == 0.0;
            println!(
                "speed {load} {n} {rate:.0} {p50:.3} {p95:.3} {p99:.3} {refused:.0} {broken:.0} {:.2} {:.1}",
                opened as f64 * 1000.0 / answers,
                cpu_us as f64 / answers
            );
        }
    }
    ("the lines above".to_owned(), clean)
}

/// `n` WebSockets from 200 addresses, each sending a 32-byte message and waiting for its echo,
/// one second warm, then `seconds` counted: the rest of a `speed` line (messages a second,
/// p50/p95/p99 ms, tunnels refused, tunnels broken, 0, router CPU µs per message), and " ok"
/// when none was refused or broke.
async fn websocket_speed(router: &Router, tls: &TlsOptions, n: u32, seconds: u64, cpu: &impl Fn() -> u64) -> String {
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let opened: Vec<_> = (0..n)
        .map(|i| {
            let (tls, sem, https) = (tls.clone(), sem.clone(), router.https);
            let from = IpAddr::V4(Ipv4Addr::new(127, 0, 1, (i % 200) as u8 + 1));
            tokio::spawn(async move {
                let _permit = sem.acquire_owned().await.ok()?;
                ws_open(from, https, &tls, "/ws-echo").await.ok()
            })
        })
        .collect();
    let mut streams = Vec::new();
    for o in opened {
        streams.extend(o.await.ok().flatten());
    }
    let refused = n as usize - streams.len();
    let start = Instant::now() + Duration::from_secs(1);
    let end = start + Duration::from_secs(seconds);
    let tunnels: Vec<_> = streams
        .into_iter()
        .map(|mut s| {
            tokio::spawn(async move {
                let frame = upstream::ws_frame(&[b'm'; 32], Some([1, 2, 3, 4]));
                let mut took = Vec::new();
                loop {
                    let t = Instant::now();
                    if t >= end {
                        return (took, true);
                    }
                    let echoed = async {
                        s.write_all(&frame).await?;
                        upstream::ws_read_frame(&mut s).await
                    };
                    match tokio::time::timeout(Duration::from_secs(10), echoed).await {
                        Ok(Ok((0x1 | 0x2, payload))) if payload.len() == 32 => {}
                        _ => return (took, false),
                    }
                    if t >= start {
                        took.push(t.elapsed().as_micros() as u32);
                    }
                }
            })
        })
        .collect();
    tokio::time::sleep_until(start.into()).await;
    let cpu_before = cpu();
    tokio::time::sleep_until(end.into()).await;
    let cpu_us = cpu() - cpu_before;
    let (mut took, mut broken) = (Vec::new(), 0);
    for t in tunnels {
        match t.await {
            Ok((mine, true)) => took.extend(mine),
            Ok((mine, false)) => {
                took.extend(mine);
                broken += 1;
            }
            Err(_) => broken += 1,
        }
    }
    took.sort_unstable();
    let at = |q: f64| {
        took.get(((took.len() as f64 * q) as usize).min(took.len().saturating_sub(1)))
            .map_or(0.0, |&us| f64::from(us) / 1000.0)
    };
    let messages = took.len().max(1) as f64;
    format!(
        "{:.0} {:.3} {:.3} {:.3} {refused} {broken} 0.00 {:.1}{}",
        took.len() as f64 / seconds as f64,
        at(0.5),
        at(0.95),
        at(0.99),
        cpu_us as f64 / messages,
        if refused + broken == 0 { " ok" } else { "" }
    )
}

/// Answers a second, mean and maximum latency (it knows no percentiles: p50 is the mean, p95 and
/// p99 the maximum), refused and failed, from what `h2load` prints.
fn h2load_result(text: &str) -> Vec<f64> {
    let field = |line: &str, i: usize| line.split_whitespace().nth(i).map(str::to_owned);
    let ms = |v: String| {
        let digits = v.trim_end_matches(char::is_alphabetic);
        let unit = match &v[digits.len()..] {
            "us" => 0.001,
            "ms" => 1.0,
            _ => 1000.0,
        };
        digits.parse::<f64>().ok().map(|n| n * unit)
    };
    let find = |start: &str| text.lines().find_map(|l| l.trim().strip_prefix(start).map(str::to_owned));
    let parsed = (|| {
        // "finished in 6.00s, 31234.17 req/s, 2.55MB/s"
        let rate = field(&find("finished in ")?, 1)?.parse::<f64>().ok()?;
        // "time for request:      312us     22.84ms      3.21ms      1.10ms    71.23%"
        let times = find("time for request:")?;
        let (most, mean) = (ms(field(&times, 1)?)?, ms(field(&times, 2)?)?);
        // "status codes: 187405 2xx, 0 3xx, 0 4xx, 0 5xx"
        let codes = find("status codes: ")?;
        let refused = field(&codes, 4)?.parse::<f64>().ok()? + field(&codes, 6)?.parse::<f64>().ok()?;
        // "requests: 187405 total, 187465 started, 187405 done, 187405 succeeded, 0 failed, 0 errored, 0 timeout"
        let failed = field(&find("requests: ")?, 8)?.parse::<f64>().ok()?;
        Some(vec![rate, mean, most, most, refused, failed])
    })();
    parsed.unwrap_or_default()
}

/// What an idle TLS connection costs: 1 000 HTTP/1.1 after one request each, then 1 000 HTTP/2.
async fn cost(router: &Router, tls: TlsOptions) -> String {
    let settle = || tokio::time::sleep(Duration::from_secs(3));
    let current = || router.cgroup().and_then(|d| Memory::of(&d)).map_or(0, |m| m.current);
    settle().await;
    let base = current();
    let mut h1: Vec<H1> = Vec::new();
    for i in 0..1000u32 {
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 1, (i % 200) as u8 + 1));
        if let Ok(mut c) = H1::tls_from(from, router.https, HOST, &tls).await
            && c.get(HOST, "/").await.is_ok()
        {
            h1.push(c);
        }
    }
    settle().await;
    let with_h1 = current();
    let mut h2 = Vec::new();
    for _ in 0..1000 {
        if let Ok(mut c) = H2::tls(router.https, HOST, &tls).await
            && c.get(HOST, "/").await.is_ok()
        {
            h2.push(c);
        }
    }
    settle().await;
    let with_h2 = current();
    // Requests in flight whose app answers late (`/hold`): what one holds beyond its connection,
    // its upstream connection included. HTTP/1.1 on the connections of 200 addresses, HTTP/2 one
    // stream on each of the first connections.
    // A warm-up first, so that what the runtime and the allocator grow once is not counted as
    // the first protocol's: 100 streams on the last HTTP/2 connections, then reset.
    let warm: Vec<_> = h2
        .iter()
        .rev()
        .take(100)
        .map(|c| {
            let mut s = c.handle();
            tokio::spawn(async move {
                let req = H2::request(Method::GET, HOST, "/hold").body(client::no_body()).unwrap();
                let _ = s.send_request(req).await;
            })
        })
        .collect();
    settle().await;
    for w in warm {
        w.abort();
    }
    settle().await;
    let warmed = current();
    let answered = Tally::default();
    let h1_count = h1.len();
    // The rest stay open, so that the measure is of the requests only.
    let rest = h1.split_off(h1_count.min(250));
    let mut waiting = Vec::new();
    for mut c in h1 {
        let answered = answered.clone();
        waiting.push(tokio::spawn(async move {
            let req = client::request(Method::GET, HOST, "/hold").body(client::no_body()).unwrap();
            if let Ok(r) = c.start(req).await {
                answered.add(format!("status {}", r.status().as_u16()));
            }
        }));
    }
    settle().await;
    let with_h1_waiting = current();
    let mut streams = Vec::new();
    for c in h2.iter().take(100) {
        let mut s = c.handle();
        let answered = answered.clone();
        streams.push(tokio::spawn(async move {
            let req = H2::request(Method::GET, HOST, "/hold").body(client::no_body()).unwrap();
            if let Ok(r) = s.send_request(req).await {
                answered.add(format!("status {}", r.status().as_u16()));
            }
        }));
    }
    settle().await;
    let with_h2_waiting = current();
    let answered_early = answered.line();
    for t in waiting.into_iter().chain(streams) {
        t.abort();
    }
    drop(rest);
    let kib = |a: u64, b: u64, n: usize| if n == 0 { 0.0 } else { b.saturating_sub(a) as f64 / 1024.0 / n as f64 };
    format!(
        "per connection: {:.1} KiB TLS HTTP/1.1 idle ({}), {:.1} KiB TLS HTTP/2 idle ({}); per request waiting for its app: {:.1} KiB HTTP/1.1 (250), {:.1} KiB HTTP/2 (100), answered meanwhile: {answered_early}; base {:.1} MiB",
        kib(base, with_h1, h1_count),
        h1_count,
        kib(with_h1, with_h2, h2.len()),
        h2.len(),
        kib(warmed, with_h1_waiting, 250),
        kib(with_h1_waiting, with_h2_waiting, 100),
        base as f64 / MIB
    )
}

/// What an idle HTTP/2 connection costs after what it did once: 300 connections each after one
/// request, after 100 requests at once, after one upload of 1 MiB, and HTTP/1.1 after an upload.
async fn high_water(router: &Router, tls: TlsOptions) -> String {
    let settle = || tokio::time::sleep(Duration::from_secs(3));
    let memory = || router.cgroup().and_then(|d| Memory::of(&d)).unwrap_or_default();
    let mut lines = Vec::new();
    let mut open = Vec::new();
    let mut open_h1 = Vec::new();
    settle().await;
    for (n, what) in ["one request", "100 requests at once", "an upload of 1 MiB", "HTTP/1.1: an upload of 1 MiB"]
        .into_iter()
        .enumerate()
    {
        let before = memory();
        let mut done = 0;
        for i in 0..300u32 {
            let from = IpAddr::V4(Ipv4Addr::new(127, 0, 8 + n as u8, (i % 200) as u8 + 1));
            if n == 3 {
                let Ok(mut c) = H1::tls_from(from, router.https, HOST, &tls).await else { continue };
                let req = client::request(Method::POST, HOST, "/sink").body(RepeatBody::new(1 << 20).boxed()).unwrap();
                done += u32::from(c.send(req).await.is_ok_and(|r| r.status == 200));
                open_h1.push(c);
                continue;
            }
            let Ok(c) = H2::tls_from(from, router.https, HOST, &tls).await else { continue };
            let mut asked = Vec::new();
            for _ in 0..if n == 1 { 100 } else { 1 } {
                let mut s = c.handle();
                asked.push(tokio::spawn(async move {
                    let (method, path, body) = match n {
                        2 => (Method::POST, "/sink", RepeatBody::new(1 << 20).boxed()),
                        _ => (Method::GET, "/", client::no_body()),
                    };
                    let r = s.send_request(H2::request(method, HOST, path).body(body).unwrap()).await.ok()?;
                    let ok = r.status() == 200;
                    r.into_body().collect().await.ok()?;
                    Some(ok)
                }));
            }
            let mut ok = true;
            for a in asked {
                ok &= a.await.ok().flatten() == Some(true);
            }
            done += u32::from(ok);
            open.push(c);
        }
        settle().await;
        let after = memory();
        let kib = |a: u64, b: u64| b.saturating_sub(a) as f64 / 1024.0 / 300.0;
        lines.push(format!(
            "{what}: {:.1} KiB each ({:.1} anon, {:.1} sock; {done} of 300 done)",
            kib(before.current, after.current),
            kib(before.anon, after.anon),
            kib(before.sock, after.sock)
        ));
    }
    drop((open, open_h1));
    format!("an idle connection after {}", lines.join("; after "))
}

/// Reads `n` bytes of the answer to `GET /big` on a raw HTTP/1.1 TLS connection, then holds it
/// unread until `end`.
async fn read_then_stall(
    from: IpAddr,
    https: SocketAddr,
    tls: &TlsOptions,
    n: usize,
    end: Instant,
    reached: &AtomicU64,
) -> Result<(), String> {
    let mut s = client::tls_connect_from(Some(from), https, HOST, tls).await.map_err(|e| format!("connect: {e}"))?;
    let head = format!("GET /big HTTP/1.1\r\nhost: {HOST}\r\n\r\n");
    s.write_all(head.as_bytes()).await.map_err(|e| format!("write: {}", e.kind()))?;
    let mut buf = vec![0u8; 64 << 10];
    let mut read = 0;
    while read < n {
        match tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf)).await {
            Ok(Ok(0)) => return Err("closed while reading".into()),
            Ok(Ok(k)) => read += k,
            Ok(Err(e)) => return Err(format!("read: {}", e.kind())),
            Err(_) => return Err("no answer within 10 s".into()),
        }
    }
    reached.fetch_add(1, Ordering::Relaxed);
    let _ = tokio::time::timeout(end.saturating_duration_since(Instant::now()), std::future::pending::<()>()).await;
    drop(s);
    Ok(())
}

/// 64 connections from two addresses read 16 MiB of a 1 GiB answer and stop reading.
async fn stalled(https: SocketAddr, tls: TlsOptions, end: Instant) -> String {
    let tally = Tally::default();
    let mut tasks = Vec::new();
    for i in 0..64u8 {
        let (tls, tally) = (tls.clone(), tally.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 0, if i % 2 == 0 { 1 } else { 3 }));
        tasks.push(tokio::spawn(async move {
            match read_then_stall(from, https, &tls, 16 << 20, end, &AtomicU64::new(0)).await {
                Ok(()) => tally.add("held to the end"),
                Err(e) => tally.add(e),
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("64 connections read 16 MiB of a large answer and stop: {}", tally.line())
}

/// As many requests as the budget allows (`memory / 4 / REQUEST_HEAD_COST`) from four addresses,
/// half over HTTP/1.1, half as streams of HTTP/2 connections; each reads 1 MiB and stops. What
/// the router holds for them, per request.
async fn stalled_budget(router: &Router, tls: TlsOptions, end: Instant, memory_mb: u64) -> String {
    let n = ((memory_mb << 20) / 4 / REQUEST_HEAD_COST) as usize;
    let anon = || router.cgroup().and_then(|d| Memory::of(&d)).map_or((0, 0), |m| (m.anon, m.sock));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (base_anon, base_sock) = anon();
    let tally = Tally::default();
    let https = router.https;
    // Requests stalled so far, over HTTP/1.1 (a connection each) and HTTP/2.
    let (h1_stalled, h2_stalled) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let mut tasks = Vec::new();
    for i in 0..n / 2 {
        let (tls, tally, reached) = (tls.clone(), tally.clone(), h1_stalled.clone());
        let from = IpAddr::V4(Ipv4Addr::new(127, 0, 0, [1, 3, 4, 5][i % 4]));
        tasks.push(tokio::spawn(async move {
            match read_then_stall(from, https, &tls, 1 << 20, end, &reached).await {
                Ok(()) => tally.add("HTTP/1.1 held"),
                Err(e) => tally.add(format!("HTTP/1.1 {e}")),
            }
        }));
    }
    // HTTP/2: 16 connections, the streams spread over them.
    let mut conns = Vec::new();
    for _ in 0..16 {
        if let Ok(c) = H2::tls(https, HOST, &tls).await {
            conns.push(c);
        }
    }
    for i in 0..(n - n / 2) {
        let Some(c) = conns.get(i % conns.len().max(1)) else { break };
        let (mut sender, tally, reached) = (c.handle(), tally.clone(), h2_stalled.clone());
        tasks.push(tokio::spawn(async move {
            let req = H2::request(Method::GET, HOST, "/big").body(client::no_body()).unwrap();
            let round = async {
                let r = sender.send_request(req).await.map_err(|e| format!("request: {e}"))?;
                if r.status() != 200 {
                    return Err(format!("status {}", r.status().as_u16()));
                }
                let mut body = r.into_body();
                let mut read = 0;
                while read < 1 << 20 {
                    match tokio::time::timeout(Duration::from_secs(10), body.frame()).await {
                        Ok(Some(Ok(f))) => read += f.data_ref().map_or(0, Bytes::len),
                        _ => return Err("the stream ended".to_owned()),
                    }
                }
                // Held, not read.
                reached.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(end.saturating_duration_since(Instant::now())).await;
                drop(body);
                Ok(())
            };
            match round.await {
                Ok(()) => tally.add("HTTP/2 held"),
                Err(e) => tally.add(format!("HTTP/2 {e}")),
            }
        }));
    }
    // Once all have read their 1 MiB and stopped.
    tokio::time::sleep(end.saturating_duration_since(Instant::now()) / 2).await;
    let (anon_now, sock_now) = anon();
    let (h1, h2) = (h1_stalled.load(Ordering::Relaxed), h2_stalled.load(Ordering::Relaxed));
    for t in tasks {
        let _ = t.await;
    }
    let h2_conns = conns.len() as u64;
    drop(conns);
    // Less what their connections cost idle (HTTP/1.1: one each).
    let connections = (h1 + h2_conns) * CONNECTION_COST;
    let held = (h1 + h2).max(1) as f64;
    let per = |a: u64, b: u64, less: u64| b.saturating_sub(a).saturating_sub(less) as f64 / 1024.0 / held;
    format!(
        "{n} asked from four addresses: {}; {h1} HTTP/1.1 and {h2} HTTP/2 stalled at the measurement; per stalled request, less its connection: {:.1} KiB anon, {:.1} KiB sock",
        tally.line(),
        per(base_anon, anon_now, connections),
        per(base_sock, sock_now, 0)
    )
}

/// The CPU time of a cgroup so far.
fn cpu_usec(dir: &str) -> u64 {
    let stat = std::fs::read_to_string(format!("{dir}/cpu.stat")).unwrap_or_default();
    stat.lines().find_map(|l| l.strip_prefix("usage_usec ")?.trim().parse().ok()).unwrap_or(0)
}

/// One 100 MB download over HTTP/1.1 (TLS), read as fast as the client can.
async fn download_speed(router: &Router, tls: TlsOptions) -> String {
    const SIZE: u64 = 100_000_000;
    let cpu = || router.cgroup().map_or(0, |d| cpu_usec(&d));
    let mut s = client::tls_connect_from(Some(ATTACKER), router.https, HOST, &tls).await.expect("connect");
    let (t, before) = (Instant::now(), cpu());
    let head = format!("GET /bytes/{SIZE} HTTP/1.1\r\nhost: {HOST}\r\nconnection: close\r\n\r\n");
    s.write_all(head.as_bytes()).await.expect("write");
    let mut buf = vec![0u8; 256 << 10];
    let mut read = 0u64;
    while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(30), s.read(&mut buf)).await {
        if n == 0 {
            break;
        }
        read += n as u64;
    }
    let secs = t.elapsed().as_secs_f64();
    let cpu_ms = cpu().saturating_sub(before) as f64 / 1000.0;
    let h1 = format!(
        "100 MB download over HTTP/1.1: {:.1} MB read, {secs:.1} s, {:.1} MB/s, router CPU {cpu_ms:.0} ms",
        read as f64 / 1e6,
        read as f64 / 1e6 / secs
    );
    drop(s);
    let mut c = H2::tls(router.https, HOST, &tls).await.expect("HTTP/2 connection");
    let (t, before) = (Instant::now(), cpu());
    let req = H2::request(Method::GET, HOST, &format!("/bytes/{SIZE}")).body(client::no_body()).unwrap();
    let mut body = c.start(req).await.expect("HTTP/2 download").into_body();
    let mut read = 0u64;
    while let Ok(Some(Ok(frame))) = tokio::time::timeout(Duration::from_secs(30), body.frame()).await {
        read += frame.data_ref().map_or(0, |d| d.len() as u64);
    }
    let secs = t.elapsed().as_secs_f64();
    let cpu_ms = cpu().saturating_sub(before) as f64 / 1000.0;
    format!(
        "{h1}; over HTTP/2: {:.1} MB read, {secs:.1} s, {:.1} MB/s, router CPU {cpu_ms:.0} ms",
        read as f64 / 1e6,
        read as f64 / 1e6 / secs
    )
}

/// The app alone, on `ip` (for `--veth`): prints its address, serves until killed.
async fn serve_app(ip: IpAddr) {
    let app = Upstream::start_on(ip, app()).await;
    println!("{}", app.addr);
    std::future::pending::<()>().await;
}

/// One transfer of 100 MB through the router at `target` (for `--veth`): `h1-down`, `h2-down`,
/// `h1-up`, `h2-up`. Prints one line.
async fn veth_client(mode: &str, target: SocketAddr, ca: Vec<u8>) -> String {
    const SIZE: u64 = 100_000_000;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.into()).expect("CA");
    let tls = TlsOptions::new(Arc::new(roots));
    let limit = Duration::from_secs(180);
    let t = Instant::now();
    let moved: u64 = match mode {
        "h1-down" => {
            let mut s = client::tls_connect(target, HOST, &tls).await.expect("connect");
            let head = format!("GET /bytes/{SIZE} HTTP/1.1\r\nhost: {HOST}\r\nconnection: close\r\n\r\n");
            s.write_all(head.as_bytes()).await.expect("write");
            let mut buf = vec![0u8; 256 << 10];
            let mut read = 0u64;
            while let Ok(Ok(n)) = tokio::time::timeout(limit, s.read(&mut buf)).await {
                if n == 0 {
                    break;
                }
                read += n as u64;
            }
            read
        }
        "h2-down" => {
            let mut c = H2::tls(target, HOST, &tls).await.expect("HTTP/2 connection");
            let req = H2::request(Method::GET, HOST, &format!("/bytes/{SIZE}")).body(client::no_body()).unwrap();
            let mut body = c.start(req).await.expect("HTTP/2 download").into_body();
            let mut read = 0u64;
            while let Ok(Some(Ok(frame))) = tokio::time::timeout(limit, body.frame()).await {
                read += frame.data_ref().map_or(0, |d| d.len() as u64);
            }
            read
        }
        "h1-up" => {
            let mut s = client::tls_connect(target, HOST, &tls).await.expect("connect");
            let head =
                format!("POST /sink HTTP/1.1\r\nhost: {HOST}\r\ncontent-length: {SIZE}\r\nconnection: close\r\n\r\n");
            s.write_all(head.as_bytes()).await.expect("write");
            let chunk = vec![b'x'; 256 << 10];
            let mut sent = 0u64;
            while sent < SIZE {
                let n = (SIZE - sent).min(chunk.len() as u64) as usize;
                s.write_all(&chunk[..n]).await.expect("upload");
                sent += n as u64;
            }
            s.flush().await.expect("flush");
            let head = tokio::time::timeout(limit, client::read_head(&mut s)).await.expect("answer").expect("answer");
            if head.starts_with("HTTP/1.1 200") { sent } else { 0 }
        }
        "h2-up" => {
            let mut c = H2::tls(target, HOST, &tls).await.expect("HTTP/2 connection");
            let req = H2::request(Method::POST, HOST, "/sink").body(RepeatBody::new(SIZE).boxed()).unwrap();
            let r = c.send(req).await.expect("upload");
            if r.status == 200 { SIZE } else { 0 }
        }
        other => panic!("unknown client mode {other}"),
    };
    let secs = t.elapsed().as_secs_f64();
    format!("{mode} {:.1} MB, {secs:.2} s, {:.1} MB/s", moved as f64 / 1e6, moved as f64 / 1e6 / secs)
}

/// One 50 MB upload over HTTP/2 to an app that reads as fast as it can.
async fn upload_speed(https: SocketAddr, tls: TlsOptions) -> String {
    const SIZE: u64 = 50_000_000;
    let mut c = H2::tls(https, HOST, &tls).await.expect("HTTP/2 connection");
    let t = Instant::now();
    let req = H2::request(Method::POST, HOST, "/sink").body(RepeatBody::new(SIZE).boxed()).unwrap();
    let r = c.send(req).await.expect("upload");
    let s = t.elapsed().as_secs_f64();
    format!("50 MB upload over HTTP/2: status {}, {:.1} s, {:.1} MB/s", r.status, s, SIZE as f64 / 1e6 / s)
}

#[tokio::main]
async fn main() {
    oxarium_http_router_testkit::init_crypto();
    let argv: Vec<String> = std::env::args().collect();
    match argv.get(1).map(String::as_str) {
        Some("--serve-app") => return serve_app(argv[2].parse().expect("--serve-app IP")).await,
        Some("--client") => {
            let ca = std::fs::read(&argv[4]).expect("CA file");
            println!("{}", veth_client(&argv[2], argv[3].parse().expect("ADDR"), ca).await);
            return;
        }
        _ => {}
    }
    let args = args();
    let fleet = TestPki::new();
    let sites = TestPki::with_name("Oxarium Attack Public CA");
    let cp = FakeCp::start(&fleet).await;
    // With --veth the app runs in its namespace (its first line is its address); in-process otherwise.
    // Kept until the end: the app's process (killed on drop) or the app itself.
    let (app_addr, _app_process, app) = match &args.veth {
        Some(v) => {
            let ip = v.app_ip.to_string();
            let mut child = Veth::command(&v.app_ns, &["--serve-app", &ip])
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("the app in its namespace");
            let mut out = tokio::io::BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            tokio::io::AsyncBufReadExt::read_line(&mut out, &mut line).await.expect("the app's address");
            (line.trim().parse::<SocketAddr>().expect("the app's address"), Some((child, out)), None)
        }
        None => {
            let app = Upstream::start(app()).await;
            (app.addr, None, Some(app))
        }
    };
    let ca_file = std::env::temp_dir().join(format!("oxarium-http-router-attack-ca-{}.der", std::process::id()));
    std::fs::write(&ca_file, sites.ca_der()).unwrap();
    let wildcard = sites.site(&["*.apps.oxarium.test"]);
    cp.update(|r| {
        r.certificate(CertSpec::new("wild", &["*.apps.oxarium.test"], &wildcard));
        // No limit of the service's own: the caps under test are the router's.
        let mut service =
            ServiceSpec::new("attack", "env-a", "attack").upstream(UpstreamSpec::running("attack-1", app_addr));
        service.max_requests = None;
        r.service(service);
        r.host(HOST, "attack", Some("wild"));
        r.analytics = Some(("2026-12-13".into(), "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq80=".into()));
        let events = ServiceSpec::new("events", "env-a", "events").analytics("proj-events", None);
        r.service(events.upstream(UpstreamSpec::running("events-1", app_addr)));
        r.host(EVENTS_HOST, "events", Some("wild"));
    });
    let tls = TlsOptions::new(sites.roots());
    let mut passed = true;
    for name in args.scenarios.clone() {
        let router = Router::start(&args, &cp, &fleet).await;
        // The largest anon and sock seen, and the peak of a container that dies with its cgroup
        // (every 20 ms: a router killed by its socket buffers dies within a second).
        let seen = Arc::new(Mutex::new(Memory::default()));
        let peak = Arc::new(Mutex::new(Peak::default()));
        let sampler = router.cgroup().map(|dir| {
            let (seen, peak) = (seen.clone(), peak.clone());
            tokio::spawn(async move {
                while let Some(m) = Memory::of(&dir) {
                    {
                        let tcp = tcp_mem_pages();
                        let mut p = peak.lock().unwrap();
                        p.tcp_pages_most = p.tcp_pages_most.max(tcp);
                        if m.current > p.current {
                            (p.current, p.at, p.tcp_pages) = (m.current, Some(Instant::now()), tcp);
                        }
                    }
                    {
                        let mut s = seen.lock().unwrap();
                        *s = Memory {
                            current: m.current,
                            peak: s.peak.max(m.peak),
                            oom_kills: m.oom_kills,
                            anon: s.anon.max(m.anon),
                            sock: s.sock.max(m.sock),
                        };
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        });
        let seconds = Duration::from_secs(args.seconds);
        let probing =
            !matches!(name.as_str(), "upload-speed" | "download-speed" | "request-speed" | "cost" | "high-water");
        let probe = probing.then(|| tokio::spawn(probes(router.https, tls.clone(), seconds)));
        let end = Instant::now() + seconds;
        let (https, t) = (router.https, tls.clone());
        let (note, own_ok) = match name.as_str() {
            "cost" => (cost(&router, t).await, true),
            "high-water" => (high_water(&router, t).await, true),
            "idle" => (idle(https, t, end).await, true),
            "h2" => (h2_unread(https, t, end).await, true),
            "upload" => (upload(https, t.h2(), end).await, true),
            "slow-upload" => (slow_upload(https, t, end).await, true),
            "sse" => sse(https, t, end).await,
            "oha" => oha(https, t, end).await,
            "stalled" => (stalled(https, t, end).await, true),
            "websockets" => (websockets(&router, t, end, args.memory_mb).await, true),
            "tunnels" => (tunnels(&router, t, end, args.memory_mb, "/ws-quiet", false).await, true),
            "tunnels-beside" => (tunnels(&router, t, end, args.memory_mb, "/ws-quiet", true).await, true),
            "tunnels-unread" => (tunnels(&router, t, end, args.memory_mb, "/ws", false).await, true),
            "tunnels-echo" => (tunnels(&router, t, end, args.memory_mb, "/ws-echo", false).await, true),
            "tunnels-unread-beside" => (tunnels(&router, t, end, args.memory_mb, "/ws", true).await, true),
            "stalled-budget" => (stalled_budget(&router, t, end, args.memory_mb).await, true),
            "windows" => (windows(https, t.h2(), end, args.memory_mb).await, true),
            "beside" => beside(https, t.h2(), end, args.memory_mb, false).await,
            "echo" => beside(https, t.h2(), end, args.memory_mb, true).await,
            "events" => (events(https, t, end).await, true),
            "small-frames" => (small_frames(https, t.h2(), end, args.memory_mb).await, true),
            "untaken" => (untaken(https, t.h2(), end, args.memory_mb).await, true),
            "drip" => (drip(https, t.h2(), end).await, true),
            "early" => (early(https, t.h2(), end).await, true),
            "unended" => (unended(https, t.h2(), end, args.memory_mb).await, true),
            "left-behind" => (left_behind(https, t, end).await, true),
            "fields" => (fields(https, t.h2(), end, args.memory_mb, false).await, true),
            "fields-at-once" => (fields(https, t.h2(), end, args.memory_mb, true).await, true),
            "open-heads" => (open_heads(https, t, end, args.memory_mb, false, false, false).await, true),
            "open-blocks" => (open_heads(https, t, end, args.memory_mb, true, false, false).await, true),
            "open-fields" => (open_heads(https, t, end, args.memory_mb, true, true, false).await, true),
            "open-heads-beside" => (open_heads(https, t, end, args.memory_mb, false, false, true).await, true),
            "open-blocks-beside" => (open_heads(https, t, end, args.memory_mb, true, false, true).await, true),
            "open-fields-beside" => (open_heads(https, t, end, args.memory_mb, true, true, true).await, true),
            "heads" => (heads(https, t.h2(), end).await, true),
            "bursts" => (bursts(https, t.h2(), end, args.memory_mb).await, true),
            "upload-speed" | "download-speed" if args.veth.is_some() => {
                let v = args.veth.as_ref().unwrap();
                let modes = if name == "upload-speed" { ["h1-up", "h2-up"] } else { ["h1-down", "h2-down"] };
                let mut lines = Vec::new();
                for mode in modes {
                    let cpu = || router.cgroup().map_or(0, |d| cpu_usec(&d));
                    let before = cpu();
                    let target = router.https.to_string();
                    let ca = ca_file.display().to_string();
                    let out = Veth::command(&v.client_ns, &["--client", mode, &target, &ca])
                        .output()
                        .await
                        .expect("the client in its namespace");
                    let cpu_ms = cpu().saturating_sub(before) as f64 / 1000.0;
                    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                    lines.push(format!("{text}, router CPU {cpu_ms:.0} ms"));
                }
                (lines.join("; "), true)
            }
            "request-speed" => match &app {
                Some(app) => request_speed(&router, app, &t, args.seconds, args.only.as_deref()).await,
                None => ("not with --veth".to_owned(), false),
            },
            "upload-speed" => (upload_speed(https, t.h2()).await, true),
            "download-speed" => (download_speed(&router, t).await, true),
            other => (format!("unknown scenario {other}"), false),
        };
        let probes = match probe {
            Some(p) => p.await.unwrap_or_default(),
            None => Probes { ok: 1, ..Probes::default() },
        };
        let health = router.health().await;
        let alive = router.alive() && health.is_some();
        if let Some(s) = sampler {
            s.abort();
        }
        let seen = *seen.lock().unwrap();
        let memory = match router.cgroup().and_then(|d| Memory::of(&d)) {
            Some(m) => {
                Memory { peak: m.peak.max(seen.peak), anon: m.anon.max(seen.anon), sock: m.sock.max(seen.sock), ..m }
            }
            None => seen,
        };
        let ok = own_ok && probes.failed.is_empty() && probes.ok > 0 && alive && memory.oom_kills == 0;
        passed &= ok;
        let mut lat = probes.latencies_ms.clone();
        lat.sort_by(f64::total_cmp);
        let ended = if alive {
            String::new()
        } else {
            format!(" ({})", router.inspect("exit {{.State.ExitCode}}, OOM-killed {{.State.OOMKilled}}"))
        };
        let overloaded = health.as_ref().map_or(0, |h| h["overloaded"].as_u64().unwrap_or(0));
        let peak = *peak.lock().unwrap();
        let near = peak.at.and_then(|at| probes.p99_near(at)).map_or("-".to_owned(), |p| format!("{p:.0} ms"));
        let at_peak = format!(
            "at the peak: machine TCP mem {} pages ({} at most), normal client p99 {near}",
            peak.tcp_pages, peak.tcp_pages_most
        );
        println!(
            "attack {name}: {} | normal client {} ok, {} failed, p50 {:.0} ms, p99 {:.0} ms | router {}{ended}, peak {:.1} of {} MiB (anon {:.1}, sock {:.1}), oom kills {}, overloaded {overloaded} | {at_peak} | {note}",
            if ok { "PASS" } else { "FAIL" },
            probes.ok,
            probes.failed.len(),
            percentile(&lat, 0.50),
            percentile(&lat, 0.99),
            if alive { "alive" } else { "DEAD" },
            memory.peak as f64 / MIB,
            args.memory_mb + args.kernel_mb,
            memory.anon as f64 / MIB,
            memory.sock as f64 / MIB,
            memory.oom_kills,
        );
        for f in probes.failed.iter().take(5) {
            println!("  normal client failed: {f}");
        }
        router.stop();
    }
    std::process::exit(i32::from(!passed));
}
