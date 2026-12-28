//! Apps that are ended from outside, out of memory for example. The network of an app is in its sandbox: its connections
//! end with it, and nobody is told. Here each app has an address of its own on this machine, and the firewall drops what
//! goes there or comes from there, so these change the firewall, with `sudo`: `cargo test --test integration -- --ignored`.

use std::net::SocketAddr;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::Method;
use oxarium_http_router_testkit::client::{self, H1};
use oxarium_http_router_testkit::upstream::ws_accept;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::harness::{Stack, eventually};
use crate::streaming::ws_handshake;

/// Longer than anything here may take: what is not over by then is a number, too.
const PATIENCE: Duration = Duration::from_secs(90);

fn iptables(args: &[&str]) -> String {
    let done = Command::new("sudo").args(["-n", "iptables", "-w"]).args(args).output().expect("sudo");
    assert!(done.status.success(), "iptables {args:?}: {}", String::from_utf8_lossy(&done.stderr));
    String::from_utf8_lossy(&done.stdout).into_owned()
}

/// A rule of this machine's firewall, for as long as this lives.
struct Rule(Vec<&'static str>);

impl Rule {
    fn new(rule: &[&'static str]) -> Self {
        iptables(&[&["-I", "INPUT"][..], rule].concat());
        Self(rule.to_vec())
    }
}

impl Drop for Rule {
    fn drop(&mut self) {
        iptables(&[&["-D", "INPUT"][..], &self.0[..]].concat());
    }
}

/// An app that takes what comes and answers nothing, until it has been started again.
struct App {
    ip: &'static str,
    addr: SocketAddr,
    /// The connections of its first start, each with a request that it has read.
    taken: Arc<Mutex<Vec<TcpStream>>>,
    again: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
}

impl App {
    async fn start(ip: &'static str) -> Self {
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Self { ip, addr, taken: Arc::default(), again: Arc::default(), connections: Arc::default() };
        let (taken, again, connections) = (app.taken.clone(), app.again.clone(), app.connections.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                connections.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(Self::serve(stream, taken.clone(), again.clone()));
            }
        });
        app
    }

    async fn serve(mut stream: TcpStream, taken: Arc<Mutex<Vec<TcpStream>>>, again: Arc<AtomicBool>) {
        let mut seen = Vec::new();
        while stream.read_buf(&mut seen).await.is_ok_and(|n| n > 0) {
            let text = String::from_utf8_lossy(&seen).to_ascii_lowercase();
            let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
            if head.starts_with("post ") && body != "x=1" {
                continue;
            }
            if again.load(Ordering::SeqCst) {
                stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await.unwrap();
                seen.clear();
                continue;
            }
            if head.contains("upgrade: websocket") {
                let accept = ws_accept("dGhlIHNhbXBsZSBub25jZQ==");
                let answer = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
                     sec-websocket-accept: {accept}\r\n\r\n"
                );
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
            taken.lock().unwrap().push(stream);
            return;
        }
    }

    async fn has_taken(&self, requests: usize) {
        let taken = || async { self.taken.lock().unwrap().len() == requests };
        eventually("the app to have the requests", Duration::from_secs(20), taken).await;
    }

    /// Ends it as the kernel does: at once it knows nothing any more, and nobody hears of that. It is off the network
    /// for as long as the rules live.
    fn end(&self) -> [Rule; 2] {
        let rules = [Rule::new(&["-s", self.ip, "-j", "DROP"]), Rule::new(&["-d", self.ip, "-j", "DROP"])];
        for stream in self.taken.lock().unwrap().drain(..) {
            socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO)).unwrap();
        }
        rules
    }
}

/// The status of an answer, 0 if there was none, and when it came.
async fn answer(mut visitor: H1, method: Method, host: String) -> (u16, Instant) {
    let body = if method == Method::POST { client::body("x=1") } else { client::no_body() };
    let request = client::request(method, &host, "/").body(body).unwrap();
    let answer = tokio::time::timeout(PATIENCE, visitor.send(request)).await;
    (answer.map_or(0, |answer| answer.unwrap().status), Instant::now())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "changes the firewall of this machine, with sudo: CI runs it"]
async fn what_an_app_had_taken_when_it_was_ended_waits_only_until_it_is_back() {
    let stack = Stack::start(&[]).await;
    let app = App::start("127.0.0.77").await;
    let host = stack.app("ended", app.addr).await;
    let mut socket = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    ws_handshake(&mut socket, &host).await;
    let page = tokio::spawn(answer(stack.h1(&host).await, Method::GET, host.clone()));
    let form = tokio::spawn(answer(stack.h1(&host).await, Method::POST, host.clone()));
    app.has_taken(3).await;

    let (ended, off) = (Instant::now(), app.end());
    tokio::time::sleep(Duration::from_secs(2)).await;
    app.again.store(true, Ordering::SeqCst);
    drop(off);
    let over = tokio::time::timeout(PATIENCE, socket.read_to_end(&mut Vec::new())).await.is_ok();
    let socket = ended.elapsed();
    let ((page, page_at), (form, form_at)) = (page.await.unwrap(), form.await.unwrap());
    let (page_at, form_at) = (page_at - ended, form_at - ended);
    eprintln!("ended, and back after 2 s: the page {page} after {page_at:.1?}, the form {form} after {form_at:.1?}");
    eprintln!("ended, and back after 2 s: the WebSocket closed: {over}, after {socket:.1?}");
    // A page is asked for again, what is sent only once is not.
    assert_eq!((page, form, over), (200, 502, true));
    for took in [page_at, form_at, socket] {
        assert!(took < Duration::from_secs(10), "{took:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "changes the firewall of this machine, with sudo: CI runs it"]
async fn a_websocket_to_an_app_that_stays_away_ends_after_a_minute() {
    let stack = Stack::start(&[]).await;
    let app = App::start("127.0.0.78").await;
    let host = stack.app("gone", app.addr).await;
    let mut socket = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    ws_handshake(&mut socket, &host).await;
    app.has_taken(1).await;
    let (ended, _off) = (Instant::now(), app.end());
    let over = tokio::time::timeout(PATIENCE, socket.read_to_end(&mut Vec::new())).await.is_ok();
    let took = ended.elapsed();
    eprintln!("ended, and never back: the WebSocket closed: {over}, after {took:.1?}");
    // Not sooner: an app that stands still for so long and goes on then has lost nobody.
    assert!(over && took > Duration::from_secs(55), "{over}, {took:?}");
}

/// The agent counts an app's connections to know whether it may sleep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "changes the firewall of this machine, with sudo: CI runs it"]
async fn an_idle_connection_ends_in_its_time_however_often_it_is_asked_about() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_UPSTREAM_IDLE_TIMEOUT_MS", "12000")]).await;
    let app = App::start("127.0.0.79").await;
    app.again.store(true, Ordering::SeqCst);
    let host = stack.app("quiet", app.addr).await;
    assert_eq!(stack.h1(&host).await.get(&host, "/").await.unwrap().status, 200);
    let answered = Instant::now();
    // Once the acknowledgement of the answer is through. The rule only counts.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let _count = Rule::new(&["-d", app.ip, "-p", "tcp", "--tcp-flags", "SYN,FIN,RST,PSH,ACK", "ACK"]);
    tokio::time::sleep(Duration::from_secs(10)).await;
    let rules = iptables(&["-v", "-x", "-n", "-L", "INPUT"]);
    let rule = rules.lines().find(|line| line.contains(app.ip)).unwrap();
    let asked: u32 = rule.split_whitespace().next().unwrap().parse().unwrap();
    let router = &stack.router;
    assert_eq!(router.pool.idle_count(), 1, "closed too early, after {:?}", answered.elapsed());
    eventually("the connection to close", PATIENCE, || async { router.pool.idle_count() == 0 }).await;
    let closed = answered.elapsed();
    let connections = app.connections.load(Ordering::SeqCst);
    eprintln!("quiet: asked {asked} times in 11 s, closed after {closed:.1?}, {connections} connection");
    // Every five seconds, on the one connection that there was.
    assert_eq!((asked, connections), (2, 1));
    assert!(closed < Duration::from_secs(18), "{closed:?}");
}
