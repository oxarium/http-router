//! How a router leaves when another one took over on its ports: nobody's connection ends without the answer it
//! was opened for.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use oxarium_http_router_testkit::client::{self, H1, H2, TlsOptions};
use oxarium_http_router_testkit::upstream::{Upstream, echo, ws_echo};

use crate::harness::{Stack, eventually};
use crate::streaming::{ws_handshake, ws_roundtrip};

/// A stop may take this long, as on a node; the other tests' routers have 100 ms.
const GRACE: (&str, &str) = ("OXARIUM_HTTP_ROUTER_SHUTDOWN_GRACE_MS", "9000");

/// Stops the router as its process does on SIGTERM and returns once that has begun; the task says how long the
/// whole stop took.
async fn stop(stack: &Stack) -> JoinHandle<Duration> {
    let (router, began) = (stack.router.clone(), Instant::now());
    let stopped = tokio::spawn(async move {
        oxarium_http_router::shutdown(&router).await;
        began.elapsed()
    });
    eventually("the stop to begin", Duration::from_secs(5), || async { stack.router.shutting_down() }).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    stopped
}

/// A client opened a connection and its request is still on the way, or the handshake is not even done. Closed at
/// that moment the client gets no answer at all, and not every client tries again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_opened_before_the_stop_gets_its_answer() {
    let stack = Stack::start(&[GRACE]).await;
    let app = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", app.addr).await;
    let mut h1 = stack.h1(&host).await;
    let mut h2 = stack.h2(&host).await;
    let mut plain = H1::plain(stack.http, None).await.unwrap();
    let tcp = client::tcp_connect(stack.https, None).await.unwrap();
    let silent = stack.h1(&host).await;

    let stopped = stop(&stack).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let answer = h1.get(&host, "/").await.unwrap();
    assert_eq!((answer.status, answer.header("connection")), (200, Some("close")));
    assert_eq!(h2.get(&host, "/").await.unwrap().status, 200);
    let answer = plain.get(&host, "/").await.unwrap();
    assert_eq!((answer.status, answer.header("connection")), (308, Some("close")));
    let tls = client::tls_over(tcp, &host, &stack.tls()).await.unwrap();
    let answer = H1::over(tls).await.get(&host, "/").await.unwrap();
    assert_eq!((answer.status, answer.header("connection")), (200, Some("close")));

    // One that brings nothing is closed, and the router ends long before its time is up.
    let took = stopped.await.unwrap();
    assert!(took < Duration::from_secs(5), "the stop took {took:?}");
    eventually("the silent connection to be closed", Duration::from_secs(1), || async { silent.is_closed() }).await;
}

/// A keep-alive connection may bring one more request; its answer says that it was the last. An idle one is closed
/// soon.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_used_connection_has_a_last_answer() {
    let stack = Stack::start(&[GRACE]).await;
    let app = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", app.addr).await;
    let (mut busy, mut idle) = (stack.h1(&host).await, stack.h1(&host).await);
    for conn in [&mut busy, &mut idle] {
        let answer = conn.get(&host, "/").await.unwrap();
        assert_eq!((answer.status, answer.header("connection")), (200, None));
    }

    let stopped = stop(&stack).await;
    let answer = busy.get(&host, "/").await.unwrap();
    assert_eq!((answer.status, answer.header("connection")), (200, Some("close")));
    let took = stopped.await.unwrap();
    assert!(took < Duration::from_millis(1500), "the stop took {took:?}");
    eventually("both connections to be closed", Duration::from_secs(1), || async {
        busy.is_closed() && idle.is_closed()
    })
    .await;
}

/// The answer to an upgrade keeps its own `connection` header.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_websocket_opened_at_the_stop_is_one() {
    let stack = Stack::start(&[GRACE]).await;
    let app = Upstream::start(ws_echo("ws")).await;
    let host = stack.app("chat", app.addr).await;
    let mut tls = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    let _stopped = stop(&stack).await;
    ws_handshake(&mut tls, &host).await;
    ws_roundtrip(&mut tls, b"hello").await;
}

/// An open WebSocket has its place among the connections, but a stop does not wait for its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_does_not_wait_for_a_websocket() {
    let stack = Stack::start(&[GRACE]).await;
    let app = Upstream::start(ws_echo("ws")).await;
    let host = stack.app("chat", app.addr).await;
    let mut tls = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    ws_handshake(&mut tls, &host).await;
    ws_roundtrip(&mut tls, b"hello").await;
    let took = stop(&stack).await.await.unwrap();
    assert!(took < Duration::from_secs(2), "the stop took {took:?}");
    assert_eq!(stack.router.connections.used(), 1);
}

/// The process ends when the stop returns. By then its ports are closed and the connections they accepted are
/// counted. On one thread, so that nothing else runs between the two.
#[tokio::test]
async fn a_stop_closes_the_ports_before_it_counts() {
    let stack = Stack::start(&[GRACE]).await;
    oxarium_http_router::shutdown(&stack.router).await;
    for addr in [stack.https, stack.http, stack.internal] {
        let refused = std::net::TcpStream::connect(addr).err().map(|e| e.kind());
        assert_eq!(refused, Some(std::io::ErrorKind::ConnectionRefused), "{addr}");
    }
}

/// Where visitors reach the router, whichever one it is at the moment.
#[derive(Clone)]
struct Doors {
    https: SocketAddr,
    http: SocketAddr,
    internal: SocketAddr,
    host: String,
    tls: TlsOptions,
}

/// The ways to ask: HTTP/1.1 and HTTP/2 over TLS, plain HTTP (answered with a redirect) and an instance's call to
/// a service of its own environment.
const WAYS: [(&str, u16); 4] = [("HTTP/1.1", 200), ("HTTP/2", 200), ("plain", 308), ("internal", 200)];

impl Doors {
    /// One request on a connection of its own; `Err` says why it has no proper answer.
    async fn visit(&self, way: usize) -> Result<(), String> {
        let (name, want) = WAYS[way];
        let host = self.host.as_str();
        let refused = |e: std::io::Error| format!("{name}: no connection: {e}");
        let answer = match way {
            0 => H1::tls(self.https, host, &self.tls).await.map_err(refused)?.get(host, "/").await,
            1 => H2::tls(self.https, host, &self.tls).await.map_err(refused)?.get(host, "/").await,
            2 => H1::plain(self.http, None).await.map_err(refused)?.get(host, "/").await,
            _ => {
                let from = Some("127.0.0.2".parse().unwrap());
                H1::plain(self.internal, from).await.map_err(refused)?.get("alpha.internal", "/").await
            }
        };
        match answer {
            Ok(answer) if answer.status == want => Ok(()),
            Ok(answer) => Err(format!("{name}: {}", answer.status)),
            Err(e) => Err(format!("{name}: {e}")),
        }
    }
}

/// Routers take over from each other on the same ports, as in an upgrade, while clients open a new connection for
/// every request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routers_that_replace_each_other_lose_no_request() {
    // A connection that waits at a closed listener moves to the other router only with this (the node's agent sets
    // it); without it the kernel resets the few that come in the last microseconds.
    if !std::fs::read_to_string("/proc/sys/net/ipv4/tcp_migrate_req").is_ok_and(|v| v.trim() == "1") {
        assert!(std::env::var_os("CI").is_none(), "this test needs net.ipv4.tcp_migrate_req=1");
        eprintln!("not run: net.ipv4.tcp_migrate_req is not 1");
        return;
    }
    let mut stack = Stack::start(&[GRACE]).await;
    let app = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", app.addr).await;
    stack
        .update(|r| {
            r.environment("env-a", &["127.0.0.2"]);
        })
        .await;
    let doors = Doors { https: stack.https, http: stack.http, internal: stack.internal, host, tls: stack.tls() };

    let over = Arc::new(AtomicBool::new(false));
    let answered = Arc::new(AtomicUsize::new(0));
    let lost = Arc::new(Mutex::new(Vec::new()));
    let visitors: Vec<_> = (0..12)
        .map(|n| {
            let (doors, over, answered, lost) = (doors.clone(), over.clone(), answered.clone(), lost.clone());
            tokio::spawn(async move {
                while !over.load(Ordering::Relaxed) {
                    match doors.visit(n % WAYS.len()).await {
                        Ok(()) => _ = answered.fetch_add(1, Ordering::Relaxed),
                        Err(why) => lost.lock().unwrap().push(why),
                    }
                }
            })
        })
        .collect();
    for _ in 0..10 {
        let next = stack.beside(&[GRACE]).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let old = std::mem::replace(&mut stack.router, next);
        oxarium_http_router::shutdown(&old).await;
    }
    over.store(true, Ordering::Relaxed);
    for visitor in visitors {
        visitor.await.unwrap();
    }

    let (answered, lost) = (answered.load(Ordering::Relaxed), lost.lock().unwrap());
    assert!(
        lost.is_empty(),
        "{} of {} got no answer: {:?}",
        lost.len(),
        answered + lost.len(),
        &lost[..lost.len().min(8)]
    );
    assert!(answered > 500, "only {answered} requests");
}
