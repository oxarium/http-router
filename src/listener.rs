//! Accept loops of the `https`, `http` and `internal` listeners and the
//! health endpoint.

use std::convert::Infallible;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::Duration;

use http::header::{CONNECTION, HeaderValue};
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::body::RespBody;
use crate::config::CLIENT_NOTSENT_LOWAT;

use crate::config::H2_SEND_BUFFER;
use crate::h2gate::{H2Gate, H2Shared};
use crate::io::{IdleStream, TightTls, Unsent};
use crate::limits::{Slot, Source};
use crate::proxy::{self, ConnInfo, Listener};
use crate::router::Router;

/// What a listener serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Https,
    Http,
    Internal,
}

/// The address a client connection is counted by: none for a trusted proxy (which carries many
/// clients).
fn source_of(router: &Router, peer: SocketAddr) -> Option<Source> {
    let ip = peer.ip().to_canonical();
    let trusted = router.config.trusted_proxies.iter().any(|net| net.contains(ip))
        || router.routes.snapshot().trusted_proxies.iter().any(|net| net.contains(ip));
    (!trusted).then(|| Source::of(ip))
}

/// Counts a client connection for its lifetime, by [`source_of`].
fn take_slot(router: &Router, peer: SocketAddr) -> Option<Slot> {
    router.connections.take(source_of(router, peer), 1)
}

/// Resolves when shutdown begins.
async fn stopping(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stopping| *stopping).await;
}

/// How long a stopping router goes on with an HTTP/1.1 connection that is idle: the client's next request may be
/// on its way already. Its answer says `connection: close`.
const LEAVING: Duration = Duration::from_millis(250);

/// How long it waits for the request a connection was opened for. Closed before it comes, the client gets no
/// answer at all, and not every client tries again.
const FIRST_REQUEST: Duration = Duration::from_secs(2);

/// Resolves when the router leaves a connection: `idle` after shutdown began, or [`FIRST_REQUEST`] after it while
/// the connection has not brought a request.
async fn leaving(shutdown: &mut watch::Receiver<bool>, info: &ConnInfo, idle: Duration) {
    stopping(shutdown).await;
    tokio::time::sleep(idle).await;
    if !info.asked.load(Ordering::Relaxed) {
        tokio::time::sleep(FIRST_REQUEST.saturating_sub(idle)).await;
    }
}

/// Drives a client's connection to its end. When `leave` resolves, `close` tells it to go: the request in flight is
/// still answered.
///
/// `leave` is asked once, and after that only when shutdown has `begun`: once is enough to be woken then (a task's
/// waker stays the same), and asking takes a lock that all connections share.
async fn until_told<C: Future>(
    mut conn: Pin<&mut C>,
    begun: impl Fn() -> bool,
    leave: impl Future<Output = ()>,
    close: impl FnOnce(Pin<&mut C>),
) -> C::Output {
    // The one time counts: a task whose budget is used up would be told to come back instead, and never ask again.
    let mut leave = pin!(tokio::task::unconstrained(leave));
    let mut asked = false;
    let ended = poll_fn(|cx| {
        if let Poll::Ready(output) = conn.as_mut().poll(cx) {
            return Poll::Ready(Some(output));
        }
        if asked && !begun() {
            return Poll::Pending;
        }
        asked = true;
        leave.as_mut().poll(cx).map(|()| None)
    })
    .await;
    match ended {
        Some(output) => output,
        None => {
            close(conn.as_mut());
            conn.await
        }
    }
}

/// Accepts connections until shutdown begins. Over the connection cap, new
/// connections are closed at once.
pub async fn run(router: Arc<Router>, listener: TcpListener, kind: Kind) {
    let mut shutdown = router.subscribe_shutdown();
    loop {
        tokio::select! {
            r = listener.accept() => match r {
                Ok((stream, peer)) => serve(&router, stream, peer, kind),
                Err(e) => {
                    // EMFILE and the like: pause instead of spinning.
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
            () = stopping(&mut shutdown) => break,
        }
    }
    // Whoever waits at this listener is served here. When it closes, the kernel moves them to the router that took
    // over (`tcp_migrate_req`), but not every Linux wakes that router (the first releases of 5.15 and 6.8 do not):
    // they would wait there until the next connection comes.
    let Ok(listener) = listener.into_std() else { return };
    for _ in 0..crate::BACKLOG {
        let Ok((stream, peer)) = listener.accept() else { return };
        if stream.set_nonblocking(true).is_ok()
            && let Ok(stream) = TcpStream::from_std(stream)
        {
            serve(&router, stream, peer, kind);
        }
    }
}

/// Serves a connection in a task of its own, if there is room for it.
fn serve(router: &Arc<Router>, stream: TcpStream, peer: SocketAddr, kind: Kind) {
    let Some(slot) = take_slot(router, peer) else {
        tracing::debug!(%peer, "connection refused: too many client connections (of this address or all)");
        return;
    };
    // The watcher looks while there are connections (crate::pressure).
    router.pressure.wake();
    let tight = router.pressure.tight();
    let _ = stream.set_nodelay(true);
    // While memory is tight, what the kernel keeps unsent for a client: without it the send
    // buffer of a client that read fast and then stopped grows to tcp_wmem's 4 MiB, charged
    // to the router's container where no budget sees it. What is under way is not bounded by
    // it. In calm the kernel sizes it as it likes.
    if tight && let Err(error) = socket2::SockRef::from(&stream).set_tcp_notsent_lowat(CLIENT_NOTSENT_LOWAT) {
        tracing::warn!(%error, "cannot bound what the kernel keeps unsent for a client");
    }
    // How long sent data may stay unacknowledged (the kernel's default is about 15 minutes):
    // as long as a stream may be idle, not shorter, as a paused stream closes its window.
    let user_timeout = Some(router.config.idle_stream_timeout);
    if let Err(error) = socket2::SockRef::from(&stream).set_tcp_user_timeout(user_timeout) {
        tracing::warn!(%error, "cannot set the TCP user timeout of a client");
    }
    let (router, serving) = (router.clone(), router.serving.clone());
    tokio::spawn(async move {
        let _serving = serving;
        // The connection's until it ends, and the WebSocket's that it may become (crate::proxy).
        let place = Arc::new(slot);
        // A router that just started (a replacement next to the old one) has no hosts and no
        // certificates yet: hold the connection until the first snapshot instead of failing it.
        if !router.routes.has_snapshot() {
            router.routes.first_snapshot(FIRST_SNAPSHOT_WAIT).await;
        }
        match kind {
            Kind::Https => https_connection(router, stream, peer, &place).await,
            Kind::Http | Kind::Internal => plain_connection(router, stream, peer, kind, &place).await,
        }
    });
}

/// Longest a connection waits for the router's first routes snapshot (fleet-protocol.md).
const FIRST_SNAPSHOT_WAIT: Duration = Duration::from_secs(10);

fn h1_builder(router: &Router) -> http1::Builder {
    let config = &router.config;
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        // A complete request head must arrive within this time, also on an
        // idle keep-alive connection (slow-header attacks, idle sockets).
        .header_read_timeout(config.header_timeout)
        // The read buffer bounds the request head: a larger one is refused
        // with `431`.
        .max_buf_size(config.max_head_bytes)
        .max_headers(128);
    builder
}

async fn https_connection(router: Arc<Router>, stream: TcpStream, peer: SocketAddr, place: &Arc<Slot>) {
    let config = &router.config;
    let acceptor = TlsAcceptor::from(router.tls.clone());
    let tls = match tokio::time::timeout(config.tls_handshake_timeout, acceptor.accept(stream)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(error)) => {
            // Includes names without a certificate, and clients without SNI when no host is an address.
            tracing::debug!(%peer, %error, "TLS handshake failed");
            return;
        }
        Err(_) => {
            tracing::debug!(%peer, "TLS handshake timed out");
            return;
        }
    };
    // rustls keeps up to 64 KiB of ciphertext the socket did not take, less while memory is
    // tight; it fills only when the kernel's send buffer is full.
    let tls = TightTls::new(tls, router.pressure.clone());
    let session = tls.session();
    let sni = match session.server_name() {
        Some(sni) => sni.to_ascii_lowercase().into(),
        // Asked for by address: the certificate was the address host's.
        None => match router.routes.snapshot().address_host() {
            Some(address) => address.into(),
            None => return,
        },
    };
    let h2 = session.alpn_protocol() == Some(b"h2");
    let listener = Listener::Https { sni };
    if h2 {
        // What the client uploads is counted and bounded where it is read (crate::h2gate).
        let shared = Arc::new(H2Shared::default());
        router.register_gate(&shared);
        let source = source_of(&router, peer);
        let info = ConnInfo::new(peer, listener).with_h2(shared.clone(), source);
        let gate = H2Gate::new(tls, shared, router.requests.clone(), source, config.h2_max_streams);
        let io = TokioIo::new(IdleStream::new(gate, config.idle_stream_timeout));
        // Ended by the watcher (while memory is over), the gate fails its reads and writes and
        // hyper ends the connection.
        serve_h2(router.clone(), io, info).await;
    } else {
        let info = ConnInfo::new(peer, listener).with_place(place.clone());
        let stream = IdleStream::new(tls, config.idle_stream_timeout);
        serve_h1(&router, stream, &info, |request| proxy::handle(&router, &info, request)).await;
    }
}

async fn plain_connection(router: Arc<Router>, stream: TcpStream, peer: SocketAddr, kind: Kind, place: &Arc<Slot>) {
    let info = ConnInfo::new(peer, Listener::Internal).with_place(place.clone());
    let stream = IdleStream::new(stream, router.config.idle_stream_timeout);
    let (router, info) = (&router, &info);
    let answer = move |request| async move {
        match kind {
            Kind::Http => proxy::handle_http(router, request).await,
            Kind::Https | Kind::Internal => proxy::handle(router, info, request).await,
        }
    };
    serve_h1(router, stream, info, answer).await;
}

/// Serves a client's connection over HTTP/1.1: its requests one after the other, each when the answers before it have
/// left.
///
/// They are served in the connection's own task, so `answer` borrows the router: every clone of it writes to one count
/// that all threads share.
async fn serve_h1<S, A>(
    router: &Router,
    stream: IdleStream<S>,
    info: &ConnInfo,
    answer: impl Fn(Request<Incoming>) -> A,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A: Future<Output = Response<RespBody>>,
{
    let answers = Arc::new(Unsent::default());
    let io = TokioIo::new(stream.noting(answers.clone()));
    let (answer, answers) = (&answer, &*answers);
    let service = service_fn(move |request| async move {
        info.note_request();
        answers.left().await;
        let mut response = answer(request).await;
        // The client opens its next connection to the router that took over.
        if router.shutting_down() && response.status() != StatusCode::SWITCHING_PROTOCOLS {
            response.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
        }
        Ok::<_, Infallible>(response)
    });
    let conn = pin!(h1_builder(router).serve_connection(io, service).with_upgrades());
    let mut shutdown = router.subscribe_shutdown();
    let leave = leaving(&mut shutdown, info, LEAVING);
    if let Err(error) = until_told(conn, || router.shutting_down(), leave, |conn| conn.graceful_shutdown()).await {
        tracing::trace!(%error, "client connection ended");
    }
}

async fn serve_h2<S>(router: Arc<Router>, io: TokioIo<IdleStream<S>>, info: ConnInfo)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Each request has a task of its own, which holds what the connection has.
    let connection = Arc::new((router, info));
    let service = {
        let connection = connection.clone();
        service_fn(move |request| {
            connection.1.note_request();
            proxy::handle_h2(&connection, request)
        })
    };
    let (router, info) = &*connection;
    let config = &router.config;
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .max_concurrent_streams(config.h2_max_streams)
        // What a client that does not read can make the router hold per
        // stream (hyper's default is 400 KiB); what it holds is counted (crate::pieces).
        .max_send_buf_size(H2_SEND_BUFFER)
        // What a client may send ahead; what of it the router holds is bounded where it reads
        // (crate::h2gate).
        .initial_stream_window_size(config.h2_window)
        .initial_connection_window_size(config.h2_window)
        .max_header_list_size(u32::try_from(config.max_head_bytes).unwrap_or(u32::MAX));
    let conn = pin!(builder.serve_connection(io, service));
    let mut shutdown = router.subscribe_shutdown();
    // Told to go at once (GOAWAY); what the client sent until it hears that is still answered.
    let leave = leaving(&mut shutdown, info, Duration::ZERO);
    if let Err(error) = until_told(conn, || router.shutting_down(), leave, |conn| conn.graceful_shutdown()).await {
        tracing::trace!(%error, "client connection ended");
    }
}

/// `GET /healthz` on loopback.
pub async fn run_health(router: Arc<Router>, listener: TcpListener) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let router = router.clone();
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(512);
            let read = async {
                let mut chunk = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 4096 {
                    let n = stream.read(&mut chunk).await.ok()?;
                    if n == 0 {
                        return None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Some(())
            };
            if tokio::time::timeout(Duration::from_secs(2), read).await.ok().flatten().is_none() {
                return;
            }
            let healthz = buf.starts_with(b"GET /healthz ") || buf.starts_with(b"GET /healthz?");
            let response = if healthz {
                let snapshot = router.routes.snapshot();
                let body = serde_json::json!({
                    "status": if router.shutting_down() { "stopping" } else { "ok" },
                    "version": env!("CARGO_PKG_VERSION"),
                    "routes_loaded": router.routes.has_snapshot(),
                    "routes_generation": snapshot.generation,
                    "hosts": snapshot.hosts.len(),
                    "services": snapshot.services.len(),
                    "certificates": snapshot.certificate_count(),
                    "connections": router.connections.used(),
                    "request_bytes_in_flight": router.requests.used(),
                    "overloaded": router.overloaded.load(std::sync::atomic::Ordering::Relaxed),
                    "memory_pressure": router.pressure.level().as_str(),
                    "upstream_idle_connections": router.pool.idle_count(),
                })
                .to_string();
                let status = if router.shutting_down() { "503 Service Unavailable" } else { "200 OK" };
                format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_owned()
            };
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
    }
}

/// The `healthcheck` subcommand: exit status 0 when `/healthz` answers 200.
pub async fn healthcheck(addr: SocketAddr) -> bool {
    let check = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        s.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n").await.ok()?;
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        Some(buf.starts_with(b"HTTP/1.1 200 "))
    };
    matches!(tokio::time::timeout(Duration::from_secs(3), check).await, Ok(Some(true)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use http_body_util::BodyExt;

    use crate::config::Config;
    use crate::pages;

    /// Whatever the two requests and the answer are like, and whether the body of a request is read.
    #[tokio::test(start_paused = true)]
    async fn a_request_sent_ahead_is_served_when_the_answer_before_it_has_left() {
        // What is on its way in one direction at most: both requests, and not the whole of an answer.
        const ROOM: usize = 256;
        let env = [
            ("OXARIUM_CONTROL_PLANE_URL", "https://cp.internal:8443"),
            ("OXARIUM_OVERLAY_ADDRESS", "10.90.0.7"),
            ("OXARIUM_ADVERTISE_ADDRESS", "203.0.113.5"),
        ];
        let router = Router::new(Config::from_env(&env).unwrap()).unwrap();
        let bodies =
            ["\r\n", "content-length: 4\r\n\r\nbody", "transfer-encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n"];
        for body in bodies {
            for (method, text) in [("POST", false), ("POST", true), ("HEAD", true)] {
                for reads in [false, true] {
                    let case = format!("{method}, {body:?}, an answer with text: {text}, the body is read: {reads}");
                    let served = Arc::new(AtomicUsize::new(0));
                    let count = served.clone();
                    let answer = move |request: Request<Incoming>| {
                        let count = count.clone();
                        async move {
                            count.fetch_add(1, Ordering::Relaxed);
                            let path = HeaderValue::from_str(request.uri().path()).unwrap();
                            if reads {
                                request.into_body().collect().await.unwrap();
                            }
                            let mut answer =
                                if text { pages::text(StatusCode::OK, "text") } else { pages::redirect("/") };
                            answer.headers_mut().insert("path", path);
                            answer.headers_mut().insert("long", HeaderValue::from_bytes(&[b'x'; ROOM]).unwrap());
                            answer
                        }
                    };
                    let (mut client, server) = tokio::io::duplex(ROOM);
                    let requests = format!(
                        "{method} /1 HTTP/1.1\r\nhost: a\r\n{body}\
                         {method} /2 HTTP/1.1\r\nhost: a\r\nconnection: close\r\n{body}"
                    );
                    client.write_all(requests.as_bytes()).await.unwrap();
                    let stream = IdleStream::new(server, Duration::from_secs(300));
                    let router = router.clone();
                    // A task of its own, as with the listeners: only what wakes it brings it further.
                    let connection = tokio::spawn(async move {
                        let info = ConnInfo::new("192.0.2.1:1".parse().unwrap(), Listener::Internal);
                        serve_h1(&router, stream, &info, answer).await;
                    });
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    assert!(!connection.is_finished(), "{case}");
                    assert_eq!(served.load(Ordering::Relaxed), 1, "nobody took the first answer yet: {case}");
                    let mut answers = String::new();
                    // Sooner than the idle time of a stream, which would end it too.
                    let read = client.read_to_string(&mut answers);
                    let read = tokio::time::timeout(Duration::from_secs(10), read).await;
                    assert!(matches!(read, Ok(Ok(_))), "{case}: {read:?}, {answers}");
                    connection.await.unwrap();
                    let paths: Vec<&str> = answers.lines().filter_map(|line| line.strip_prefix("path: ")).collect();
                    assert_eq!(paths, ["/1", "/2"], "{case}: {answers}");
                }
            }
        }
    }

    /// A connection hears of the stop although its task's budget was used up when it first asked, and is then asked
    /// for nothing more than its end.
    #[tokio::test(start_paused = true)]
    async fn a_connection_hears_of_the_stop_whatever_its_first_poll_found() {
        let (stop, mut shutdown) = watch::channel(false);
        let begun = Arc::new(AtomicBool::new(false));
        let info = ConnInfo::new("192.0.2.1:1".parse().unwrap(), Listener::Internal);
        info.note_request();
        let (many, mut taken) = tokio::sync::mpsc::unbounded_channel();
        (0..1_000).for_each(|n| many.send(n).unwrap());
        // It uses up the budget at its first poll, is quiet then, and ends once it is told to.
        let told = Arc::new(tokio::sync::Notify::new());
        let its_end = told.clone();
        let client = async move {
            poll_fn(|cx| {
                while taken.poll_recv(cx).is_ready() {}
                Poll::Ready(())
            })
            .await;
            assert!(!tokio::task::coop::has_budget_remaining());
            its_end.notified().await;
        };
        let flag = begun.clone();
        let served = tokio::spawn(async move {
            let conn = pin!(client);
            let leave = leaving(&mut shutdown, &info, LEAVING);
            until_told(conn, || flag.load(Ordering::Relaxed), leave, |_| told.notify_one()).await;
        });
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(!served.is_finished());
        begun.store(true, Ordering::Relaxed);
        stop.send_replace(true);
        let before = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(5), served).await.expect("it hears of the stop").unwrap();
        assert_eq!(before.elapsed().as_millis() / 10, LEAVING.as_millis() / 10);
    }
}
