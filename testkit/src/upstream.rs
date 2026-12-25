//! Stand-ins for app instances: small HTTP/1.1 servers on loopback whose
//! behaviour a test chooses (echo, slow, streaming, WebSocket echo, broken).

use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub type RespBody = BoxBody<Bytes, Infallible>;
pub type Handler =
    Arc<dyn Fn(Request<Incoming>) -> Pin<Box<dyn Future<Output = Response<RespBody>> + Send>> + Send + Sync + 'static>;

/// Wraps an async function as a [`Handler`].
pub fn handler<F, Fut>(f: F) -> Handler
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<RespBody>> + Send + 'static,
{
    Arc::new(move |req| Box::pin(f(req)))
}

pub fn full(body: impl Into<Bytes>) -> RespBody {
    Full::new(body.into()).boxed()
}

pub fn empty() -> RespBody {
    Empty::new().boxed()
}

pub fn text(status: u16, body: &str) -> Response<RespBody> {
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header("content-type", "text/plain")
        .body(full(body.to_owned()))
        .unwrap()
}

/// A body fed through a channel, one frame per message: the test decides
/// when each chunk leaves.
pub struct ChannelBody(mpsc::Receiver<Bytes>);

impl ChannelBody {
    pub fn new(capacity: usize) -> (mpsc::Sender<Bytes>, Self) {
        let (tx, rx) = mpsc::channel(capacity);
        (tx, Self(rx))
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|chunk| chunk.map(|c| Ok(Frame::data(c))))
    }
}

/// A body of `total` bytes produced 64 KiB at a time without ever holding
/// more than one chunk.
pub struct RepeatBody {
    chunk: Bytes,
    remaining: u64,
}

impl RepeatBody {
    pub fn new(total: u64) -> Self {
        Self { chunk: Bytes::from(vec![0xa5u8; 64 * 1024]), remaining: total }
    }
}

impl Body for RepeatBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        let n = self.remaining.min(self.chunk.len() as u64);
        self.remaining -= n;
        Poll::Ready(Some(Ok(Frame::data(self.chunk.slice(..n as usize)))))
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.remaining)
    }
}

/// Answers with a JSON description of the request: method, path, headers
/// (name → list of values), body length. `name` tells replicas apart.
pub fn echo(name: &'static str) -> Handler {
    handler(move |req: Request<Incoming>| async move {
        let (parts, body) = req.into_parts();
        let body = body.collect().await.map(|b| b.to_bytes()).unwrap_or_default();
        let mut headers = serde_json::Map::new();
        for key in parts.headers.keys() {
            let values: Vec<String> =
                parts.headers.get_all(key).iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect();
            headers.insert(key.as_str().to_owned(), json!(values));
        }
        let description = json!({
            "name": name,
            "method": parts.method.as_str(),
            "path": parts.uri.path_and_query().map_or("/", |p| p.as_str()),
            "version": format!("{:?}", parts.version),
            "headers": headers,
            "body_len": body.len(),
        });
        Response::builder()
            .header("content-type", "application/json")
            .header("x-upstream", name)
            .body(full(description.to_string()))
            .unwrap()
    })
}

pub struct Upstream {
    pub addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
    /// Open now, and the most open at once.
    open: Arc<(AtomicUsize, AtomicUsize)>,
    task: JoinHandle<()>,
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Upstream {
    /// Serves `handler` on 127.0.0.1 (random port).
    pub async fn start(handler: Handler) -> Self {
        Self::start_on("127.0.0.1".parse().unwrap(), handler).await
    }

    /// Serves `handler` on `ip` (any address of 127.0.0.0/8 works on Linux).
    pub async fn start_on(ip: IpAddr, handler: Handler) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
        Self::serve(listener, handler)
    }

    fn serve(listener: TcpListener, handler: Handler) -> Self {
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let connections = Arc::new(AtomicUsize::new(0));
        let open = Arc::new((AtomicUsize::new(0), AtomicUsize::new(0)));
        let (reqs, conns, opened) = (requests.clone(), connections.clone(), open.clone());
        let task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                let Ok((stream, _)) = listener.accept().await else { continue };
                let _ = stream.set_nodelay(true);
                conns.fetch_add(1, Ordering::SeqCst);
                let now = opened.0.fetch_add(1, Ordering::SeqCst) + 1;
                opened.1.fetch_max(now, Ordering::SeqCst);
                let opened = opened.clone();
                let handler = handler.clone();
                let reqs = reqs.clone();
                // Connections die with the upstream (the set is dropped
                // when this task is aborted), like a stopped container.
                tasks.spawn(async move {
                    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                        reqs.fetch_add(1, Ordering::SeqCst);
                        let handler = handler.clone();
                        async move { Ok::<_, Infallible>(handler(req).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .max_headers(2000)
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades()
                        .await;
                    opened.0.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self { addr, requests, connections, open, task }
    }

    /// The most TCP connections open at once so far.
    pub fn most_open(&self) -> usize {
        self.open.1.load(Ordering::SeqCst)
    }

    /// Requests received so far.
    pub fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    /// TCP connections accepted so far.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

/// A loopback address that is bound but not listening: connections are
/// refused, like those to a stopped instance, until [`Reserved::start`].
pub struct Reserved {
    pub addr: SocketAddr,
    socket: TcpSocket,
}

impl Default for Reserved {
    fn default() -> Self {
        Self::new()
    }
}

impl Reserved {
    pub fn new() -> Self {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        Self { addr: socket.local_addr().unwrap(), socket }
    }

    /// Starts serving `handler` on the reserved address.
    pub fn start(self, handler: Handler) -> Upstream {
        Upstream::serve(self.socket.listen(128).unwrap(), handler)
    }
}

/// A server that accepts connections, reads the request head and closes
/// without answering (an upstream that resets before any response byte).
pub struct Resetting {
    pub addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Resetting {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Resetting {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let conns = connections.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { continue };
                conns.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self { addr, connections, task }
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

// ---- WebSocket ---------------------------------------------------------------

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key` (RFC 6455 §4.2.2).
pub fn ws_accept(key: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, format!("{key}{WS_GUID}").as_bytes());
    data_encoding::BASE64.encode(digest.as_ref())
}

/// Encodes one final text frame; `mask` is what a client must apply.
pub fn ws_frame(payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = vec![0x81];
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => out.push(mask_bit | n as u8),
        n if n <= u16::MAX as usize => {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    match mask {
        Some(mask) => {
            out.extend_from_slice(&mask);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        }
        None => out.extend_from_slice(payload),
    }
    out
}

/// Reads one frame and returns its opcode and unmasked payload.
pub async fn ws_read_frame<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    let opcode = head[0] & 0x0f;
    let masked = head[1] & 0x80 != 0;
    let len = match head[1] & 0x7f {
        126 => {
            let mut b = [0u8; 2];
            stream.read_exact(&mut b).await?;
            u16::from_be_bytes(b) as usize
        }
        127 => {
            let mut b = [0u8; 8];
            stream.read_exact(&mut b).await?;
            u64::from_be_bytes(b) as usize
        }
        n => n as usize,
    };
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Ok((opcode, payload))
}

/// A WebSocket server that echoes every text frame until the peer closes.
/// Other requests get the usual [`echo`] answer.
pub fn ws_echo(name: &'static str) -> Handler {
    let fallback = echo(name);
    handler(move |mut req: Request<Incoming>| {
        let fallback = fallback.clone();
        async move {
            let upgrade = req.headers().get("upgrade").is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
            let key = req.headers().get("sec-websocket-key").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let (true, Some(key)) = (upgrade, key) else {
                return fallback(req).await;
            };
            let forwarded_for =
                req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
            let on_upgrade = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                let Ok(upgraded) = on_upgrade.await else { return };
                let mut stream = TokioIo::new(upgraded);
                while let Ok((opcode, payload)) = ws_read_frame(&mut stream).await {
                    if opcode == 0x8 {
                        break;
                    }
                    if stream.write_all(&ws_frame(&payload, None)).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
            Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-accept", ws_accept(&key))
                .header("x-seen-forwarded-for", forwarded_for)
                .body(empty())
                .unwrap()
        }
    })
}
