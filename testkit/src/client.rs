//! Test clients: TLS with a chosen server name, HTTP/1.1 and HTTP/2
//! connections that tests drive request by request, and raw byte exchanges
//! for malformed requests.

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

pub type ReqBody = BoxBody<Bytes, Infallible>;

pub fn no_body() -> ReqBody {
    Empty::new().boxed()
}

pub fn body(bytes: impl Into<Bytes>) -> ReqBody {
    Full::new(bytes.into()).boxed()
}

/// A request for `path` of `host` without a body.
pub fn request(method: Method, host: &str, path: &str) -> http::request::Builder {
    Request::builder().method(method).uri(path).header("host", host)
}

/// A collected response.
#[derive(Debug)]
pub struct Resp {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

async fn collect(response: Response<Incoming>) -> Result<Resp, String> {
    let (parts, body) = response.into_parts();
    let body = body.collect().await.map_err(|e| format!("reading the body: {e}"))?.to_bytes();
    Ok(Resp { status: parts.status.as_u16(), headers: parts.headers, body })
}

/// Connects to `addr`, optionally from a chosen local address.
pub async fn tcp_connect(addr: SocketAddr, local: Option<IpAddr>) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    if let Some(ip) = local {
        socket.bind(SocketAddr::new(ip, 0))?;
    }
    let stream = socket.connect(addr).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// What a TLS client offers.
#[derive(Clone)]
pub struct TlsOptions {
    pub roots: Arc<RootCertStore>,
    pub alpn: Vec<Vec<u8>>,
    /// `false`: connect without the server-name extension.
    pub send_sni: bool,
    pub versions: Vec<&'static rustls::SupportedProtocolVersion>,
}

impl TlsOptions {
    pub fn new(roots: Arc<RootCertStore>) -> Self {
        Self { roots, alpn: vec![b"http/1.1".to_vec()], send_sni: true, versions: rustls::ALL_VERSIONS.to_vec() }
    }

    pub fn h2(mut self) -> Self {
        self.alpn = vec![b"h2".to_vec()];
        self
    }

    pub fn tls12_only(mut self) -> Self {
        self.versions = vec![&rustls::version::TLS12];
        self
    }

    pub fn without_sni(mut self) -> Self {
        self.send_sni = false;
        self
    }
}

/// A TLS connection to `addr` asking for `server_name`, with the server
/// certificate verified against `options.roots`.
pub async fn tls_connect(
    addr: SocketAddr,
    server_name: &str,
    options: &TlsOptions,
) -> io::Result<TlsStream<TcpStream>> {
    tls_connect_from(None, addr, server_name, options).await
}

/// [`tls_connect`] from a chosen local address (another client, as the router counts them).
pub async fn tls_connect_from(
    local: Option<IpAddr>,
    addr: SocketAddr,
    server_name: &str,
    options: &TlsOptions,
) -> io::Result<TlsStream<TcpStream>> {
    tls_over(tcp_connect(addr, local).await?, server_name, options).await
}

/// The TLS handshake over a connection that is open already.
pub async fn tls_over(stream: TcpStream, server_name: &str, options: &TlsOptions) -> io::Result<TlsStream<TcpStream>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&options.versions)
        .map_err(io::Error::other)?
        .with_root_certificates(options.roots.clone())
        .with_no_client_auth();
    config.alpn_protocols = options.alpn.clone();
    config.enable_sni = options.send_sni;
    let name = ServerName::try_from(server_name.to_owned()).map_err(io::Error::other)?;
    TlsConnector::from(Arc::new(config)).connect(name, stream).await
}

/// The certificate the server presented (DER).
pub fn peer_certificate(stream: &TlsStream<TcpStream>) -> Vec<u8> {
    stream.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| c.as_ref().to_vec()).unwrap_or_default()
}

/// One HTTP/1.1 connection.
pub struct H1 {
    sender: http1::SendRequest<ReqBody>,
    task: JoinHandle<()>,
}

impl Drop for H1 {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl H1 {
    pub async fn over<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, conn) = http1::handshake(TokioIo::new(stream)).await.expect("HTTP/1.1 handshake");
        let task = tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        Self { sender, task }
    }

    /// Plain HTTP to `addr`, optionally from a chosen local address.
    pub async fn plain(addr: SocketAddr, local: Option<IpAddr>) -> io::Result<Self> {
        Ok(Self::over(tcp_connect(addr, local).await?).await)
    }

    pub async fn tls(addr: SocketAddr, server_name: &str, options: &TlsOptions) -> io::Result<Self> {
        Ok(Self::over(tls_connect(addr, server_name, options).await?).await)
    }

    /// [`Self::tls`] from a chosen local address.
    pub async fn tls_from(
        local: IpAddr,
        addr: SocketAddr,
        server_name: &str,
        options: &TlsOptions,
    ) -> io::Result<Self> {
        Ok(Self::over(tls_connect_from(Some(local), addr, server_name, options).await?).await)
    }

    /// Sends a request; the response body is still streaming.
    pub async fn start(&mut self, request: Request<ReqBody>) -> Result<Response<Incoming>, String> {
        self.sender.ready().await.map_err(|e| format!("connection not ready: {e}"))?;
        self.sender.send_request(request).await.map_err(|e| format!("request failed: {e}"))
    }

    pub async fn send(&mut self, request: Request<ReqBody>) -> Result<Resp, String> {
        collect(self.start(request).await?).await
    }

    pub async fn get(&mut self, host: &str, path: &str) -> Result<Resp, String> {
        self.send(request(Method::GET, host, path).body(no_body()).unwrap()).await
    }

    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }
}

/// One HTTP/2 connection.
pub struct H2 {
    sender: http2::SendRequest<ReqBody>,
    task: JoinHandle<()>,
}

impl Drop for H2 {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl H2 {
    pub async fn tls(addr: SocketAddr, server_name: &str, options: &TlsOptions) -> io::Result<Self> {
        Self::tls_with(None, addr, server_name, options).await
    }

    /// [`Self::tls`] from a chosen local address.
    pub async fn tls_from(
        local: IpAddr,
        addr: SocketAddr,
        server_name: &str,
        options: &TlsOptions,
    ) -> io::Result<Self> {
        Self::tls_with(Some(local), addr, server_name, options).await
    }

    async fn tls_with(
        local: Option<IpAddr>,
        addr: SocketAddr,
        server_name: &str,
        options: &TlsOptions,
    ) -> io::Result<Self> {
        let stream = tls_connect_from(local, addr, server_name, &options.clone().h2()).await?;
        if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Err(io::Error::other("the server did not select h2"));
        }
        let (sender, conn) =
            http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await.map_err(io::Error::other)?;
        let task = tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Self { sender, task })
    }

    /// A request for `https://<authority><path>` on this connection.
    pub fn request(method: Method, authority: &str, path: &str) -> http::request::Builder {
        Request::builder().method(method).uri(format!("https://{authority}{path}"))
    }

    pub async fn start(&mut self, request: Request<ReqBody>) -> Result<Response<Incoming>, String> {
        self.sender.ready().await.map_err(|e| format!("connection not ready: {e}"))?;
        self.sender.send_request(request).await.map_err(|e| format!("request failed: {e}"))
    }

    pub async fn send(&mut self, request: Request<ReqBody>) -> Result<Resp, String> {
        collect(self.start(request).await?).await
    }

    pub async fn get(&mut self, authority: &str, path: &str) -> Result<Resp, String> {
        self.send(Self::request(Method::GET, authority, path).body(no_body()).unwrap()).await
    }

    /// A second handle to the same connection, for concurrent streams.
    pub fn handle(&self) -> http2::SendRequest<ReqBody> {
        self.sender.clone()
    }
}

/// Writes `bytes` and reads until the peer closes or `wait` passes without
/// more data. For requests no well-behaved client would send.
pub async fn raw_exchange<S>(stream: &mut S, bytes: &[u8], wait: Duration) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _ = stream.write_all(bytes).await;
    let _ = stream.flush().await;
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(wait, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    out
}

/// Reads an HTTP/1.1 response head (through the blank line) from a raw
/// stream and returns it as text.
pub async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        head.push(byte[0]);
        if head.len() > 64 * 1024 {
            return Err(io::Error::other("response head too large"));
        }
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}
