//! One-shot HTTP/1.1 requests over TLS 1.3 (mTLS): one connection per
//! request. Requests are rare (a long-poll every ~55 s, a report every 10 s,
//! wakes), so pooling would only add state.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// A peer that does not complete the TCP handshake in this time is down.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

pub const USER_AGENT: &str = concat!("oxarium-http-router/", env!("CARGO_PKG_VERSION"));

#[derive(Debug)]
pub enum HttpError {
    Connect(std::io::Error),
    Tls(std::io::Error),
    Http(String),
    TooLarge,
    Timeout,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "connect: {e}"),
            Self::Tls(e) => write!(f, "TLS: {e}"),
            Self::Http(e) => write!(f, "HTTP: {e}"),
            Self::TooLarge => f.write_str("response body too large"),
            Self::Timeout => f.write_str("timed out"),
        }
    }
}

impl std::error::Error for HttpError {}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: Bytes,
}

/// What to send and where.
pub struct Target<'a> {
    pub addr: SocketAddr,
    pub server_name: ServerName<'static>,
    /// `Host` header value.
    pub authority: &'a str,
}

/// An error and its sources ("connection error: peer sent alert …"), so
/// logs say what failed.
fn chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        out.push_str(": ");
        out.push_str(&s.to_string());
        source = s.source();
    }
    out
}

/// Sends one request and reads the whole response (at most `max_body`
/// bytes), all within `timeout`.
pub async fn request(
    config: Arc<ClientConfig>,
    target: Target<'_>,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
    max_body: usize,
    timeout: Duration,
) -> Result<Response, HttpError> {
    tokio::time::timeout(timeout, request_inner(config, target, method, path, body, max_body))
        .await
        .map_err(|_| HttpError::Timeout)?
}

async fn request_inner(
    config: Arc<ClientConfig>,
    target: Target<'_>,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
    max_body: usize,
) -> Result<Response, HttpError> {
    let tcp = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target.addr)).await {
        Ok(r) => r.map_err(HttpError::Connect)?,
        Err(_) => return Err(HttpError::Connect(std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out"))),
    };
    let _ = tcp.set_nodelay(true);
    let tls = TlsConnector::from(config).connect(target.server_name, tcp).await.map_err(HttpError::Tls)?;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.map_err(|e| HttpError::Http(chain(&e)))?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let has_body = body.is_some();
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, target.authority)
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::ACCEPT, "application/json");
    if has_body {
        req = req.header(header::CONTENT_TYPE, "application/json");
    }
    let req = req.body(Full::new(Bytes::from(body.unwrap_or_default()))).map_err(|e| HttpError::Http(e.to_string()))?;
    let result = async {
        let resp = sender.send_request(req).await.map_err(|e| HttpError::Http(chain(&e)))?;
        let status = resp.status().as_u16();
        let body = Limited::new(resp.into_body(), max_body).collect().await.map_err(|e| {
            if e.downcast_ref::<http_body_util::LengthLimitError>().is_some() {
                HttpError::TooLarge
            } else {
                HttpError::Http(chain(e.as_ref()))
            }
        })?;
        Ok(Response { status, body: body.to_bytes() })
    }
    .await;
    driver.abort();
    result
}
