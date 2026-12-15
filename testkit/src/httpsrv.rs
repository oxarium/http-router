//! A small mTLS HTTPS/1.1 server for the fake control plane and agent.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::ServerConfig;
use rustls::server::WebPkiClientVerifier;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::pki::{Leaf, TestPki};

/// What a handler sees of a request.
pub struct Req {
    pub method: http::Method,
    pub path: String,
    pub query: String,
    pub body: Bytes,
    /// SAN URIs of the client certificate.
    pub client_uris: Vec<String>,
}

impl Req {
    pub fn query_param(&self, name: &str) -> Option<&str> {
        self.query.split('&').find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
    }
}

pub type Handler =
    Arc<dyn Fn(Req) -> Pin<Box<dyn Future<Output = Response<Full<Bytes>>> + Send>> + Send + Sync + 'static>;

pub fn json_response(status: u16, body: &serde_json::Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

pub fn empty_response(status: u16) -> Response<Full<Bytes>> {
    Response::builder().status(StatusCode::from_u16(status).unwrap()).body(Full::new(Bytes::new())).unwrap()
}

pub fn san_uris(der: &[u8]) -> Vec<String> {
    use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
    let Ok((_, cert)) = X509Certificate::from_der(der) else { return Vec::new() };
    match cert.subject_alternative_name() {
        Ok(Some(ext)) => ext
            .value
            .general_names
            .iter()
            .filter_map(|n| match n {
                GeneralName::URI(u) => Some((*u).to_owned()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// mTLS server configuration: `leaf` as the server certificate, client
/// certificates required and verified against the CA.
pub fn server_config(pki: &TestPki, leaf: &Leaf) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(pki.roots(), provider.clone()).build().unwrap();
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(leaf.chain(), leaf.key())
        .unwrap();
    Arc::new(config)
}

/// Serves `handler` on 127.0.0.1 (random port) until the task is aborted.
pub async fn serve(config: Arc<ServerConfig>, handler: Handler) -> (SocketAddr, JoinHandle<()>) {
    serve_on("127.0.0.1:0".parse().unwrap(), config, handler).await
}

/// As [`serve`], on `addr`.
pub async fn serve_on(addr: SocketAddr, config: Arc<ServerConfig>, handler: Handler) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(addr).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(config);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { continue };
            let acceptor = acceptor.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else { return };
                let client_uris = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|c| san_uris(c.as_ref()))
                    .unwrap_or_default();
                let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let handler = handler.clone();
                    let client_uris = client_uris.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body.collect().await.map(|b| b.to_bytes()).unwrap_or_default();
                        let req = Req {
                            method: parts.method,
                            path: parts.uri.path().to_owned(),
                            query: parts.uri.query().unwrap_or("").to_owned(),
                            body,
                            client_uris,
                        };
                        Ok::<_, Infallible>(handler(req).await)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), service).await;
            });
        }
    });
    (addr, task)
}
