//! TLS configurations and certificate verifiers (rustls, ring).
//!
//! * `https` listener: TLS 1.2 and 1.3, ALPN `h2` and `http/1.1`, the
//!   certificate chosen by SNI from the routes snapshot (`routes.rs`).
//! * Control-plane client (routes, report): TLS 1.3, standard WebPKI
//!   verification of the agent listener against the fleet CA, presenting the
//!   router's service certificate.
//! * Wake client: TLS 1.3. The agent's node certificate has no DNS/IP name,
//!   so the chain is verified against the fleet CA and the SAN URI must be
//!   exactly `urn:oxarium:node:<node_id>` of the node the routes point at.

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::ResolvesServerCert;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, ServerConfig, SignatureScheme,
};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// The *ring* provider (static musl builds without cmake).
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// SAN URIs of a DER certificate (empty if it does not parse).
pub fn san_uris(der: &[u8]) -> Vec<String> {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return Vec::new();
    };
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

/// Server configuration of the `https` listener. `resolver` picks the
/// certificate by SNI; a handshake without a matching certificate fails.
pub fn public_listener(resolver: Arc<dyn ResolvesServerCert>) -> Result<ServerConfig, Error> {
    let provider = provider();
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // Stateless resumption, so returning clients skip the certificate
    // exchange without the router keeping state per client.
    config.ticketer = rustls::crypto::ring::Ticketer::new()?;
    Ok(config)
}

/// Client configuration for the control plane (agent listener).
pub fn control_plane_client(
    roots: Arc<RootCertStore>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, Error> {
    ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
}

/// Client configuration for one node's wake endpoint.
pub fn wake_client(
    anchors: Arc<Vec<rustls::pki_types::TrustAnchor<'static>>>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    node_id: &str,
) -> Result<ClientConfig, Error> {
    let provider = provider();
    let verifier = Arc::new(NodeCertVerifier {
        anchors,
        expected_uri: format!("urn:oxarium:node:{node_id}"),
        provider: provider.clone(),
    });
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(chain, key)
}

/// Server-certificate verifier for agent wake endpoints.
pub struct NodeCertVerifier {
    anchors: Arc<Vec<rustls::pki_types::TrustAnchor<'static>>>,
    expected_uri: String,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for NodeCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeCertVerifier").field("expected_uri", &self.expected_uri).finish()
    }
}

fn pki_error(e: webpki::Error) -> Error {
    match e {
        webpki::Error::CertExpired { .. } => Error::InvalidCertificate(CertificateError::Expired),
        webpki::Error::CertNotValidYet { .. } => Error::InvalidCertificate(CertificateError::NotValidYet),
        webpki::Error::UnknownIssuer => Error::InvalidCertificate(CertificateError::UnknownIssuer),
        webpki::Error::InvalidSignatureForPublicKey => Error::InvalidCertificate(CertificateError::BadSignature),
        other => Error::InvalidCertificate(CertificateError::Other(rustls::OtherError(Arc::new(other)))),
    }
}

impl NodeCertVerifier {
    fn verify_chain(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Error> {
        let cert = webpki::EndEntityCert::try_from(end_entity).map_err(pki_error)?;
        let algs = self.provider.signature_verification_algorithms.all;
        let verify =
            |usage| cert.verify_for_usage(algs, &self.anchors, intermediates, now, usage, None, None).map(|_| ());
        // The contract makes the node certificate the wake endpoint's server
        // certificate; node certificates issued for iteration 2 carry only
        // the clientAuth EKU. Accept either EKU: the identity check that
        // matters is the exact node URI below, under the fleet CA.
        match verify(webpki::KeyUsage::server_auth()) {
            Ok(()) => Ok(()),
            Err(webpki::Error::RequiredEkuNotFoundContext(_)) => {
                verify(webpki::KeyUsage::client_auth()).map_err(pki_error)
            }
            Err(e) => Err(pki_error(e)),
        }
    }
}

impl ServerCertVerifier for NodeCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.verify_chain(end_entity, intermediates, now)?;
        if san_uris(end_entity.as_ref()).contains(&self.expected_uri) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(rustls::PeerIncompatible::Tls13RequiredForQuic))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}
