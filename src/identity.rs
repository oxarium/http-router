//! The router's service identity: `key.pem`, `cert.pem` and `ca.pem` in
//! `OXARIUM_IDENTITY_DIR`, written by the agent and replaced atomically on
//! renewal (every 2/3 of the 24 h lifetime).
//!
//! [`IdentityStore::refresh`] compares the files' inode, size and mtime and
//! reloads them when any changed, so renewed certificates are used by new
//! connections without a restart. A failed reload keeps the previous
//! identity.

use std::collections::HashMap;
use std::fmt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};

use crate::tls;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityError(pub String);

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for IdentityError {}

type FileStamp = (u64, u64, u64, i64, i64);

/// A loaded identity and the TLS configurations derived from it.
pub struct Identity {
    pub cp_client: Arc<ClientConfig>,
    anchors: Arc<Vec<rustls::pki_types::TrustAnchor<'static>>>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    wake_configs: Mutex<HashMap<String, Arc<ClientConfig>>>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity").field("chain_len", &self.chain.len()).finish_non_exhaustive()
    }
}

impl Identity {
    /// Builds an identity from PEM text.
    pub fn from_pem(key_pem: &[u8], cert_pem: &[u8], ca_pem: &[u8]) -> Result<Self, IdentityError> {
        let bad = |what: &str| IdentityError(format!("invalid {what}"));
        let cas: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(ca_pem).collect::<Result<_, _>>().map_err(|_| bad("ca.pem"))?;
        if cas.is_empty() {
            return Err(bad("ca.pem (no certificate)"));
        }
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert_pem).collect::<Result<_, _>>().map_err(|_| bad("cert.pem"))?;
        if chain.is_empty() {
            return Err(bad("cert.pem (no certificate)"));
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| bad("key.pem"))?;

        let mut roots = RootCertStore::empty();
        let mut anchors = Vec::with_capacity(cas.len());
        for ca in &cas {
            roots.add(ca.clone()).map_err(|e| IdentityError(format!("ca.pem: {e}")))?;
            anchors.push(
                webpki::anchor_from_trusted_cert(ca).map_err(|e| IdentityError(format!("ca.pem: {e}")))?.to_owned(),
            );
        }
        let cp_client = tls::control_plane_client(Arc::new(roots), chain.clone(), key.clone_key())
            .map_err(|e| IdentityError(format!("client TLS configuration: {e}")))?;
        Ok(Self {
            cp_client: Arc::new(cp_client),
            anchors: Arc::new(anchors),
            chain,
            key,
            wake_configs: Mutex::new(HashMap::new()),
        })
    }

    /// Client configuration for the wake endpoint of `node_id` (cached).
    pub fn wake_client(&self, node_id: &str) -> Result<Arc<ClientConfig>, IdentityError> {
        let mut cache = self.wake_configs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(c) = cache.get(node_id) {
            return Ok(c.clone());
        }
        let config = Arc::new(
            tls::wake_client(self.anchors.clone(), self.chain.clone(), self.key.clone_key(), node_id)
                .map_err(|e| IdentityError(format!("wake TLS configuration: {e}")))?,
        );
        if cache.len() >= 4096 {
            cache.clear();
        }
        cache.insert(node_id.to_owned(), config.clone());
        Ok(config)
    }
}

/// The current identity, reloaded from disk when the files change.
pub struct IdentityStore {
    dir: PathBuf,
    current: RwLock<Option<Arc<Identity>>>,
    stamp: Mutex<Option<[FileStamp; 3]>>,
}

impl IdentityStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into(), current: RwLock::new(None), stamp: Mutex::new(None) }
    }

    pub fn current(&self) -> Option<Arc<Identity>> {
        self.current.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn stamp(path: &Path) -> std::io::Result<FileStamp> {
        let m = std::fs::metadata(path)?;
        Ok((m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec()))
    }

    /// Reloads the identity if any of the three files changed. Returns
    /// whether a new identity was installed.
    pub fn refresh(&self) -> Result<bool, IdentityError> {
        let paths = [self.dir.join("key.pem"), self.dir.join("cert.pem"), self.dir.join("ca.pem")];
        let io = |p: &Path, e: std::io::Error| IdentityError(format!("{}: {e}", p.display()));
        let mut stamps = [(0, 0, 0, 0, 0); 3];
        for (i, p) in paths.iter().enumerate() {
            stamps[i] = Self::stamp(p).map_err(|e| io(p, e))?;
        }
        {
            let last = self.stamp.lock().unwrap_or_else(|p| p.into_inner());
            if last.as_ref() == Some(&stamps) && self.current().is_some() {
                return Ok(false);
            }
        }
        let key = zeroize::Zeroizing::new(std::fs::read(&paths[0]).map_err(|e| io(&paths[0], e))?);
        let cert = std::fs::read(&paths[1]).map_err(|e| io(&paths[1], e))?;
        let ca = std::fs::read(&paths[2]).map_err(|e| io(&paths[2], e))?;
        // The agent replaces the files one by one: if any changed while they
        // were read, keep the current identity and retry on the next call.
        for (i, p) in paths.iter().enumerate() {
            if Self::stamp(p).map_err(|e| io(p, e))? != stamps[i] {
                return Err(IdentityError("identity files changed while loading; will retry".to_owned()));
            }
        }
        let identity = Identity::from_pem(&key, &cert, &ca)?;
        *self.current.write().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(identity));
        *self.stamp.lock().unwrap_or_else(|p| p.into_inner()) = Some(stamps);
        Ok(true)
    }
}
