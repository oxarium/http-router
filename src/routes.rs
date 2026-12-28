//! The routes snapshot (`GET /agent/v1/http-router/routes`,
//! `fleet-protocol.md`, "HTTP router endpoints").
//!
//! The JSON is parsed into validated, immutable [`Snapshot`]s that live in
//! memory only. Private keys are parsed straight into signing keys; the PEM
//! text is held in wiped-on-drop buffers and never logged. An entry that
//! fails validation is skipped (and counted in [`Skipped`]); the rest of the
//! snapshot still applies.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use http::{HeaderValue, Uri};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::Deserialize;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::analytics::{Collect, Exclusion, Salt};
use crate::config::Cidr;
use crate::sandbox::Port;
use crate::stats::{ServiceRegistry, ServiceState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStatus {
    Active,
    /// Hold requests while there is no `running` upstream.
    Releasing,
    /// Answer `503`.
    Suspended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamState {
    Running,
    Sleeping,
    /// No new requests.
    Draining,
}

/// The agent's wake endpoint for an instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeTarget {
    pub host: IpAddr,
    pub port: u16,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub instance_id: Box<str>,
    pub node_id: Box<str>,
    pub addr: SocketAddr,
    pub state: UpstreamState,
    pub wake: Option<WakeTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Concurrent requests (`None`: unlimited).
    pub max_requests: Option<usize>,
    pub max_body_bytes: Option<u64>,
    pub response_head_timeout: Option<Duration>,
}

/// What is no app of somebody's: a service the platform runs itself (`services[].platform`), or a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// The auth runtime behind the sign-in hosts (`auth.md`).
    Auth,
    /// The dashboard and API on a single server (`self-host.md`).
    Console,
    /// The image registry of a single server, under the console's host at `/v2/`
    /// (`self-host.md` "The registry on the server").
    Registry,
    /// The data API of the projects' databases, under their API hosts at `/rest/v1`
    /// (`fleet-protocol.md`).
    Data,
    /// A port of a sandbox (`sandboxes[]`, crate::sandbox). Nothing waits for it.
    Sandbox,
}

pub struct Service {
    pub id: Box<str>,
    /// `Some` for a platform service: never woken, no `internal_name`, not
    /// in the reports.
    pub platform: Option<Platform>,
    pub environment_id: Box<str>,
    pub name: Box<str>,
    pub status: ServiceStatus,
    pub limits: Limits,
    pub upstreams: Vec<Upstream>,
    /// `services[].analytics`: the router answers `/_oxarium/a.js` and
    /// `/_oxarium/e` on the service's hostnames (`None`: they go to the app).
    pub analytics: Option<Collect>,
    /// Counters and gauges, shared by every snapshot that routes this
    /// service.
    pub state: Arc<ServiceState>,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Service")
            .field("id", &self.id)
            .field("status", &self.status)
            .field("upstreams", &self.upstreams)
            .finish_non_exhaustive()
    }
}

/// A path route of a host (`hosts[].paths`, `compute.md` "Path routes").
pub struct PathRoute {
    /// Starts with `/`, no trailing `/`; matched per segment.
    pub prefix: Box<str>,
    /// The prefix as the `X-Forwarded-Prefix` value, built once per snapshot.
    pub header: HeaderValue,
    /// `None`: the mounted service is not in the snapshot.
    pub service: Option<Arc<Service>>,
}

impl PathRoute {
    /// `/api` matches `/api` and `/api/x`, not `/apix`.
    fn matches(&self, path: &str) -> bool {
        path.strip_prefix(&*self.prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }
}

/// A path prefix the router accepts: starts with `/`, no trailing `/`, no
/// `..`, `*`, `?` or `#`, visible ASCII, at most 64 bytes.
pub fn valid_prefix(p: &str) -> bool {
    p.len() >= 2
        && p.len() <= 64
        && p.starts_with('/')
        && !p.ends_with('/')
        && !p.contains("//")
        && !p.split('/').any(|seg| seg == ".." || seg == ".")
        && p.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'*' | b'?' | b'#'))
}

/// A public hostname.
pub struct Host {
    /// `None`: the routes name a service that is not in the snapshot (it
    /// has no deployment yet).
    pub service: Option<Arc<Service>>,
    /// Path routes, longest prefix first; empty for most hosts.
    pub paths: Box<[PathRoute]>,
    /// The apps domain, present or former, that the host is or is under:
    /// `Set-Cookie` for that domain itself is dropped (`compute.md`,
    /// "`APPS_DOMAIN` is a public suffix").
    pub apps_domain: Option<Arc<str>>,
    /// Answer `308` to this hostname instead of proxying.
    pub redirect_to: Option<Box<str>>,
    /// A name the server had before: the origin (`https://<host>[:<port>]`)
    /// of its new one, where whoever opens a page is sent.
    pub moved_to: Option<Box<str>>,
    /// The name of a sandbox's port, which opens with a key only.
    pub port: Option<Box<Port>>,
    certificate: Option<Arc<CertifiedKey>>,
}

impl Host {
    /// The service for a request path, with the matched path route (if any).
    /// The longest matching prefix wins; otherwise the host's own service.
    pub fn route(&self, path: &str) -> (Option<&Arc<Service>>, Option<&PathRoute>) {
        match self.paths.iter().find(|p| p.matches(path)) {
            Some(p) => (p.service.as_ref(), Some(p)),
            None => (self.service.as_ref(), None),
        }
    }
}

/// A certificate with what identifies its source text, so an unchanged one
/// is not parsed again for every snapshot.
struct Certificate {
    fingerprint: [u8; 32],
    names: Vec<Box<str>>,
    key: Arc<CertifiedKey>,
}

/// A pending ACME HTTP-01 challenge.
pub struct Challenge {
    pub hostname: Box<str>,
    pub key_authorization: Box<str>,
}

#[derive(Default)]
pub struct Snapshot {
    pub generation: u64,
    /// `APPS_DOMAIN`, then those the server had before; lowercase, without
    /// a trailing dot.
    pub apps_domains: Vec<Arc<str>>,
    pub hosts: HashMap<Box<str>, Host>,
    pub services: HashMap<Box<str>, Arc<Service>>,
    /// Environment id → `internal_name` → service.
    internal: HashMap<Box<str>, HashMap<Box<str>, Arc<Service>>>,
    /// Instance address → environment id.
    sources: HashMap<IpAddr, Box<str>>,
    /// ACME challenges by token.
    challenges: HashMap<Box<str>, Challenge>,
    pub trusted_proxies: Vec<Cidr>,
    /// The day's salt of visitor hashes (`analytics`). `None`: events are
    /// sent without a visitor.
    pub analytics_salt: Option<Arc<Salt>>,
    /// `control_plane.key`: verifies `X-Oxarium-Source` (internal listener).
    pub control_plane_key: Option<Arc<crate::internal_source::SourceKey>>,
    certificates: HashMap<Box<str>, Certificate>,
    /// Certificates by exact name, and by the parent domain of wildcard
    /// names (`*.apps.example.com` is stored under `apps.example.com`).
    exact_names: HashMap<Box<str>, Arc<CertifiedKey>>,
    wildcard_names: HashMap<Box<str>, Arc<CertifiedKey>>,
    /// The host that is an IPv4 address (the console of a server without a domain): what a client
    /// asks for that names no host in its handshake, as none does for an address (RFC 6066).
    address_host: Option<Box<str>>,
}

impl Snapshot {
    pub fn address_host(&self) -> Option<&str> {
        self.address_host.as_deref()
    }

    /// The certificate for an SNI name: the one the host's route names,
    /// otherwise one whose names cover it (exact before wildcard).
    pub fn certificate_for(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(key) = self.hosts.get(sni).and_then(|h| h.certificate.as_ref()) {
            return Some(key.clone());
        }
        if let Some(key) = self.exact_names.get(sni) {
            return Some(key.clone());
        }
        let (_, parent) = sni.split_once('.')?;
        self.wildcard_names.get(parent).cloned()
    }

    /// The apps domain, present or former, that `hostname` is or is under.
    fn apps_domain_of(&self, hostname: &str) -> Option<Arc<str>> {
        let is_under = |d: &str| hostname.strip_suffix(d).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
        self.apps_domains.iter().find(|d| is_under(d)).cloned()
    }

    /// The environment an instance address belongs to.
    pub fn environment_of(&self, source: IpAddr) -> Option<&str> {
        self.sources.get(&source.to_canonical()).map(|e| &**e)
    }

    /// The service `internal_name` (`api.internal`) of an environment.
    pub fn internal_service(&self, environment_id: &str, internal_name: &str) -> Option<&Arc<Service>> {
        self.internal.get(environment_id)?.get(internal_name)
    }

    pub fn challenge(&self, token: &str) -> Option<&Challenge> {
        self.challenges.get(token)
    }

    pub fn certificate_count(&self) -> usize {
        self.certificates.len()
    }
}

// ---- wire format -------------------------------------------------------------

#[derive(Deserialize)]
struct RawSnapshot {
    generation: u64,
    #[serde(default)]
    apps_domain: Option<String>,
    #[serde(default)]
    former_apps_domains: Vec<String>,
    #[serde(default)]
    trusted_proxies: Vec<String>,
    #[serde(default)]
    certificates: Vec<RawCertificate>,
    #[serde(default)]
    acme_challenges: Vec<RawChallenge>,
    #[serde(default)]
    hosts: Vec<RawHost>,
    #[serde(default)]
    services: Vec<RawService>,
    #[serde(default)]
    environments: Vec<RawEnvironment>,
    /// The names of sandboxes' ports.
    #[serde(default)]
    sandboxes: Vec<RawSandbox>,
    /// From iteration 7: the day's salt of visitor hashes.
    #[serde(default)]
    analytics: Option<RawSalt>,
    /// Gap #13: the key of `X-Oxarium-Source`.
    #[serde(default)]
    control_plane: Option<RawControlPlane>,
}

// No `Debug`: `key` is a secret.
#[derive(Deserialize)]
struct RawControlPlane {
    key: String,
}

// No `Debug`: `salt` is a secret.
#[derive(Deserialize)]
struct RawSalt {
    day: String,
    salt: Zeroizing<String>,
}

#[derive(Deserialize)]
struct RawCollect {
    project_id: String,
    /// Not in iteration 7's snapshot: honoured when a control plane sends it.
    #[serde(default)]
    excluded_paths: Vec<String>,
    /// Analytics v2: events carry the request's details and the script's v2 fields.
    #[serde(default)]
    v2: bool,
}

// No `Debug`: `key_pem` is a secret.
#[derive(Deserialize)]
struct RawCertificate {
    id: String,
    #[serde(default)]
    names: Vec<String>,
    chain_pem: String,
    key_pem: Zeroizing<String>,
}

#[derive(Deserialize)]
struct RawChallenge {
    hostname: String,
    token: String,
    key_authorization: String,
}

#[derive(Deserialize)]
struct RawHost {
    hostname: String,
    #[serde(default)]
    service_id: Option<String>,
    #[serde(default)]
    certificate_id: Option<String>,
    #[serde(default)]
    redirect_to: Option<String>,
    #[serde(default)]
    moved_to: Option<String>,
    /// From iteration 5; absent or empty when the host has no mounts.
    #[serde(default)]
    paths: Vec<RawPath>,
}

#[derive(Deserialize)]
struct RawPath {
    prefix: String,
    service_id: String,
}

#[derive(Deserialize)]
struct RawService {
    id: String,
    #[serde(default)]
    environment_id: String,
    #[serde(default)]
    name: String,
    status: String,
    #[serde(default)]
    internal_name: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    limits: RawLimits,
    #[serde(default)]
    upstreams: Vec<RawUpstream>,
    /// From iteration 5: `"auth"` for the auth runtime.
    #[serde(default)]
    platform: Option<String>,
    /// From iteration 7: present when the service's project collects analytics.
    #[serde(default)]
    analytics: Option<RawCollect>,
}

#[derive(Deserialize)]
struct RawSandbox {
    hostname: String,
    #[serde(default)]
    certificate_id: Option<String>,
    address: String,
    port: u16,
    key_sha256: String,
    #[serde(default)]
    as_localhost: bool,
    #[serde(default)]
    limits: RawLimits,
}

#[derive(Deserialize, Default)]
struct RawLimits {
    #[serde(default)]
    max_requests: Option<u64>,
    #[serde(default)]
    max_body_bytes: Option<u64>,
    #[serde(default)]
    response_head_timeout_s: Option<u64>,
}

impl From<RawLimits> for Limits {
    fn from(raw: RawLimits) -> Self {
        Self {
            max_requests: raw.max_requests.map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
            max_body_bytes: raw.max_body_bytes,
            response_head_timeout: raw.response_head_timeout_s.filter(|s| *s > 0).map(Duration::from_secs),
        }
    }
}

#[derive(Deserialize)]
struct RawUpstream {
    #[serde(default)]
    instance_id: String,
    #[serde(default)]
    node_id: String,
    address: String,
    #[serde(default)]
    port: Option<u16>,
    state: String,
    #[serde(default)]
    wake_url: Option<String>,
}

#[derive(Deserialize)]
struct RawEnvironment {
    id: String,
    #[serde(default)]
    sources: Vec<String>,
}

/// Why a snapshot (or one entry in it) was refused. Never carries snapshot
/// content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteError(pub String);

impl std::fmt::Display for RouteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RouteError {}

fn err(msg: impl Into<String>) -> RouteError {
    RouteError(msg.into())
}

/// Entries of a snapshot that were skipped, by kind and identifier.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Skipped(pub Vec<String>);

/// Lowercases a DNS name and drops a trailing dot. `None` if it is not a
/// hostname (letters, digits, `-`, `_` and dots, at most 253 bytes; a
/// leading `*.` when `wildcard` is allowed).
pub fn normalize_hostname(name: &str, wildcard: bool) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let rest = match name.strip_prefix("*.") {
        Some(rest) if wildcard => rest,
        Some(_) => return None,
        None => name,
    };
    if rest.is_empty() || name.len() > 253 {
        return None;
    }
    let label_ok = |l: &str| {
        !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if !rest.split('.').all(label_ok) {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

/// `https://<hostname>[:<port>]`, with a hostname as [`normalize_hostname`] takes it.
fn normalize_origin(origin: &str) -> Option<String> {
    let authority = origin.strip_prefix("https://")?;
    match authority.split_once(':') {
        Some((host, port)) => {
            Some(format!("https://{}:{}", normalize_hostname(host, false)?, port.parse::<u16>().ok()?))
        }
        None => Some(format!("https://{}", normalize_hostname(authority, false)?)),
    }
}

fn parse_wake_url(url: &str) -> Result<WakeTarget, RouteError> {
    let uri: Uri = url.parse().map_err(|_| err("wake_url: invalid URL"))?;
    if uri.scheme_str() != Some("https") {
        return Err(err("wake_url: must be https"));
    }
    let host = uri.host().ok_or_else(|| err("wake_url: missing host"))?;
    let host: IpAddr = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .map_err(|_| err("wake_url: host must be an IP address"))?;
    let port = uri.port_u16().unwrap_or(443);
    let path = uri.path_and_query().map(|p| p.as_str().to_owned()).unwrap_or_else(|| "/".to_owned());
    Ok(WakeTarget { host, port, path })
}

fn fingerprint(chain_pem: &str, key_pem: &str) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(&(chain_pem.len() as u64).to_be_bytes());
    ctx.update(chain_pem.as_bytes());
    ctx.update(key_pem.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

fn parse_certificate(raw: &RawCertificate, previous: &Snapshot) -> Result<Certificate, RouteError> {
    let names: Vec<Box<str>> = raw
        .names
        .iter()
        .map(|n| normalize_hostname(n, true).map(String::into_boxed_str).ok_or_else(|| err("invalid name")))
        .collect::<Result<_, _>>()?;
    if names.is_empty() {
        return Err(err("no names"));
    }
    let fingerprint = fingerprint(&raw.chain_pem, &raw.key_pem);
    if let Some(prev) = previous.certificates.get(raw.id.as_str())
        && prev.fingerprint == fingerprint
    {
        return Ok(Certificate { fingerprint, names, key: prev.key.clone() });
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(raw.chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|_| err("invalid chain_pem"))?;
    if chain.is_empty() {
        return Err(err("chain_pem holds no certificate"));
    }
    let key = PrivateKeyDer::from_pem_slice(raw.key_pem.as_bytes()).map_err(|_| err("invalid key_pem"))?;
    let signing_key =
        crate::tls::provider().key_provider.load_private_key(key).map_err(|_| err("unsupported private key"))?;
    let certified = CertifiedKey::new(chain, signing_key);
    match certified.keys_match() {
        // `Unknown`: the key type cannot be compared; the handshake will tell.
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {}
        Err(_) => return Err(err("key_pem does not match the certificate")),
    }
    Ok(Certificate { fingerprint, names, key: Arc::new(certified) })
}

/// `services[].analytics`. Invalid rules are left out (and reported); a
/// missing project id turns collection off for the service.
fn parse_collect(raw: RawCollect, skipped: &mut Vec<String>, id: &str) -> Option<Collect> {
    if raw.project_id.is_empty() || raw.project_id.len() > 64 || !raw.project_id.is_ascii() {
        skipped.push(format!("service {id}: analytics without a valid project_id"));
        return None;
    }
    let mut excluded = Vec::with_capacity(raw.excluded_paths.len().min(20));
    for rule in raw.excluded_paths.iter().take(20) {
        match Exclusion::parse(rule) {
            Some(r) => excluded.push(r),
            None => skipped.push(format!("service {id}: invalid analytics excluded path")),
        }
    }
    Some(Collect { project_id: raw.project_id.into(), excluded: excluded.into_boxed_slice(), v2: raw.v2 })
}

fn parse_service(
    raw: RawService,
    registry: &ServiceRegistry,
    skipped: &mut Vec<String>,
) -> Result<(Service, Option<String>), RouteError> {
    let platform = match raw.platform.as_deref() {
        None => None,
        Some("auth") => Some(Platform::Auth),
        Some("console") => Some(Platform::Console),
        Some("registry") => Some(Platform::Registry),
        Some("data") => Some(Platform::Data),
        // A platform service this version does not know must not route.
        Some(_) => return Err(err("unknown platform")),
    };
    // A tenant service belongs to an environment; a platform service may not.
    if raw.id.is_empty() || (platform.is_none() && raw.environment_id.is_empty()) {
        return Err(err("missing id or environment_id"));
    }
    let status = match raw.status.as_str() {
        "active" => ServiceStatus::Active,
        "releasing" => ServiceStatus::Releasing,
        "suspended" => ServiceStatus::Suspended,
        // A status this version does not know must not route traffic.
        _ => return Err(err("unknown status")),
    };
    let mut upstreams = Vec::with_capacity(raw.upstreams.len());
    for u in raw.upstreams {
        let ip: IpAddr = u.address.parse().map_err(|_| err("upstream.address must be an IP address"))?;
        let port = u.port.or(raw.port).filter(|p| *p != 0).ok_or_else(|| err("upstream without a port"))?;
        let state = match u.state.as_str() {
            "running" => UpstreamState::Running,
            "sleeping" => UpstreamState::Sleeping,
            // Unknown states get no new requests, like `draining`.
            _ => UpstreamState::Draining,
        };
        // A platform service is never woken, whatever the routes say.
        let wake = match platform {
            Some(_) => None,
            None => u.wake_url.as_deref().map(parse_wake_url).transpose()?,
        };
        upstreams.push(Upstream {
            instance_id: u.instance_id.into(),
            node_id: u.node_id.into(),
            addr: SocketAddr::new(ip, port),
            state,
            wake,
        });
    }
    let internal_name = match raw.internal_name {
        // Instances never reach a platform service by name.
        Some(_) if platform.is_some() => None,
        Some(n) => Some(normalize_hostname(&n, false).ok_or_else(|| err("invalid internal_name"))?),
        None => None,
    };
    // Platform services never collect.
    let analytics = match raw.analytics {
        Some(c) if platform.is_none() => parse_collect(c, skipped, &printable(&raw.id)),
        _ => None,
    };
    let state = registry.get(&raw.id);
    state.set_platform(platform.is_some());
    Ok((
        Service {
            id: raw.id.into(),
            platform,
            environment_id: raw.environment_id.into(),
            name: raw.name.into(),
            status,
            limits: raw.limits.into(),
            upstreams,
            analytics,
            state,
        },
        internal_name,
    ))
}

/// What requests to a port of a sandbox go to, and what lets them in. `hostname` is its name, which stands for nothing
/// else ever.
fn parse_sandbox(raw: RawSandbox, hostname: &str, registry: &ServiceRegistry) -> Result<(Service, Port), RouteError> {
    let port = Port::parse(&raw.key_sha256, raw.as_localhost.then_some(raw.port))
        .ok_or_else(|| err("key_sha256 must be base64 of 32 bytes"))?;
    let ip: IpAddr = raw.address.parse().map_err(|_| err("address must be an IP address"))?;
    if raw.port == 0 {
        return Err(err("without a port"));
    }
    let upstream = Upstream {
        instance_id: hostname.into(),
        node_id: "".into(),
        addr: SocketAddr::new(ip, raw.port),
        state: UpstreamState::Running,
        wake: None,
    };
    // Counted for its limits, and reported to nobody.
    let state = registry.get(hostname);
    state.set_platform(true);
    let service = Service {
        id: hostname.into(),
        platform: Some(Platform::Sandbox),
        environment_id: "".into(),
        name: "".into(),
        status: ServiceStatus::Active,
        limits: raw.limits.into(),
        upstreams: vec![upstream],
        analytics: None,
        state,
    };
    Ok((service, port))
}

/// Parses a snapshot body. `previous` lends its parsed certificates;
/// `registry` provides the per-service state.
pub fn parse_snapshot(
    body: &[u8],
    previous: &Snapshot,
    registry: &ServiceRegistry,
) -> Result<(Snapshot, Skipped), RouteError> {
    // serde's message may quote input, and the input holds private keys:
    // report only where parsing stopped.
    let raw: RawSnapshot = serde_json::from_slice(body).map_err(|e| {
        err(format!("invalid snapshot JSON ({:?} error at line {}, column {})", e.classify(), e.line(), e.column()))
    })?;
    let mut skipped = Vec::new();
    let mut snapshot = Snapshot { generation: raw.generation, ..Snapshot::default() };
    for domain in raw.apps_domain.iter().chain(&raw.former_apps_domains) {
        match normalize_hostname(domain, false) {
            Some(d) => snapshot.apps_domains.push(d.into()),
            None => skipped.push("apps_domain: invalid hostname".to_owned()),
        }
    }

    for p in &raw.trusted_proxies {
        match p.parse::<Cidr>() {
            Ok(c) => snapshot.trusted_proxies.push(c),
            Err(_) => skipped.push("trusted_proxies entry: invalid CIDR".to_owned()),
        }
    }

    if let Some(a) = &raw.analytics {
        match Salt::parse(&a.day, &a.salt) {
            Some(salt) => snapshot.analytics_salt = Some(Arc::new(salt)),
            // Never the salt itself: it is a secret.
            None => skipped.push("analytics: invalid day or salt".to_owned()),
        }
    }
    if let Some(cp) = &raw.control_plane {
        match crate::internal_source::SourceKey::parse(&cp.key) {
            Some(key) => snapshot.control_plane_key = Some(Arc::new(key)),
            None => skipped.push("control_plane: invalid key".to_owned()),
        }
    }

    for raw_cert in &raw.certificates {
        match parse_certificate(raw_cert, previous) {
            Ok(cert) => {
                for name in &cert.names {
                    match name.strip_prefix("*.") {
                        Some(parent) => snapshot.wildcard_names.insert(parent.into(), cert.key.clone()),
                        None => snapshot.exact_names.insert(name.clone(), cert.key.clone()),
                    };
                }
                snapshot.certificates.insert(raw_cert.id.as_str().into(), cert);
            }
            Err(e) => skipped.push(format!("certificate {}: {e}", printable(&raw_cert.id))),
        }
    }

    for raw_service in raw.services {
        let id = printable(&raw_service.id);
        match parse_service(raw_service, registry, &mut skipped) {
            Ok((service, internal_name)) => {
                let service = Arc::new(service);
                if let Some(name) = internal_name {
                    snapshot
                        .internal
                        .entry(service.environment_id.clone())
                        .or_default()
                        .insert(name.into(), service.clone());
                }
                snapshot.services.insert(service.id.clone(), service);
            }
            Err(e) => skipped.push(format!("service {id}: {e}")),
        }
    }

    for h in raw.hosts {
        let Some(hostname) = normalize_hostname(&h.hostname, false) else {
            skipped.push(format!("host {}: invalid hostname", printable(&h.hostname)));
            continue;
        };
        let redirect_to = match h.redirect_to {
            None => None,
            Some(target) => match normalize_hostname(&target, false) {
                Some(t) => Some(t.into_boxed_str()),
                None => {
                    skipped.push(format!("host {hostname}: invalid redirect_to"));
                    continue;
                }
            },
        };
        let moved_to = h.moved_to.as_deref().and_then(normalize_origin).map(String::into_boxed_str);
        if h.moved_to.is_some() && moved_to.is_none() {
            // The host itself goes on.
            skipped.push(format!("host {hostname}: invalid moved_to"));
        }
        let service = h.service_id.as_deref().and_then(|id| snapshot.services.get(id)).cloned();
        let certificate =
            h.certificate_id.as_deref().and_then(|id| snapshot.certificates.get(id)).map(|c| c.key.clone());
        let host_is_platform = service.as_ref().is_some_and(|s| s.platform.is_some());
        let mut paths: Vec<PathRoute> = Vec::with_capacity(h.paths.len());
        for p in h.paths {
            let header = match HeaderValue::from_str(&p.prefix) {
                Ok(v) if valid_prefix(&p.prefix) => v,
                _ => {
                    skipped.push(format!("host {hostname}: invalid path prefix"));
                    continue;
                }
            };
            if paths.iter().any(|q| *q.prefix == *p.prefix) {
                skipped.push(format!("host {hostname}: duplicate path prefix"));
                continue;
            }
            let service = snapshot.services.get(p.service_id.as_str()).cloned();
            // A platform service is mounted only on a host whose own service is one too (the
            // console's host, a project's API host): no app can put one under its hostname.
            if service.as_ref().is_some_and(|s| s.platform.is_some()) && !host_is_platform {
                skipped.push(format!("host {hostname}: path route to a platform service on a tenant host"));
                continue;
            }
            paths.push(PathRoute { prefix: p.prefix.into(), header, service });
        }
        // Longest first: the first match is the longest one.
        paths.sort_by_key(|p| std::cmp::Reverse(p.prefix.len()));
        let apps_domain = snapshot.apps_domain_of(&hostname);
        if hostname.parse::<Ipv4Addr>().is_ok() {
            snapshot.address_host = Some(hostname.as_str().into());
        }
        snapshot.hosts.insert(
            hostname.into(),
            Host {
                service,
                paths: paths.into_boxed_slice(),
                apps_domain,
                redirect_to,
                moved_to,
                port: None,
                certificate,
            },
        );
    }

    for mut s in raw.sandboxes {
        let Some(hostname) = normalize_hostname(&s.hostname, false) else {
            skipped.push(format!("sandbox {}: invalid hostname", printable(&s.hostname)));
            continue;
        };
        if snapshot.hosts.contains_key(hostname.as_str()) {
            skipped.push(format!("sandbox {hostname}: the name of a host"));
            continue;
        }
        let certificate = s.certificate_id.take();
        let certificate = certificate.and_then(|id| Some(snapshot.certificates.get(id.as_str())?.key.clone()));
        let (service, port) = match parse_sandbox(s, &hostname, registry) {
            Ok((service, port)) => (Arc::new(service), Box::new(port)),
            Err(e) => {
                skipped.push(format!("sandbox {hostname}: {e}"));
                continue;
            }
        };
        // Its count goes on from snapshot to snapshot, as that of every service in this list.
        snapshot.services.insert(service.id.clone(), service.clone());
        let host = Host {
            service: Some(service),
            paths: Box::default(),
            apps_domain: snapshot.apps_domain_of(&hostname),
            redirect_to: None,
            moved_to: None,
            port: Some(port),
            certificate,
        };
        snapshot.hosts.insert(hostname.into(), host);
    }

    for env in raw.environments {
        for source in &env.sources {
            match source.parse::<IpAddr>() {
                Ok(ip) => {
                    snapshot.sources.insert(ip.to_canonical(), env.id.as_str().into());
                }
                Err(_) => skipped.push(format!("environment {}: invalid source address", printable(&env.id))),
            }
        }
    }

    for c in raw.acme_challenges {
        let Some(hostname) = normalize_hostname(&c.hostname, false) else {
            skipped.push("acme challenge: invalid hostname".to_owned());
            continue;
        };
        // Tokens are base64url (RFC 8555); anything else cannot be asked for.
        let token_ok = !c.token.is_empty()
            && c.token.len() <= 512
            && c.token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !token_ok || c.key_authorization.is_empty() || !c.key_authorization.is_ascii() {
            skipped.push(format!("acme challenge for {hostname}: invalid token"));
            continue;
        }
        snapshot.challenges.insert(
            c.token.into(),
            Challenge { hostname: hostname.into(), key_authorization: c.key_authorization.into() },
        );
    }

    Ok((snapshot, Skipped(skipped)))
}

/// An identifier from the control plane, made safe for a log line.
fn printable(id: &str) -> String {
    id.chars().take(64).map(|c| if c.is_ascii_graphic() { c } else { '?' }).collect()
}

// ---- store -------------------------------------------------------------------

/// The current snapshot, shared by every connection and by the TLS
/// certificate resolver.
pub struct RouteStore {
    current: RwLock<Arc<Snapshot>>,
    loaded: AtomicBool,
    changed: watch::Sender<u64>,
}

impl Default for RouteStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteStore {
    pub fn new() -> Self {
        let (changed, _) = watch::channel(0);
        Self { current: RwLock::new(Arc::new(Snapshot::default())), loaded: AtomicBool::new(false), changed }
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.current.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Whether any snapshot has been received since the process started.
    pub fn has_snapshot(&self) -> bool {
        self.loaded.load(Ordering::Acquire)
    }

    pub fn replace(&self, snapshot: Snapshot) {
        let generation = snapshot.generation;
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(snapshot);
        self.loaded.store(true, Ordering::Release);
        self.changed.send_replace(generation);
    }

    /// Waits until the first snapshot is installed, at most `within`; whether it was.
    pub async fn first_snapshot(&self, within: std::time::Duration) -> bool {
        let mut changed = self.changed.subscribe();
        if self.has_snapshot() {
            return true;
        }
        let wait = async {
            while !self.has_snapshot() {
                if changed.changed().await.is_err() {
                    break;
                }
            }
        };
        let _ = tokio::time::timeout(within, wait).await;
        self.has_snapshot()
    }

    /// Notified with the generation whenever a snapshot is installed.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
}

impl std::fmt::Debug for RouteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteStore").field("generation", &self.snapshot().generation).finish_non_exhaustive()
    }
}

/// Picks the `https` listener's certificate by SNI from the current
/// snapshot; without SNI the address host's. None of them: the handshake is refused.
#[derive(Debug)]
pub struct CertificateResolver(pub Arc<RouteStore>);

impl ResolvesServerCert for CertificateResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let snapshot = self.0.snapshot();
        snapshot.certificate_for(client_hello.server_name().or(snapshot.address_host())?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn first_snapshot_waits_for_the_first_install_or_gives_up() {
        let store = std::sync::Arc::new(RouteStore::new());
        assert!(!store.first_snapshot(std::time::Duration::from_secs(10)).await);
        let later = store.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            later.replace(Snapshot::default());
        });
        assert!(store.first_snapshot(std::time::Duration::from_secs(10)).await);
        assert!(store.first_snapshot(std::time::Duration::ZERO).await);
    }

    fn parse(json: serde_json::Value) -> (Snapshot, Skipped) {
        parse_snapshot(json.to_string().as_bytes(), &Snapshot::default(), &ServiceRegistry::default()).unwrap()
    }

    #[test]
    fn hostnames() {
        assert_eq!(
            normalize_hostname("Web-P4K9.Apps.Example.COM.", false).as_deref(),
            Some("web-p4k9.apps.example.com")
        );
        assert_eq!(normalize_hostname("*.apps.example.com", true).as_deref(), Some("*.apps.example.com"));
        assert_eq!(normalize_hostname("*.apps.example.com", false), None);
        for bad in ["", ".", "a..b", "a b", "a/b", "exa\u{301}mple.com", "host:80", "*.", "a.*.b"] {
            assert_eq!(normalize_hostname(bad, true), None, "{bad:?}");
        }
        assert_eq!(normalize_hostname(&"a".repeat(64), false), None);
        assert_eq!(normalize_hostname(&format!("{}.com", "a.".repeat(130)), false), None);
    }

    #[test]
    fn origins() {
        assert_eq!(normalize_origin("https://Shop.example.com").as_deref(), Some("https://shop.example.com"));
        assert_eq!(normalize_origin("https://a.example:8443").as_deref(), Some("https://a.example:8443"));
        for bad in [
            "shop.example.com",
            "http://a.example",
            "https://",
            "https://a.example/",
            "https://a.example:x",
            "https://a.example:99999",
            "https://u@a.example",
            "https://a.example\r\nx: y",
        ] {
            assert_eq!(normalize_origin(bad), None, "{bad:?}");
        }
    }

    /// Of a server that had other names: each app host belongs to the domain it is under, present
    /// or former, and a host goes on when only its new address is no address.
    #[test]
    fn names_the_server_had_before() {
        let (s, skipped) = parse(serde_json::json!({
            "generation": 1,
            "apps_domain": "apps.example.com",
            "former_apps_domains": ["apps.203-0-113-5.nip.io", "bad domain"],
            "hosts": [
                { "hostname": "web-p4k9.apps.example.com" },
                { "hostname": "web-p4k9.apps.203-0-113-5.nip.io", "moved_to": "https://web-p4k9.apps.example.com" },
                { "hostname": "203.0.113.5", "moved_to": "console.example.com" }
            ]
        }));
        assert_eq!(skipped.0, ["apps_domain: invalid hostname", "host 203.0.113.5: invalid moved_to"]);
        let host = |name: &str| (s.hosts[name].apps_domain.as_deref(), s.hosts[name].moved_to.as_deref());
        assert_eq!(host("web-p4k9.apps.example.com"), (Some("apps.example.com"), None));
        let former = (Some("apps.203-0-113-5.nip.io"), Some("https://web-p4k9.apps.example.com"));
        assert_eq!(host("web-p4k9.apps.203-0-113-5.nip.io"), former);
        assert_eq!(host("203.0.113.5"), (None, None));
    }

    #[test]
    fn services_hosts_and_environments() {
        let (s, skipped) = parse(serde_json::json!({
            "generation": 7,
            "apps_domain": "apps.example.com",
            "trusted_proxies": ["173.245.48.0/20", "bogus"],
            "certificates": [],
            "acme_challenges": [
                { "hostname": "Shop.example.com", "token": "tok_1-A", "key_authorization": "tok_1-A.thumb" },
                { "hostname": "shop.example.com", "token": "../etc", "key_authorization": "x" }
            ],
            "hosts": [
                { "hostname": "web-p4k9.apps.example.com", "service_id": "svc-1", "certificate_id": null, "redirect_to": null },
                { "hostname": "www.example.com", "service_id": "svc-1", "redirect_to": "example.com" },
                { "hostname": "new.example.com", "service_id": "svc-none" },
                { "hostname": "bad host", "service_id": "svc-1" }
            ],
            "services": [
                { "id": "svc-1", "environment_id": "env-a", "name": "web", "status": "active",
                  "internal_name": "web.internal", "port": 8080,
                  "limits": { "max_requests": 200, "max_body_bytes": 104857600, "response_head_timeout_s": 60 },
                  "upstreams": [
                    { "instance_id": "i-1", "node_id": "n-1", "address": "10.96.7.21", "port": 8080, "state": "running",
                      "wake_url": "https://10.90.0.7:8491/node/v1/instances/i-1/wake" },
                    { "instance_id": "i-2", "node_id": "n-1", "address": "10.96.7.22", "state": "sleeping" },
                    { "instance_id": "i-3", "node_id": "n-1", "address": "10.96.7.23", "state": "weird" }
                  ] },
                { "id": "svc-2", "environment_id": "env-b", "name": "api", "status": "paused", "upstreams": [] },
                { "id": "svc-3", "environment_id": "env-b", "name": "api", "status": "releasing",
                  "internal_name": "api.internal", "upstreams": [ { "address": "not-an-ip", "port": 1, "state": "running" } ] }
            ],
            "environments": [ { "id": "env-a", "sources": ["10.96.7.21", "::ffff:10.96.7.22", "x"] } ]
        }));
        assert_eq!(s.generation, 7);
        assert_eq!(skipped.0.len(), 6, "{skipped:?}");
        assert_eq!(s.trusted_proxies.len(), 1);
        let svc = &s.services["svc-1"];
        assert_eq!(svc.status, ServiceStatus::Active);
        assert_eq!(svc.limits.max_requests, Some(200));
        assert_eq!(svc.limits.response_head_timeout, Some(Duration::from_secs(60)));
        assert_eq!(svc.upstreams.len(), 3);
        assert_eq!(svc.upstreams[0].wake.as_ref().unwrap().port, 8491);
        // The service port is the default for upstreams without one.
        assert_eq!(svc.upstreams[1].addr, "10.96.7.22:8080".parse().unwrap());
        assert_eq!(svc.upstreams[2].state, UpstreamState::Draining);
        assert!(!s.services.contains_key("svc-2"));
        assert!(!s.services.contains_key("svc-3"));

        assert!(s.hosts["web-p4k9.apps.example.com"].service.is_some());
        assert_eq!(s.apps_domains.iter().map(|d| &**d).collect::<Vec<_>>(), ["apps.example.com"]);
        assert_eq!(s.hosts["web-p4k9.apps.example.com"].apps_domain.as_deref(), Some("apps.example.com"));
        assert_eq!(s.hosts["www.example.com"].apps_domain, None);
        assert_eq!(s.hosts["www.example.com"].redirect_to.as_deref(), Some("example.com"));
        assert!(s.hosts["new.example.com"].service.is_none());

        assert_eq!(s.environment_of("10.96.7.21".parse().unwrap()), Some("env-a"));
        assert_eq!(s.environment_of("::ffff:10.96.7.21".parse().unwrap()), Some("env-a"));
        assert_eq!(s.environment_of("10.96.7.22".parse().unwrap()), Some("env-a"));
        assert_eq!(s.environment_of("10.96.7.99".parse().unwrap()), None);
        assert!(s.internal_service("env-a", "web.internal").is_some());
        assert!(s.internal_service("env-b", "web.internal").is_none());

        assert_eq!(&*s.challenge("tok_1-A").unwrap().hostname, "shop.example.com");
        assert!(s.challenge("../etc").is_none());
    }

    #[test]
    fn path_routes() {
        let svc = |id: &str| serde_json::json!({ "id": id, "environment_id": "e", "status": "active", "port": 80 });
        let (s, skipped) = parse(serde_json::json!({
            "generation": 1,
            "services": [ svc("web"), svc("api"), svc("v2") ],
            "hosts": [
                { "hostname": "a.example.com", "service_id": "web",
                  "paths": [ { "prefix": "/api", "service_id": "api" },
                             { "prefix": "/api/v2", "service_id": "v2" },
                             { "prefix": "/gone", "service_id": "missing" },
                             { "prefix": "/api/", "service_id": "api" },
                             { "prefix": "/a/../b", "service_id": "api" },
                             { "prefix": "/x*", "service_id": "api" },
                             { "prefix": "/", "service_id": "api" },
                             { "prefix": "/api", "service_id": "v2" } ] },
                { "hostname": "b.example.com", "service_id": "web" },
                { "hostname": "c.example.com", "service_id": "web", "paths": [] }
            ]
        }));
        assert_eq!(skipped.0.len(), 5, "{skipped:?}");
        let host = &s.hosts["a.example.com"];
        let id = |path: &str| {
            let (service, route) = host.route(path);
            (service.map(|s| s.id.to_string()), route.map(|r| r.header.to_str().unwrap_or("").to_owned()))
        };
        assert_eq!(id("/api"), (Some("api".into()), Some("/api".into())));
        assert_eq!(id("/api/x"), (Some("api".into()), Some("/api".into())));
        assert_eq!(id("/api/v2"), (Some("v2".into()), Some("/api/v2".into())));
        assert_eq!(id("/api/v2/y"), (Some("v2".into()), Some("/api/v2".into())));
        assert_eq!(id("/api/v20"), (Some("api".into()), Some("/api".into())));
        assert_eq!(id("/apix"), (Some("web".into()), None));
        assert_eq!(id("/"), (Some("web".into()), None));
        assert_eq!(id("/API"), (Some("web".into()), None));
        // A mount whose service is not in the snapshot answers like a host
        // without a deployment, never with the host's service.
        assert_eq!(id("/gone/x"), (None, Some("/gone".into())));
        // No field, or an empty one: the host's service for every path.
        for h in ["b.example.com", "c.example.com"] {
            assert_eq!(s.hosts[h].route("/api").0.map(|s| &*s.id), Some("web"));
        }
    }

    #[test]
    fn platform_services() {
        let (s, skipped) = parse(serde_json::json!({
            "generation": 1,
            "services": [
                { "id": "auth", "platform": "auth", "status": "active", "internal_name": "auth.internal",
                  "upstreams": [ { "address": "10.90.0.2", "port": 8081, "state": "running",
                                   "wake_url": "https://10.90.0.7:8491/node/v1/instances/x/wake" } ] },
                { "id": "console", "platform": "console", "status": "active",
                  "upstreams": [ { "address": "10.90.0.1", "port": 8080, "state": "running", "wake_url": null } ] },
                { "id": "other", "platform": "billing", "status": "active", "upstreams": [] },
                { "id": "web", "environment_id": "e", "status": "active", "port": 80 }
            ],
            "hosts": [
                { "hostname": "acme.auth.example.com", "service_id": "auth" },
                { "hostname": "console.example.com", "service_id": "console" },
                { "hostname": "web.apps.example.com", "service_id": "web",
                  "paths": [ { "prefix": "/auth", "service_id": "auth" } ] }
            ]
        }));
        assert_eq!(skipped.0.len(), 2, "{skipped:?}");
        let auth = &s.services["auth"];
        assert_eq!(auth.platform, Some(Platform::Auth));
        assert!(auth.upstreams[0].wake.is_none());
        assert!(auth.state.is_platform());
        assert!(s.internal_service("", "auth.internal").is_none());
        assert!(!s.services.contains_key("other"));
        assert_eq!(s.services["console"].platform, Some(Platform::Console));
        assert!(s.services["console"].state.is_platform());
        assert_eq!(s.hosts["console.example.com"].route("/v1/me").0.map(|s| &*s.id), Some("console"));
        assert!(s.services["web"].platform.is_none());
        assert!(!s.services["web"].state.is_platform());
        assert_eq!(s.hosts["acme.auth.example.com"].route("/x").0.map(|s| &*s.id), Some("auth"));
        assert_eq!(s.hosts["web.apps.example.com"].route("/auth").0.map(|s| &*s.id), Some("web"));
    }

    #[test]
    fn a_platform_service_is_mounted_only_on_a_platform_host() {
        let up = serde_json::json!([ { "address": "10.90.0.1", "port": 5050, "state": "running", "wake_url": null } ]);
        let (s, skipped) = parse(serde_json::json!({
            "generation": 1,
            "services": [
                { "id": "console", "platform": "console", "status": "active", "upstreams": up },
                { "id": "registry", "platform": "registry", "status": "active", "upstreams": up,
                  "limits": { "max_body_bytes": 1_099_511_627_776_u64 } },
                { "id": "data", "platform": "data", "status": "active", "upstreams": up },
                { "id": "auth", "platform": "auth", "status": "active", "upstreams": up },
                { "id": "web", "environment_id": "e", "status": "active", "port": 80 }
            ],
            "hosts": [
                { "hostname": "console.example.com", "service_id": "console",
                  "paths": [ { "prefix": "/v2", "service_id": "registry" },
                             { "prefix": "/docs", "service_id": "web" } ] },
                { "hostname": "p4k9x2m7qa.apps.example.com", "service_id": "auth",
                  "paths": [ { "prefix": "/rest/v1", "service_id": "data" } ] },
                { "hostname": "web.apps.example.com", "service_id": "web",
                  "paths": [ { "prefix": "/v2", "service_id": "registry" },
                             { "prefix": "/rest/v1", "service_id": "data" },
                             { "prefix": "/api", "service_id": "web" } ] },
                { "hostname": "gone.apps.example.com", "service_id": "missing",
                  "paths": [ { "prefix": "/v2", "service_id": "registry" } ] }
            ]
        }));
        let on = |host: &str, path: &str| s.hosts[host].route(path).0.map(|s| s.id.to_string());
        // The console's host: /v2 to the registry, the rest to the console.
        assert_eq!(s.services["registry"].platform, Some(Platform::Registry));
        assert_eq!(s.services["registry"].limits.max_body_bytes, Some(1 << 40));
        assert_eq!(on("console.example.com", "/v2/"), Some("registry".into()));
        assert_eq!(on("console.example.com", "/v2/acme/web/blobs/uploads/x"), Some("registry".into()));
        assert_eq!(on("console.example.com", "/v1/me"), Some("console".into()));
        // A project's API host: /rest/v1 to data, the rest to auth.
        assert_eq!(s.services["data"].platform, Some(Platform::Data));
        assert_eq!(on("p4k9x2m7qa.apps.example.com", "/rest/v1/todos"), Some("data".into()));
        assert_eq!(on("p4k9x2m7qa.apps.example.com", "/auth/v1/token"), Some("auth".into()));
        // An app's host: platform mounts skipped, each with the message; its own mounts stay.
        let tenant: Vec<&String> =
            skipped.0.iter().filter(|m| m.ends_with("path route to a platform service on a tenant host")).collect();
        assert_eq!(tenant.len(), 3, "{skipped:?}");
        assert!(tenant.iter().filter(|m| m.starts_with("host web.apps.example.com:")).count() == 2);
        assert_eq!(on("web.apps.example.com", "/v2/x"), Some("web".into()));
        assert_eq!(on("web.apps.example.com", "/rest/v1/todos"), Some("web".into()));
        assert_eq!(s.hosts["web.apps.example.com"].route("/api").1.map(|r| &*r.prefix), Some("/api"));
        // A host whose own service is not in the snapshot is no platform host.
        assert!(s.hosts["gone.apps.example.com"].paths.is_empty());
        // A platform host with a tenant mount: served by the tenant, as before the rule (the
        // control plane never sends one; the rule is about who may name a platform service).
        assert_eq!(on("console.example.com", "/docs/x"), Some("web".into()));
        assert_eq!(skipped.0.len(), 3, "{skipped:?}");
    }

    #[test]
    fn ports_of_sandboxes_are_hosts_that_open_with_a_key() {
        let port = |name: &str, change: serde_json::Value| {
            let mut port = serde_json::json!({
                "hostname": format!("{name}.apps.example.com"), "certificate_id": null, "address": "10.90.28.122",
                "port": 5173, "key_sha256": "u2Iu6quo1D5MfLsbt2T2SMsJWpi0qkh5iP8iiIJb8+o=", "as_localhost": false,
                "limits": { "max_requests": 64, "max_body_bytes": 104_857_600, "response_head_timeout_s": 60 }
            });
            let change = change.as_object().unwrap().clone();
            port.as_object_mut().unwrap().extend(change);
            port
        };
        let (s, skipped) = parse(serde_json::json!({
            "generation": 1,
            "apps_domain": "apps.example.com",
            "services": [ { "id": "web", "environment_id": "e", "status": "active", "port": 80 } ],
            "hosts": [ { "hostname": "sbx-taken.apps.example.com", "service_id": "web" } ],
            "sandboxes": [
                port("sbx-good", serde_json::json!({})),
                port("sbx-local", serde_json::json!({ "as_localhost": true })),
                port("sbx-taken", serde_json::json!({})),
                port("sbx-hash", serde_json::json!({ "key_sha256": "c2hvcnQ=" })),
                port("sbx-address", serde_json::json!({ "address": "localhost" })),
                port("sbx-port", serde_json::json!({ "port": 0 })),
                port("sbx bad", serde_json::json!({}))
            ]
        }));
        let host = &s.hosts["sbx-good.apps.example.com"];
        let local = |name: &str| s.hosts[name].port.as_ref().unwrap().local;
        assert_eq!((local("sbx-good.apps.example.com"), local("sbx-local.apps.example.com")), (None, Some(5173)));
        assert_eq!(host.apps_domain.as_deref(), Some("apps.example.com"));
        let service = host.route("/any").0.unwrap();
        assert_eq!((service.platform, service.status), (Some(Platform::Sandbox), ServiceStatus::Active));
        assert_eq!(service.upstreams[0].addr, "10.90.28.122:5173".parse().unwrap());
        assert_eq!((service.limits.max_requests, service.limits.max_body_bytes), (Some(64), Some(104_857_600)));
        assert_eq!(service.limits.response_head_timeout, Some(Duration::from_secs(60)));
        assert!(service.state.is_platform());
        assert!(Arc::ptr_eq(service, &s.services["sbx-good.apps.example.com"]));
        // A name that an app has is the app's, and an entry that cannot be read leads nowhere.
        let taken = &s.hosts["sbx-taken.apps.example.com"];
        assert!(taken.port.is_none() && &*taken.route("/").0.unwrap().id == "web");
        assert_eq!((s.hosts.len(), s.services.len(), skipped.0.len()), (3, 3, 5), "{skipped:?}");
    }

    #[test]
    fn analytics_salt_and_collection() {
        let (snapshot, skipped) = parse(serde_json::json!({
            "generation": 3,
            "analytics": { "day": "2026-12-13", "salt": "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq80=" },
            "services": [
                { "id": "on", "environment_id": "e", "status": "active",
                  "analytics": { "project_id": "p1", "excluded_paths": ["/admin*", "bad"] } },
                { "id": "off", "environment_id": "e", "status": "active" },
                { "id": "broken", "environment_id": "e", "status": "active", "analytics": { "project_id": "" } },
                { "id": "auth", "platform": "auth", "status": "active", "analytics": { "project_id": "p2" } }
            ]
        }));
        assert_eq!(snapshot.analytics_salt.as_ref().map(|s| &*s.day), Some("2026-12-13"));
        let on = snapshot.services["on"].analytics.as_ref().unwrap();
        assert_eq!(&*on.project_id, "p1");
        assert!(on.excludes("/admin/x"));
        assert_eq!(on.excluded.len(), 1);
        assert!(snapshot.services["off"].analytics.is_none());
        // Still routed, without collection.
        assert!(snapshot.services["broken"].analytics.is_none());
        assert!(snapshot.services["auth"].analytics.is_none());
        assert_eq!(skipped.0.len(), 2, "{skipped:?}");
        assert!(skipped.0.iter().all(|e| !e.contains("q83v")));

        let (snapshot, skipped) = parse(serde_json::json!({
            "generation": 4, "analytics": { "day": "2026-12-13", "salt": "secretbutnotbase64" }
        }));
        assert!(snapshot.analytics_salt.is_none());
        assert_eq!(skipped.0, ["analytics: invalid day or salt"]);
    }

    #[test]
    fn prefixes() {
        for ok in ["/api", "/api/v2", "/a-b_c.d", "/~x"] {
            assert!(valid_prefix(ok), "{ok}");
        }
        for bad in ["", "/", "api", "/api/", "/a//b", "/..", "/a/../b", "/./a", "/a?b", "/a#b", "/a*", "/a b", "/é"] {
            assert!(!valid_prefix(bad), "{bad}");
        }
        assert!(!valid_prefix(&format!("/{}", "a".repeat(64))));
    }

    #[test]
    fn invalid_json_reports_no_content() {
        let body = br#"{ "generation": 1, "certificates": [ { "id": "c", "names": "-----BEGIN PRIVATE KEY-----", "chain_pem": "", "key_pem": "" } ] }"#;
        let e = parse_snapshot(body, &Snapshot::default(), &ServiceRegistry::default()).err().unwrap();
        assert!(!e.0.contains("PRIVATE"), "{e}");
        assert!(e.0.contains("line 1"));
    }

    #[test]
    fn bad_certificates_are_skipped_without_echoing_them() {
        let (s, skipped) = parse(serde_json::json!({
            "generation": 1,
            "certificates": [
                { "id": "c1", "names": ["a.example.com"], "chain_pem": "nope", "key_pem": "SECRET-KEY-TEXT" }
            ],
            "hosts": [ { "hostname": "a.example.com", "service_id": "s", "certificate_id": "c1" } ]
        }));
        assert_eq!(s.certificate_count(), 0);
        assert!(s.certificate_for("a.example.com").is_none());
        assert_eq!(skipped.0.len(), 1);
        assert!(!skipped.0[0].contains("SECRET"));
    }

    #[test]
    fn wake_urls() {
        let w = parse_wake_url("https://10.90.0.7:8491/node/v1/instances/abc/wake").unwrap();
        assert_eq!((w.host, w.port), ("10.90.0.7".parse().unwrap(), 8491));
        assert_eq!(w.path, "/node/v1/instances/abc/wake");
        assert!(parse_wake_url("http://10.90.0.7:8491/x").is_err());
        assert!(parse_wake_url("https://node.example.com:8491/x").is_err());
        assert_eq!(parse_wake_url("https://[fd00::7]:8491/x").unwrap().host, "fd00::7".parse::<IpAddr>().unwrap());
    }
}
