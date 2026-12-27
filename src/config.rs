//! Configuration from the environment.
//!
//! The node agent injects `OXARIUM_*` for every service instance (see
//! `fleet-protocol.md`, "Service identity and host network"). Everything
//! else has a default from `compute.md` ("The HTTP router") and an
//! `OXARIUM_HTTP_ROUTER_*` override, documented in README.md.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use http::Uri;

#[derive(Debug, Clone)]
pub struct Config {
    pub node_id: String,
    pub instance_id: String,
    pub control_plane_url: Uri,
    pub identity_dir: PathBuf,

    /// `https` listener(s): TLS, HTTP/1.1 and HTTP/2, the internet.
    pub https_listen: Vec<SocketAddr>,
    /// `http` listener(s): ACME HTTP-01 answers and redirects to `https`.
    pub http_listen: Vec<SocketAddr>,
    /// `internal` listener: plain HTTP/1.1 for instances on the fleet.
    pub internal_listen: SocketAddr,
    /// Health endpoint (loopback).
    pub health_listen: SocketAddr,
    /// Port in the `Location` of redirects to `https` (443 is left out).
    pub public_https_port: u16,
    /// Peers whose `X-Forwarded-For` and `CF-Connecting-IP` are believed,
    /// in addition to `trusted_proxies` of the routes snapshot.
    pub trusted_proxies: Vec<Cidr>,

    /// The memory limit the router must stay under (`OXARIUM_HTTP_ROUTER_MEMORY_BYTES`, from
    /// the workload's `resources.memory_bytes`); the caps below follow from it
    /// (fleet-protocol.md "The routers bound themselves").
    pub memory_bytes: usize,
    /// Client connections on all listeners together: half of the limit at [`CONNECTION_COST`]. One client address
    /// gets [`connections_of_one`] of them, and WebSockets [`websockets_of`].
    pub max_client_connections: usize,
    /// What requests in flight may make the router hold together, in bytes: a quarter of the
    /// limit ([`REQUEST_HEAD_COST`] each, the bytes of their answers while they wait to be
    /// written (crate::pieces), what HTTP/2 clients upload until it is read (crate::h2gate),
    /// and [`REQUEST_BODY_COST`] more with an HTTP/1.1 body). One
    /// client address gets half while less than half is in use, a quarter of what is free
    /// after that (crate::limits::source_may_take). Over it a request
    /// waits in line for [`LINE_WAIT`] at most (crate::proxy), then `503 overloaded`.
    pub request_budget_bytes: usize,
    /// Upstream connections that may stay open however few were in use at once lately, to all
    /// apps together: a sixteenth of the limit at [`UPSTREAM_IDLE_COST`]. Up to what was in use
    /// at once they stay too: an idle one takes the memory its last request had (crate::pool).
    pub max_upstream_idle: usize,
    /// Caps set by hand above what the limit allows, lowered (logged at start).
    pub warnings: Vec<String>,
    /// Largest request head.
    pub max_head_bytes: usize,
    /// Largest request body when the route carries no limit.
    pub max_body_bytes: u64,
    /// Time for the upstream to send its response head when the route
    /// carries no limit.
    pub response_head_timeout: Duration,
    /// A connection or body with no byte in either direction for this long
    /// is closed.
    pub idle_stream_timeout: Duration,
    /// Time to receive a complete request head; also how long an idle
    /// keep-alive HTTP/1.1 connection is kept.
    pub header_timeout: Duration,
    pub tls_handshake_timeout: Duration,
    /// Concurrent streams per HTTP/2 connection.
    pub h2_max_streams: u32,
    /// The HTTP/2 flow-control window per stream and per connection: [`H2_WINDOW`]. It bounds
    /// no memory (crate::h2gate does), only how fast one upload can be far away.
    pub h2_window: u32,

    pub upstream_connect_timeout: Duration,
    /// Pooled upstream connections idle for this long are closed, so they
    /// never keep an app awake.
    pub upstream_idle_timeout: Duration,

    /// How long a request is held while its instance wakes. Long enough to
    /// outlast a restart of the node agent or the control plane: the wake is
    /// asked again until then (compute.md "Sleep and wake").
    pub wake_hold: Duration,
    /// How long a request is held for new routes (`releasing`).
    pub release_hold: Duration,
    /// How long a request is held while every upstream of its service
    /// refuses the connection (nothing was sent, so any method may wait):
    /// a platform service restarting, as compose does on an upgrade or a
    /// changed setting. `0`: answer `502` at once.
    pub refused_hold: Duration,
    /// Held requests per service.
    pub max_held: usize,
    /// How long a successful wake is trusted while the routes still say
    /// `sleeping`.
    pub wake_cache: Duration,
    /// `Retry-After` of `503` answers, in seconds.
    pub retry_after_s: u32,

    pub report_interval: Duration,
    pub routes_wait_s: u32,
    pub shutdown_grace: Duration,
    pub worker_threads: Option<usize>,
    pub log_json: bool,
    pub log_level: tracing::Level,
}

/// The limit when the control plane names none (`HTTP_ROUTER_MEMORY_MB`'s default).
pub const DEFAULT_MEMORY: usize = 256 << 20;
/// All client connections at most, whatever the limit.
pub const MAX_CONNECTIONS: usize = 20_000;
/// What a client connection may cost the router beside its requests. An idle one (TLS, kernel
/// socket buffers included), measured with `attack --scenario cost` on the release image in its
/// container: 31.5 KiB over HTTP/1.1, 38.8 KiB over HTTP/2 (1 000 of each). One that is in the
/// middle of a TLS record holds up to 34 KiB more, the record and its text. So the larger of the
/// two with that.
pub const CONNECTION_COST: usize = 72 << 10;

/// Requests at once at the server's own registry, which is made for few: its other places are for the server itself.
/// One address gets at most 32 of them, the next ones less (crate::limits).
pub const REGISTRY_REQUESTS: usize = 160;
pub const REGISTRY_REQUESTS_OF_ONE: usize = 32;

/// What one client address gets of `all` connections while less than that is in use, a quarter of what is free after
/// that: two thirds, rounded, so that 600 clients of one address (an office, a proxy that nobody declared, a load
/// test) fit into a router of 128 MiB with a connection each, as their requests do.
pub fn connections_of_one(all: usize) -> usize {
    (all * 2 + 1) / 3
}
/// What the analytics events of all services may hold while they wait for a report: a thirty-second of the limit
/// ([`crate::analytics::Room`]), about 18 000 usual ones with 128 MiB. The one report that is being sent is beside it
/// (crate::cpclient).
pub fn events_of(memory_bytes: usize) -> usize {
    memory_bytes / 32
}
/// How many of `all` client connections may be WebSockets: three quarters. One may stay for days, and so that a busy
/// app leaves room for every other one of the server, the rest is for those that come and go.
pub fn websockets_of(all: usize) -> usize {
    all * 3 / 4
}
/// Response bytes buffered per HTTP/2 stream for a client that does not read (as before); what
/// they hold is counted where they are (crate::pieces).
pub const H2_SEND_BUFFER: usize = 64 << 10;
/// What an HTTP/2 client may send before the router has read it, per stream and per connection:
/// 4 MiB, four times hyper's default, as one upload is as fast as the window per round trip
/// allows (measured: 29 → 53 MB/s at 30 ms, 9.3 → 21 MB/s at 100 ms; downloads unchanged).
/// What the router holds of it is bounded where it reads (crate::h2gate), so the attacks on
/// uploads stay inside the limit with it.
pub const H2_WINDOW: u32 = 4 << 20;
/// What the kernel keeps unsent for a client (`TCP_NOTSENT_LOWAT`).
pub const CLIENT_NOTSENT_LOWAT: u32 = 32 << 10;
/// The most ciphertext a client's TLS session keeps that the socket has not taken, while memory
/// is tight (crate::pressure; in calm rustls's default, [`TLS_BUFFER_CALM`]).
pub const TLS_BUFFER_LIMIT: usize = 32 << 10;
/// rustls's default.
pub const TLS_BUFFER_CALM: usize = 64 << 10;
/// What a request in flight costs before any of its bytes: its state and its upstream
/// connection with its buffers, measured with `attack --scenario cost` on the release image
/// (per request waiting for its app, its body boxed: 21.2 KiB over HTTP/1.1, 22.9 KiB over
/// HTTP/2); the bytes of its answer carry their own share while they wait to be written
/// (crate::pieces), and with an HTTP/1.1 body also what of it may be sent before the app reads
/// ([`request_body_cost`]).
pub const REQUEST_HEAD_COST: usize = 26 << 10;
/// Fields of a head that [`REQUEST_HEAD_COST`] has room for, and what each more costs. A list of fields is bounded by
/// its length (over HTTP/2 32 bytes more for each), and the map that it is read into takes 104 bytes a field, up to
/// twice that when it has just grown, and an allocation for a name of its own.
pub const HEAD_FIELDS: usize = 64;
pub const FIELD_COST: usize = 192;
/// A request over its address's share waits in line for it, at most this long, then `503`
/// (crate::proxy); only one whose head is at most [`LINE_PLACE`] waits, counted at that much.
pub const LINE_WAIT: Duration = Duration::from_secs(2);
/// What a request waiting in line costs, and the largest head that may wait.
pub const LINE_PLACE: usize = 8 << 10;
/// An HTTP/1.1 body of unknown length costs this (an HTTP/2 one is counted as it arrives,
/// crate::h2gate).
pub const REQUEST_BODY_COST: usize = 256 << 10;

/// What a request costs whose head has `fields` fields, without its body.
pub fn request_head_cost(fields: usize) -> usize {
    REQUEST_HEAD_COST + fields.saturating_sub(HEAD_FIELDS) * FIELD_COST
}

/// What an HTTP/1.1 request's body costs: its length when it is known and smaller than
/// [`REQUEST_BODY_COST`] (a `POST` of a form or of GraphQL is a few KiB), that otherwise.
pub fn request_body_cost(end_stream: bool, upper: Option<u64>) -> usize {
    if end_stream {
        return 0;
    }
    upper.map_or(REQUEST_BODY_COST, |n| usize::try_from(n).unwrap_or(usize::MAX).min(REQUEST_BODY_COST))
}
/// What an idle upstream connection costs (its read buffer, at most, and socket buffers).
pub const UPSTREAM_IDLE_COST: usize = 64 << 10;

/// Derives a cap from the memory limit; one set by hand above what it allows is lowered.
fn bounded(name: &str, set: Option<usize>, allowed: usize, warnings: &mut Vec<String>) -> usize {
    match set {
        Some(v) if v > allowed => {
            warnings.push(format!("{name}={v} is more than the memory limit allows: {allowed}"));
            allowed
        }
        Some(v) => v,
        None => allowed,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// An IPv4/IPv6 network in CIDR notation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) };
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix) };
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || ConfigError(format!("invalid CIDR `{s}`"));
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a.parse::<IpAddr>().map_err(|_| bad())?, Some(p.parse::<u8>().map_err(|_| bad())?)),
            None => (s.parse::<IpAddr>().map_err(|_| bad())?, None),
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(bad());
        }
        Ok(Self { addr, prefix })
    }
}

/// Source of variables (the process environment, or a map in tests).
pub trait Env {
    fn var(&self, name: &str) -> Option<String>;
}

pub struct ProcessEnv;

impl Env for ProcessEnv {
    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }
}

impl<const N: usize> Env for [(&str, &str); N] {
    fn var(&self, name: &str) -> Option<String> {
        self.iter().find(|(k, _)| *k == name).map(|(_, v)| (*v).to_owned())
    }
}

impl Env for std::collections::HashMap<String, String> {
    fn var(&self, name: &str) -> Option<String> {
        self.get(name).filter(|v| !v.is_empty()).cloned()
    }
}

fn parse<T: FromStr>(env: &dyn Env, name: &str) -> Result<Option<T>, ConfigError> {
    match env.var(name) {
        None => Ok(None),
        Some(v) => v.trim().parse::<T>().map(Some).map_err(|_| ConfigError(format!("{name}: invalid value `{v}`"))),
    }
}

fn millis(env: &dyn Env, name: &str, default_ms: u64) -> Result<Duration, ConfigError> {
    Ok(Duration::from_millis(parse::<u64>(env, name)?.unwrap_or(default_ms)))
}

fn required(env: &dyn Env, name: &str) -> Result<String, ConfigError> {
    env.var(name).ok_or_else(|| ConfigError(format!("{name} is required")))
}

fn list<T: FromStr>(env: &dyn Env, name: &str) -> Result<Option<Vec<T>>, ConfigError> {
    match env.var(name) {
        None => Ok(None),
        Some(v) => v
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.parse::<T>().map_err(|_| ConfigError(format!("{name}: invalid value `{s}`"))))
            .collect::<Result<Vec<T>, _>>()
            .map(Some),
    }
}

/// Listen addresses from `name`, or `address:port` of the given node
/// address.
fn listen(
    env: &dyn Env,
    name: &str,
    address: Option<IpAddr>,
    address_name: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, ConfigError> {
    match list::<SocketAddr>(env, name)? {
        Some(addrs) if !addrs.is_empty() => Ok(addrs),
        _ => match address {
            Some(ip) => Ok(vec![SocketAddr::new(ip, port)]),
            None => Err(ConfigError(format!("{address_name} (or {name}) is required"))),
        },
    }
}

impl Config {
    pub fn from_env(env: &dyn Env) -> Result<Self, ConfigError> {
        const P: &str = "OXARIUM_HTTP_ROUTER_";
        let name = |suffix: &str| format!("{P}{suffix}");

        let control_plane_url: Uri = required(env, "OXARIUM_CONTROL_PLANE_URL")?
            .parse()
            .map_err(|_| ConfigError("OXARIUM_CONTROL_PLANE_URL: invalid URL".to_owned()))?;
        if control_plane_url.scheme_str() != Some("https") || control_plane_url.host().is_none() {
            return Err(ConfigError("OXARIUM_CONTROL_PLANE_URL must be an https:// URL".to_owned()));
        }
        let identity_dir =
            PathBuf::from(env.var("OXARIUM_IDENTITY_DIR").unwrap_or_else(|| "/run/oxarium/identity".to_owned()));

        let overlay: Option<IpAddr> = parse(env, "OXARIUM_OVERLAY_ADDRESS")?;
        let advertise: Option<IpAddr> = parse(env, "OXARIUM_ADVERTISE_ADDRESS")?;
        let https_listen = listen(env, &name("HTTPS_LISTEN"), advertise, "OXARIUM_ADVERTISE_ADDRESS", 443)?;
        let http_listen = listen(env, &name("HTTP_LISTEN"), advertise, "OXARIUM_ADVERTISE_ADDRESS", 80)?;
        let internal_listen = match parse::<SocketAddr>(env, &name("INTERNAL_LISTEN"))? {
            Some(a) => a,
            None => SocketAddr::new(
                overlay.ok_or_else(|| {
                    ConfigError(format!("OXARIUM_OVERLAY_ADDRESS (or {}) is required", name("INTERNAL_LISTEN")))
                })?,
                80,
            ),
        };
        let health_listen =
            parse::<SocketAddr>(env, &name("HEALTH_LISTEN"))?.unwrap_or(SocketAddr::from(([127, 0, 0, 1], 9480)));

        let mut trusted_proxies = list::<Cidr>(env, &name("TRUSTED_PROXIES"))?.unwrap_or_default();
        trusted_proxies.extend(list::<Cidr>(env, "TRUSTED_PROXIES")?.unwrap_or_default());

        let log_level = match env.var(&name("LOG")).as_deref().unwrap_or("info") {
            "error" => tracing::Level::ERROR,
            "warn" => tracing::Level::WARN,
            "info" => tracing::Level::INFO,
            "debug" => tracing::Level::DEBUG,
            "trace" => tracing::Level::TRACE,
            other => return Err(ConfigError(format!("{}: unknown level `{other}`", name("LOG")))),
        };
        let log_json = match env.var(&name("LOG_FORMAT")).as_deref().unwrap_or("json") {
            "json" => true,
            "text" => false,
            other => return Err(ConfigError(format!("{}: unknown format `{other}`", name("LOG_FORMAT")))),
        };

        let memory_bytes: usize = parse(env, &name("MEMORY_BYTES"))?.unwrap_or(DEFAULT_MEMORY);
        if memory_bytes < 32 << 20 {
            return Err(ConfigError(format!("{} must be at least 32 MiB", name("MEMORY_BYTES"))));
        }
        let mut warnings = Vec::new();
        let max_client_connections = bounded(
            &name("MAX_CLIENT_CONNECTIONS"),
            parse(env, &name("MAX_CLIENT_CONNECTIONS"))?,
            (memory_bytes / 2 / CONNECTION_COST).min(MAX_CONNECTIONS),
            &mut warnings,
        );
        let request_budget_bytes = bounded(
            &name("REQUEST_BUDGET_BYTES"),
            parse(env, &name("REQUEST_BUDGET_BYTES"))?,
            memory_bytes / 4,
            &mut warnings,
        );
        let config = Self {
            node_id: env.var("OXARIUM_NODE_ID").unwrap_or_default(),
            instance_id: env.var("OXARIUM_INSTANCE_ID").unwrap_or_default(),
            control_plane_url,
            identity_dir,
            https_listen,
            http_listen,
            internal_listen,
            health_listen,
            public_https_port: parse(env, &name("PUBLIC_HTTPS_PORT"))?.unwrap_or(443),
            trusted_proxies,
            memory_bytes,
            max_client_connections,
            request_budget_bytes,
            max_upstream_idle: (memory_bytes / 16 / UPSTREAM_IDLE_COST).max(1),
            warnings,
            max_head_bytes: parse(env, &name("MAX_HEAD_BYTES"))?.unwrap_or(32 * 1024),
            max_body_bytes: parse(env, &name("MAX_BODY_BYTES"))?.unwrap_or(100 << 20),
            response_head_timeout: millis(env, &name("RESPONSE_HEAD_TIMEOUT_MS"), 60_000)?,
            idle_stream_timeout: millis(env, &name("IDLE_STREAM_TIMEOUT_MS"), 300_000)?,
            header_timeout: millis(env, &name("HEADER_TIMEOUT_MS"), 30_000)?,
            tls_handshake_timeout: millis(env, &name("TLS_HANDSHAKE_TIMEOUT_MS"), 10_000)?,
            h2_max_streams: parse(env, &name("H2_MAX_STREAMS"))?.unwrap_or(100),
            h2_window: parse(env, &name("H2_WINDOW_BYTES"))?.unwrap_or(H2_WINDOW),
            upstream_connect_timeout: millis(env, &name("UPSTREAM_CONNECT_TIMEOUT_MS"), 2_000)?,
            upstream_idle_timeout: millis(env, &name("UPSTREAM_IDLE_TIMEOUT_MS"), 30_000)?,
            wake_hold: millis(env, &name("WAKE_HOLD_MS"), 30_000)?,
            release_hold: millis(env, &name("RELEASE_HOLD_MS"), 30_000)?,
            refused_hold: millis(env, &name("REFUSED_HOLD_MS"), 10_000)?,
            max_held: parse(env, &name("MAX_HELD"))?.unwrap_or(100),
            wake_cache: millis(env, &name("WAKE_CACHE_MS"), 15_000)?,
            retry_after_s: parse(env, &name("RETRY_AFTER_S"))?.unwrap_or(2),
            report_interval: millis(env, &name("REPORT_INTERVAL_MS"), 10_000)?,
            routes_wait_s: parse(env, &name("ROUTES_WAIT_S"))?.unwrap_or(55),
            shutdown_grace: millis(env, &name("SHUTDOWN_GRACE_MS"), 10_000)?,
            worker_threads: parse(env, &name("WORKER_THREADS"))?,
            log_json,
            log_level,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        const P: &str = "OXARIUM_HTTP_ROUTER_";
        let positive = [
            ("MAX_CLIENT_CONNECTIONS", self.max_client_connections),
            ("REQUEST_BUDGET_BYTES", self.request_budget_bytes),
            ("H2_MAX_STREAMS", self.h2_max_streams as usize),
            ("H2_WINDOW_BYTES", self.h2_window as usize),
            ("MAX_HELD", self.max_held),
        ];
        for (name, v) in positive {
            if v == 0 {
                return Err(ConfigError(format!("{P}{name} must be positive")));
            }
        }
        // hyper's read buffer cannot be smaller than 8 KiB.
        if self.max_head_bytes < 8 * 1024 || self.max_head_bytes > (1 << 20) {
            return Err(ConfigError(format!("{P}MAX_HEAD_BYTES must be between 8 KiB and 1 MiB")));
        }
        let durations = [
            ("RESPONSE_HEAD_TIMEOUT_MS", self.response_head_timeout),
            ("IDLE_STREAM_TIMEOUT_MS", self.idle_stream_timeout),
            ("HEADER_TIMEOUT_MS", self.header_timeout),
            ("TLS_HANDSHAKE_TIMEOUT_MS", self.tls_handshake_timeout),
            ("UPSTREAM_CONNECT_TIMEOUT_MS", self.upstream_connect_timeout),
            ("REPORT_INTERVAL_MS", self.report_interval),
        ];
        for (name, d) in durations {
            if d.is_zero() {
                return Err(ConfigError(format!("{P}{name} must be positive")));
            }
        }
        if self.routes_wait_s > 60 {
            return Err(ConfigError(format!("{P}ROUTES_WAIT_S must be at most 60")));
        }
        if self.worker_threads == Some(0) {
            return Err(ConfigError(format!("{P}WORKER_THREADS must be positive")));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_costs_its_known_length_up_to_the_window() {
        assert_eq!(request_body_cost(true, Some(0)), 0);
        assert_eq!(request_body_cost(false, Some(4096)), 4096);
        assert_eq!(request_body_cost(false, Some(50 << 20)), REQUEST_BODY_COST);
        assert_eq!(request_body_cost(false, None), REQUEST_BODY_COST);
    }

    #[test]
    fn the_caps_follow_the_memory_limit() {
        let base = [
            ("OXARIUM_CONTROL_PLANE_URL", "https://cp.internal:8443"),
            ("OXARIUM_OVERLAY_ADDRESS", "10.90.0.7"),
            ("OXARIUM_ADVERTISE_ADDRESS", "203.0.113.5"),
        ];
        let with = |extra: &[(&'static str, &'static str)]| {
            let env: std::collections::HashMap<String, String> =
                base.iter().chain(extra).map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
            Config::from_env(&env)
        };
        // 128 MiB (the installer's choice under 2 GiB).
        let c = with(&[("OXARIUM_HTTP_ROUTER_MEMORY_BYTES", "134217728")]).unwrap();
        assert_eq!(c.max_client_connections, 910);
        assert_eq!(c.request_budget_bytes, 32 << 20);
        // A head of as many fields as h2 lets through costs what the map takes that it is read into.
        assert_eq!(request_head_cost(HEAD_FIELDS), REQUEST_HEAD_COST);
        assert!(request_head_cost(992) >= 992 * 104 + REQUEST_HEAD_COST);
        // 600 clients of one address fit, each with a connection of its own, and their requests (it may have half)
        // without the line.
        assert_eq!(connections_of_one(c.max_client_connections), 607);
        assert_eq!(websockets_of(c.max_client_connections), 682);
        assert!(c.request_budget_bytes / REQUEST_HEAD_COST / 2 >= 600);
        assert_eq!(c.max_upstream_idle, (8 << 20) / UPSTREAM_IDLE_COST);
        // A cap set by hand above what the limit allows is lowered, with a warning; one below it is kept.
        let c = with(&[
            ("OXARIUM_HTTP_ROUTER_MEMORY_BYTES", "134217728"),
            ("OXARIUM_HTTP_ROUTER_MAX_CLIENT_CONNECTIONS", "20000"),
            ("OXARIUM_HTTP_ROUTER_REQUEST_BUDGET_BYTES", "1048576"),
        ])
        .unwrap();
        assert_eq!(c.max_client_connections, (64 << 20) / CONNECTION_COST);
        assert_eq!(c.request_budget_bytes, 1 << 20);
        assert_eq!(c.warnings.len(), 1, "{:?}", c.warnings);
        // A big limit still has 20 000 connections at most.
        let c = with(&[("OXARIUM_HTTP_ROUTER_MEMORY_BYTES", "17179869184")]).unwrap();
        assert_eq!(c.max_client_connections, MAX_CONNECTIONS);
        assert!(with(&[("OXARIUM_HTTP_ROUTER_MEMORY_BYTES", "1048576")]).is_err());
    }

    #[test]
    fn defaults_follow_the_contract() {
        let env = [
            ("OXARIUM_CONTROL_PLANE_URL", "https://cp.internal:8443"),
            ("OXARIUM_OVERLAY_ADDRESS", "10.90.0.7"),
            ("OXARIUM_ADVERTISE_ADDRESS", "203.0.113.5"),
        ];
        let c = Config::from_env(&env).unwrap();
        assert_eq!(c.https_listen, vec!["203.0.113.5:443".parse().unwrap()]);
        assert_eq!(c.http_listen, vec!["203.0.113.5:80".parse().unwrap()]);
        assert_eq!(c.internal_listen, "10.90.0.7:80".parse().unwrap());
        assert_eq!(c.health_listen, "127.0.0.1:9480".parse().unwrap());
        assert_eq!(c.max_head_bytes, 32 * 1024);
        assert_eq!(c.max_body_bytes, 100 << 20);
        assert_eq!(c.response_head_timeout, Duration::from_secs(60));
        assert_eq!(c.idle_stream_timeout, Duration::from_secs(300));
        // 256 MiB: half for connections, a quarter for what requests hold.
        assert_eq!(c.memory_bytes, 256 << 20);
        assert_eq!(c.max_client_connections, 1_820);
        assert_eq!(connections_of_one(c.max_client_connections), 1_213);
        assert_eq!(websockets_of(c.max_client_connections), 1_365);
        assert_eq!(c.request_budget_bytes, 64 << 20);
        assert!(c.warnings.is_empty());
        assert_eq!(c.upstream_idle_timeout, Duration::from_secs(30));
        assert_eq!(c.wake_hold, Duration::from_secs(30));
        assert_eq!(c.release_hold, Duration::from_secs(30));
        assert_eq!(c.max_held, 100);
        assert_eq!(c.retry_after_s, 2);
        assert_eq!(c.report_interval, Duration::from_secs(10));
        assert_eq!(c.identity_dir, PathBuf::from("/run/oxarium/identity"));
        assert!(c.trusted_proxies.is_empty());
    }

    #[test]
    fn requires_control_plane_and_addresses() {
        assert!(Config::from_env(&[("OXARIUM_OVERLAY_ADDRESS", "10.90.0.7")]).is_err());
        assert!(Config::from_env(&[("OXARIUM_CONTROL_PLANE_URL", "https://cp:8443")]).is_err());
        assert!(
            Config::from_env(&[
                ("OXARIUM_CONTROL_PLANE_URL", "https://cp:8443"),
                ("OXARIUM_ADVERTISE_ADDRESS", "203.0.113.5"),
            ])
            .is_err()
        );
        assert!(
            Config::from_env(&[
                ("OXARIUM_CONTROL_PLANE_URL", "http://cp:8443"),
                ("OXARIUM_OVERLAY_ADDRESS", "10.90.0.7"),
                ("OXARIUM_ADVERTISE_ADDRESS", "203.0.113.5"),
            ])
            .is_err()
        );
    }

    #[test]
    fn overrides_and_validation() {
        let env = [
            ("OXARIUM_CONTROL_PLANE_URL", "https://127.0.0.1:1"),
            ("OXARIUM_HTTP_ROUTER_HTTPS_LISTEN", "127.0.0.1:8443, [::1]:8443"),
            ("OXARIUM_HTTP_ROUTER_HTTP_LISTEN", "127.0.0.1:8080"),
            ("OXARIUM_HTTP_ROUTER_INTERNAL_LISTEN", "127.0.0.1:8081"),
            ("OXARIUM_HTTP_ROUTER_TRUSTED_PROXIES", "173.245.48.0/20"),
            ("TRUSTED_PROXIES", "2400:cb00::/32, 10.0.0.1"),
            ("OXARIUM_HTTP_ROUTER_WAKE_HOLD_MS", "500"),
        ];
        let c = Config::from_env(&env).unwrap();
        assert_eq!(c.https_listen.len(), 2);
        assert_eq!(c.wake_hold, Duration::from_millis(500));
        assert_eq!(c.trusted_proxies.len(), 3);
        assert!(c.trusted_proxies[0].contains("173.245.50.1".parse().unwrap()));
        assert!(c.trusted_proxies[0].contains("::ffff:173.245.50.1".parse().unwrap()));
        assert!(!c.trusted_proxies[0].contains("173.245.64.1".parse().unwrap()));
        assert!(c.trusted_proxies[1].contains("2400:cb00:1::1".parse().unwrap()));
        assert!(c.trusted_proxies[2].contains("10.0.0.1".parse().unwrap()));
        let bad = [
            ("OXARIUM_CONTROL_PLANE_URL", "https://127.0.0.1:1"),
            ("OXARIUM_OVERLAY_ADDRESS", "10.90.0.7"),
            ("OXARIUM_ADVERTISE_ADDRESS", "203.0.113.5"),
            ("OXARIUM_HTTP_ROUTER_MAX_HEAD_BYTES", "10"),
        ];
        assert!(Config::from_env(&bad).is_err());
    }

    #[test]
    fn cidr_parsing() {
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("nonsense".parse::<Cidr>().is_err());
        let any: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(any.contains("1.2.3.4".parse().unwrap()));
        let v6: Cidr = "fd00::/8".parse().unwrap();
        assert!(v6.contains("fd12::1".parse().unwrap()));
        assert!(!v6.contains("10.0.0.1".parse().unwrap()));
    }
}
