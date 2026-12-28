//! One request through the router: find the service, apply its limits,
//! pick an upstream (waking or holding when there is none), forward the
//! request and stream the answer back. `compute.md`, "The HTTP router".

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use http::header::HeaderValue;
use http::{Method, Request, Response, StatusCode, Uri};
use http_body::Body;
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::analytics::{self, Reserved};
use crate::body::{ReqProgress, RespBody, Track, UpBody};
use crate::config::{HEAD_FIELDS, LINE_PLACE, LINE_WAIT, REQUEST_HEAD_COST, request_body_cost, request_head_cost};
use crate::h2gate::{H2Shared, Place, Refused};
use crate::headers::{self, Forwarding, RequestHost};
use crate::io::{Counted, EofSignal, IdleStream};
use crate::limits::{Slot, Source};
use crate::pages::{self, Reason};
use crate::pool::Conn;
use crate::relay;
use crate::router::Router;
use crate::routes::{Platform, RouteStore, Service, ServiceStatus, Upstream, UpstreamState};
use crate::sandbox::{self, Visit};
use crate::stats::ServiceState;
use crate::wake::WakeOutcome;

/// Which listener a connection arrived on.
pub enum Listener {
    /// The public TLS listener; `sni` is the server name of the handshake.
    Https { sni: Box<str> },
    /// The overlay listener for `<service>.internal`.
    Internal,
}

/// What is known about a client connection.
pub struct ConnInfo {
    pub peer: SocketAddr,
    pub listener: Listener,
    /// Whom an HTTP/2 connection is counted for; `None` for a trusted proxy.
    pub source: Option<Source>,
    /// An HTTP/2 connection's gate: told what of the request bodies was taken out of it, and what is served.
    pub h2: Option<Arc<H2Shared>>,
    /// Whether it brought a request: one that did not was opened for a request that is still to come.
    pub asked: AtomicBool,
    /// An HTTP/1.1 connection's place among all client connections: the WebSocket that it becomes keeps it.
    pub place: Option<Arc<Slot>>,
}

impl ConnInfo {
    pub fn new(peer: SocketAddr, listener: Listener) -> Self {
        Self { peer, listener, source: None, h2: None, asked: AtomicBool::new(false), place: None }
    }

    /// Over HTTP/1.1.
    pub fn with_place(self, place: Arc<Slot>) -> Self {
        Self { place: Some(place), ..self }
    }

    /// Over HTTP/2.
    pub fn with_h2(self, h2: Arc<H2Shared>, source: Option<Source>) -> Self {
        Self { source, h2: Some(h2), ..self }
    }

    /// A request came. Written once: every request of the connection reads what lies beside it.
    pub fn note_request(&self) {
        if !self.asked.load(Ordering::Relaxed) {
            self.asked.store(true, Ordering::Relaxed);
        }
    }
}

/// How long an upgraded connection stays open after one side closed it.
const TUNNEL_LINGER: Duration = Duration::from_secs(2);

/// Pauses between wake attempts while the agent cannot wake the instance
/// (it restarts, or has not taken the instance back yet): 250 ms, doubling
/// up to 2 s.
const WAKE_RETRY_FIRST: Duration = Duration::from_millis(250);
const WAKE_RETRY_MAX: Duration = Duration::from_secs(2);

fn wake_retry_pause(tries: u32) -> Duration {
    WAKE_RETRY_FIRST.saturating_mul(1 << tries.min(3)).min(WAKE_RETRY_MAX)
}

/// Serves one request of the `https` or `internal` listener over HTTP/1.1.
pub fn handle(
    router: &Arc<Router>,
    conn: &ConnInfo,
    request: Request<Incoming>,
) -> impl Future<Output = Response<RespBody>> {
    let (parts, body) = request.into_parts();
    serve(router, conn, parts, body, Place::default())
}

/// There is no room for another request, not even for one that is refused: its stream is reset.
#[derive(Debug)]
pub struct NoRoom;

impl std::fmt::Display for NoRoom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no room for another request")
    }
}

impl std::error::Error for NoRoom {}

type Answered = Result<Response<RespBody>, NoRoom>;

/// The answer to a request over HTTP/2, which has a task of its own.
pub enum Answer {
    /// It found no place. However many come at once, each is no more than this until its task has run.
    Refused(Option<Answered>, Refused),
    Coming(Pin<Box<dyn Future<Output = Answered> + Send>>),
}

impl Future for Answer {
    type Output = Answered;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Answered> {
        match &mut *self {
            Self::Refused(answer, _) => Poll::Ready(answer.take().unwrap_or(Err(NoRoom))),
            Self::Coming(answer) => answer.as_mut().poll(cx),
        }
    }
}

/// Serves one request of an HTTP/2 connection. Whatever its answer is, h2 keeps it until the client takes it, so each
/// has its place before anything else, the router's own answers too (crate::h2gate). One that finds none waits for it
/// in line, or is refused at once and its head let go. Called in the connection's own task: the requests that came
/// with it are counted, or gone, before h2 reads on.
pub fn handle_h2(connection: &Arc<(Arc<Router>, ConnInfo)>, request: Request<Incoming>) -> Answer {
    let (router, conn) = &**connection;
    let mut place = Place::of(conn.h2.clone());
    let source = conn.source.or_else(|| counted_for(request.headers(), conn.peer.ip().to_canonical(), true));
    let slot = router.requests.take(source, request_head_cost(request.headers().len()));
    let (parts, body) = request.into_parts();
    let line = match slot {
        Some(slot) => {
            place.keep(slot);
            None
        }
        None => {
            let line = router.line.take(source, LINE_PLACE);
            // h2 goes on taking the body up to the stream's window while the request waits; it resets a stream that
            // sends more than its content-length, so a known length bounds it.
            if line.is_none() || !may_wait(&parts, arriving(&body)) {
                let told = Refused::of(conn.h2.clone());
                return Answer::Refused(Some(overloaded(router, &parts, line, place)), told);
            }
            line
        }
    };
    Answer::Coming(Box::pin(serve_in_turn(connection.clone(), parts, body, place, line)))
}

/// Serves a request of an HTTP/2 connection that has its place, or one in the line (`line`) until it has.
async fn serve_in_turn(
    connection: Arc<(Arc<Router>, ConnInfo)>,
    parts: http::request::Parts,
    body: Incoming,
    mut place: Place,
    line: Option<Slot>,
) -> Answered {
    let (router, conn) = &*connection;
    if let Some(line) = line {
        match in_turn(router, line.source(), REQUEST_HEAD_COST).await {
            Some(slot) => place.keep(slot),
            None => return overloaded(router, &parts, Some(line), place),
        }
    }
    Ok(serve(router, conn, parts, body, place).await)
}

/// The answer to an HTTP/2 request that found no place. It has the one of the line, as h2 keeps it too.
fn overloaded(router: &Router, parts: &http::request::Parts, line: Option<Slot>, mut place: Place) -> Answered {
    let snapshot = router.routes.snapshot();
    let route = headers::request_host(parts).and_then(|host| snapshot.hosts.get(host.name.as_str()));
    match route.and_then(|route| route.route(parts.uri.path()).0) {
        Some(service) => count_overloaded(router, service),
        None => _ = router.overloaded.fetch_add(1, Ordering::Relaxed),
    }
    place.keep(line.ok_or(NoRoom)?);
    let request_id = HeaderValue::from_bytes(&crate::rand::request_id()).ok();
    Ok(pages::error(Reason::Overloaded, request_id.as_ref(), router.config.retry_after_s))
}

/// Serves a request, which over HTTP/2 has its `place` already.
async fn serve(
    router: &Arc<Router>,
    conn: &ConnInfo,
    mut parts: http::request::Parts,
    body: Incoming,
    mut place: Place,
) -> Response<RespBody> {
    let started = Instant::now();
    let request_id = HeaderValue::from_bytes(&crate::rand::request_id()).unwrap_or(HeaderValue::from_static("-"));
    let config = &router.config;
    let refuse = |reason: Reason| pages::error(reason, Some(&request_id), config.retry_after_s);

    // hyper's own limit is the size of its read buffer, which a head that
    // arrives in few large reads can exceed; this one is exact.
    let head_len = headers::request_head_len(&parts);
    if head_len > config.max_head_bytes as u64 {
        return refuse(Reason::HeadTooLarge);
    }
    if parts.method == Method::CONNECT || !headers::transfer_encoding_ok(&parts.headers) {
        return refuse(Reason::BadRequest);
    }
    let Some(host) = headers::request_host(&parts) else {
        return refuse(Reason::BadRequest);
    };
    let peer = conn.peer.ip().to_canonical();
    let snapshot = router.routes.snapshot();
    let (service, proto, trusted, prefix, cookie_domain, local) = match &conn.listener {
        Listener::Https { sni } => {
            if host.name != **sni {
                return refuse(Reason::Misdirected);
            }
            let Some(route) = snapshot.hosts.get(host.name.as_str()) else {
                return refuse(Reason::UnknownHost);
            };
            if let Some(target) = &route.redirect_to {
                return pages::redirect(&https_location(target, config.public_https_port, &parts.uri));
            }
            // A page opened at a name the server had before has its new address. What programs
            // call there (webhooks, an API) is served as ever.
            if let Some(origin) = &route.moved_to
                && headers::opens_page(&parts)
            {
                return pages::moved(&format!("{origin}{}", path_and_query(&parts.uri)));
            }
            if let Some(port) = &route.port {
                match port.visit(&parts, &host.name) {
                    Visit::Stranger => return refuse(Reason::UnknownHost),
                    Visit::First { path, cookie } => {
                        return pages::let_in(&https_address(&host.name, config.public_https_port, &path), cookie);
                    }
                    Visit::Guest => sandbox::take_key(&mut parts.headers),
                }
            }
            // A path route serves its own (mounted) service: waking, holds,
            // limits and reports are that service's.
            let (service, path_route) = route.route(parts.uri.path());
            let Some(service) = service else {
                return refuse(Reason::NoUpstream);
            };
            let trusted = config.trusted_proxies.iter().chain(&snapshot.trusted_proxies).any(|net| net.contains(peer));
            // The analytics paths of a collecting service never reach the app.
            if service.analytics.is_some()
                && let Some(kind) = analytics::reserved(parts.uri.path())
            {
                let (service, salt) = (service.clone(), snapshot.analytics_salt.clone());
                drop(snapshot);
                let from = Client { host: &host.name, peer, trusted, h2: conn.h2.as_deref() };
                let answer = collect(router, &service, salt.as_deref(), kind, parts, body, &from, place).await;
                return answer.unwrap_or_else(|| refuse(Reason::Overloaded));
            }
            let prefix = path_route.map(|p| p.header.clone());
            let local = route.port.as_ref().and_then(|port| port.local);
            (service.clone(), "https", trusted, prefix, route.apps_domain.clone(), local)
        }
        Listener::Internal => {
            // An instance is known by its address; the control plane, which is
            // none, by its signed `X-Oxarium-Source`.
            let signed = || {
                let key = snapshot.control_plane_key.as_ref()?;
                key.verify(parts.headers.get(&headers::X_OXARIUM_SOURCE)?.as_bytes(), crate::analytics::now_secs())
            };
            let Some(environment) = snapshot.environment_of(peer).or_else(signed) else {
                return refuse(Reason::UnknownSource);
            };
            let Some(service) = snapshot.internal_service(environment, &host.name) else {
                return refuse(Reason::UnknownHost);
            };
            (service.clone(), "http", false, None, None, None)
        }
    };
    drop(snapshot);

    if !place.is_taken() {
        let source = counted_for(&parts.headers, peer, trusted);
        // A request costs its send buffer and upstream buffers; with a body, also what of it may
        // be sent before the app reads (an HTTP/2 body is counted as it arrives, where the
        // connection is read).
        let cost =
            request_head_cost(parts.headers.len()) + request_body_cost(body.is_end_stream(), body.size_hint().upper());
        let slot = match router.requests.take(source, cost) {
            Some(slot) => Some(slot),
            // The body is not read meanwhile.
            None => wait_in_line(router, source, cost, &parts).await,
        };
        let Some(slot) = slot else {
            count_overloaded(router, &service);
            return refuse(Reason::Overloaded);
        };
        place.keep(slot);
    }
    // The server's own registry is made for few at a time. Whoever finds no place waits for one, as long as for an
    // answer: a server that starts again pulls much at once.
    if service.platform == Some(Platform::Registry) {
        let wait = service.limits.response_head_timeout.unwrap_or(config.response_head_timeout);
        match tokio::time::timeout(wait, router.registry.take_in_turn(place.source(), 1)).await {
            Ok(slot) => place.with(slot),
            Err(_) => return refuse(Reason::TooManyRequests),
        }
    }
    let forwarding =
        Forwarding { peer, trusted, proto, host: &host.raw, request_id: &request_id, prefix: prefix.as_ref(), local };
    // What the log line needs, only if there is one: all threads write to the count of a service.
    let logged = tracing::enabled!(tracing::Level::DEBUG).then(|| (service.clone(), parts.method.clone()));
    let response =
        forward(router, service, parts, body, &forwarding, cookie_domain.as_deref(), started, place, conn).await;
    if let Some((service, method)) = logged {
        tracing::debug!(
            service = %service.id,
            host = %host_for_log(&host),
            %method,
            status = response.status().as_u16(),
            elapsed_ms = started.elapsed().as_millis() as u64,
            request_id = request_id.to_str().unwrap_or("-"),
            "request"
        );
    }
    response
}

/// Whom a request is counted for: the client's address; for a trusted proxy the address that it names, and when it
/// names none, only the total.
fn counted_for(headers: &http::HeaderMap, peer: std::net::IpAddr, trusted: bool) -> Option<Source> {
    if !trusted {
        return Some(Source::of(peer));
    }
    let address = analytics::client_address(headers, peer, true);
    (address != peer).then(|| Source::of(address))
}

/// Counts a request that found no place among those in flight.
fn count_overloaded(router: &Router, service: &Service) {
    service.state.counters.shed.fetch_add(1, Ordering::Relaxed);
    router.overloaded.fetch_add(1, Ordering::Relaxed);
}

/// Who sends an event, and to which host.
struct Client<'a> {
    host: &'a str,
    peer: std::net::IpAddr,
    trusted: bool,
    h2: Option<&'a H2Shared>,
}

/// Answers `/_oxarium/a.js` and `/_oxarium/e` for a service that collects
/// analytics (`contract/insights.md`, "Collection"). An event that is not
/// kept is still answered `202`; `None` for one that finds no place among the
/// requests in flight.
#[allow(clippy::too_many_arguments)]
async fn collect(
    router: &Router,
    service: &Service,
    salt: Option<&analytics::Salt>,
    kind: Reserved,
    parts: http::request::Parts,
    body: Incoming,
    from: &Client<'_>,
    mut place: Place,
) -> Option<Response<RespBody>> {
    let Some(collect) = &service.analytics else {
        return Some(analytics::bad_request());
    };
    if kind == Reserved::Script {
        return Some(analytics::script(&parts.method));
    }
    let Some(length) = analytics::event_length(&parts.method, &parts.headers) else {
        return Some(analytics::bad_request());
    };
    let &Client { host, peer, trusted, h2 } = from;
    // Before its body is read, and until it is answered.
    if !place.is_taken() {
        let source = counted_for(&parts.headers, peer, trusted);
        let cost = request_head_cost(parts.headers.len()) + length;
        let slot = match router.requests.take(source, cost) {
            Some(slot) => Some(slot),
            None => wait_in_line(router, source, cost, &parts).await,
        };
        let Some(slot) = slot else {
            count_overloaded(router, service);
            return None;
        };
        place.keep(slot);
    }
    let copied = || {
        if let Some(h2) = h2 {
            h2.copied();
        }
    };
    let Some(bytes) = analytics::read_event(body, length, copied).await else {
        return Some(analytics::bad_request());
    };
    let user_agent = parts.headers.get(http::header::USER_AGENT).map_or(&b""[..], HeaderValue::as_bytes);
    let address = analytics::client_address(&parts.headers, peer, trusted);
    let now = analytics::now_secs();
    let dropped = if analytics::is_bot(user_agent) {
        Some(analytics::Dropped::Bot)
    } else if !analytics::same_origin(&parts.headers, host) {
        Some(analytics::Dropped::Origin)
    } else if !router.analytics_limit.allow(&service.id, address, now) {
        Some(analytics::Dropped::Limit)
    } else {
        let visitor = salt.map(|s| analytics::visitor(s, &collect.project_id, address, user_agent));
        let ctx = analytics::Context { host, user_agent, address: Some(address) };
        analytics::event_in(&bytes, collect, visitor, now, &ctx)
            .and_then(|event| {
                service.state.analytics.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(event)
            })
            .err()
    };
    if let Some(reason) = dropped {
        tracing::trace!(service = %service.id, ?reason, "analytics event dropped");
    }
    Some(analytics::accepted())
}

fn host_for_log(host: &RequestHost) -> &str {
    &host.name
}

/// `https://<host>[:port]<path and query>`.
pub fn https_location(host: &str, port: u16, uri: &Uri) -> String {
    https_address(host, port, path_and_query(uri))
}

fn https_address(host: &str, port: u16, path: &str) -> String {
    if port == 443 { format!("https://{host}{path}") } else { format!("https://{host}:{port}{path}") }
}

/// What follows the host; `/` for `*`.
fn path_and_query(uri: &Uri) -> &str {
    uri.path_and_query().map(|p| p.as_str()).filter(|p| p.starts_with('/')).unwrap_or("/")
}

/// Serves one request of the `http` listener: ACME HTTP-01 answers, and a
/// redirect to `https` for everything else.
pub async fn handle_http(router: &Arc<Router>, request: Request<Incoming>) -> Response<RespBody> {
    let (parts, _body) = request.into_parts();
    if headers::request_head_len(&parts) > router.config.max_head_bytes as u64 {
        return pages::error(Reason::HeadTooLarge, None, 0);
    }
    let Some(host) = headers::request_host(&parts) else {
        return pages::error(Reason::BadRequest, None, 0);
    };
    if let Some(token) = parts.uri.path().strip_prefix("/.well-known/acme-challenge/") {
        let snapshot = router.routes.snapshot();
        let read = parts.method == Method::GET || parts.method == Method::HEAD;
        return match snapshot.challenge(token) {
            Some(challenge) if read && *challenge.hostname == *host.name => {
                let mut response = pages::text(StatusCode::OK, &challenge.key_authorization);
                response
                    .headers_mut()
                    .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
                response
            }
            _ => pages::text(StatusCode::NOT_FOUND, "not found\n"),
        };
    }
    pages::redirect(&https_location(&host.name, router.config.public_https_port, &parts.uri))
}

/// A request counted against the cap on held requests.
struct Hold(Arc<ServiceState>);

impl Hold {
    fn begin(state: &Arc<ServiceState>, max: usize) -> Option<Self> {
        let holding = state.holding.fetch_add(1, Ordering::AcqRel) + 1;
        let hold = Self(state.clone());
        if holding > max {
            return None;
        }
        state.counters.held.fetch_add(1, Ordering::Relaxed);
        Some(hold)
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.0.holding.fetch_sub(1, Ordering::AcqRel);
    }
}

/// What has happened to this request's upstreams so far.
#[derive(Default)]
struct Attempts {
    /// Instances that failed and are not asked again.
    failed: Vec<Box<str>>,
    /// Instances the routes call `running` that refused the connection:
    /// they may have gone to sleep since.
    asleep: Vec<Box<str>>,
    /// Instances this request has already woken.
    woken: Vec<Box<str>>,
    /// Failed instances that refused the connection: nothing was sent to them.
    refused: Vec<Box<str>>,
    /// The one retry (`GET`/`HEAD`) has been used.
    retried: bool,
}

impl Attempts {
    /// Nothing of this request has reached an upstream yet, so it may go to
    /// another one, or wait for one, whatever its method.
    fn nothing_sent(&self) -> bool {
        self.failed.iter().all(|f| self.refused.contains(f))
    }
}

/// The pause between tries while every upstream refuses: 100 ms, doubling to 1 s.
fn refused_pause(tries: u32) -> Duration {
    Duration::from_millis(100u64.saturating_mul(1 << tries.min(4)).min(1_000))
}

enum Choice<'a> {
    Send(SocketAddr, &'a Upstream),
    Wake(&'a Upstream),
    Hold,
    None,
}

fn listed(list: &[Box<str>], upstream: &Upstream) -> bool {
    list.contains(&upstream.instance_id)
}

/// Picks what to do next for a request to `service`. `spread` allows
/// another replica after a failure (only `GET`/`HEAD` are retried).
fn choose<'a>(service: &'a Service, attempts: &Attempts, spread: bool, wake_cache: Duration) -> Choice<'a> {
    let running = || service.upstreams.iter().filter(|u| u.state == UpstreamState::Running);

    // 1. Round robin over the running replicas that have not failed.
    if attempts.asleep.is_empty() && attempts.failed.is_empty() || spread {
        let fresh = || running().filter(|u| !listed(&attempts.failed, u) && !listed(&attempts.asleep, u));
        let turn = match fresh().count() {
            0 | 1 => 0,
            many => service.state.cursor.fetch_add(1, Ordering::Relaxed) % many,
        };
        if let Some(upstream) = fresh().nth(turn) {
            return Choice::Send(upstream.addr, upstream);
        }
    }

    // 2. A sleeping instance: where a recent wake found it, or wake it now.
    let sleeping = service
        .upstreams
        .iter()
        .filter(|u| u.state == UpstreamState::Sleeping || listed(&attempts.asleep, u))
        .filter(|u| !listed(&attempts.failed, u));
    for upstream in sleeping {
        if let Some(addr) = service.state.awake_addr(&upstream.instance_id, wake_cache) {
            return Choice::Send(addr, upstream);
        }
        if upstream.wake.is_some() && !listed(&attempts.woken, upstream) {
            return Choice::Wake(upstream);
        }
    }

    // 3. The retry of a `GET`/`HEAD` when there is no other replica: the
    //    same one, on a new connection. Once that is refused, nobody is
    //    there to try again.
    if spread
        && attempts.retried
        && let Some(upstream) = running().find(|u| listed(&attempts.failed, u) && !listed(&attempts.refused, u))
    {
        return Choice::Send(upstream.addr, upstream);
    }

    // 4. Nothing to send to: wait for new routes during a release.
    if service.status == ServiceStatus::Releasing && attempts.failed.is_empty() {
        return Choice::Hold;
    }
    Choice::None
}

/// New routes, for a request that waits for them. It subscribes at its first wait, as few requests ever wait and
/// all threads write to the count of the subscribers.
#[derive(Default)]
struct NewRoutes(Option<tokio::sync::watch::Receiver<u64>>);

impl NewRoutes {
    /// Resolves when routes have arrived since `service` was looked up, or returns `false` at `deadline`.
    async fn arrive(&mut self, routes: &RouteStore, service: &Arc<Service>, deadline: Instant) -> bool {
        if self.0.is_none() {
            self.0 = Some(routes.subscribe());
            // They may have arrived before the subscription.
            if !routes.snapshot().services.get(&service.id).is_some_and(|now| Arc::ptr_eq(now, service)) {
                return true;
            }
        }
        let Some(changed) = &mut self.0 else { return false };
        matches!(tokio::time::timeout_at(deadline, changed.changed()).await, Ok(Ok(())))
    }
}

enum SendError {
    /// The upstream refused, reset or answered garbage before a response
    /// head.
    Failed(String),
    /// A pooled connection was closed and a new one was refused: nothing
    /// was sent, and the request comes back for the next try.
    Refused(String, Box<Request<Box<UpBody>>>),
    /// No response head within the limit.
    HeadTimeout,
}

/// A request over its address's share (or over the budget) waits for it instead of being
/// refused: in the order they came, the first whose address may take its share again, at most
/// [`LINE_WAIT`]. Only one that [`may_wait`] does, and the line holds a thirty-second of the limit
/// at [`LINE_PLACE`] each, shared by address as the budget is. Its body is not read meanwhile (HTTP/1.1).
async fn wait_in_line(
    router: &Router,
    source: Option<Source>,
    cost: usize,
    parts: &http::request::Parts,
) -> Option<Slot> {
    let _place = if may_wait(parts, Some(0)) { router.line.take(source, LINE_PLACE)? } else { return None };
    in_turn(router, source, cost).await
}

/// Whether a request fits into a place in the line, with `arriving` bytes of its body: `None` when more may come.
fn may_wait(parts: &http::request::Parts, arriving: Option<u64>) -> bool {
    let start_line = parts.method.as_str().len() + parts.uri.to_string().len() + 11;
    let head = headers::head_len(start_line, &parts.headers);
    parts.headers.len() <= HEAD_FIELDS && arriving.is_some_and(|body| head.saturating_add(body) <= LINE_PLACE as u64)
}

/// A share of the requests' budget once it is this one's turn, `None` after [`LINE_WAIT`].
async fn in_turn(router: &Router, source: Option<Source>, cost: usize) -> Option<Slot> {
    tokio::time::timeout(LINE_WAIT, router.requests.take_in_turn(source, cost)).await.ok()
}

/// What of an HTTP/2 request's body may arrive while it waits in line: its known length, `None` when that is unknown.
fn arriving(body: &Incoming) -> Option<u64> {
    if body.is_end_stream() { Some(0) } else { body.size_hint().exact() }
}

/// What the upstream request of every attempt is made from. Each makes its headers anew: few requests need a second
/// attempt, and all would pay for a copy kept for it.
struct UpstreamHead<'a> {
    method: Method,
    uri: Uri,
    /// As the client sent them.
    headers: http::HeaderMap,
    forwarding: &'a Forwarding<'a>,
    websocket: bool,
}

impl UpstreamHead<'_> {
    /// The body is boxed: hyper's channel to the upstream keeps 32 slots the size of a request
    /// for the connection's life (crate::config::REQUEST_HEAD_COST).
    fn request(&self, body: UpBody) -> Request<Box<UpBody>> {
        let mut request = Request::new(Box::new(body));
        *request.method_mut() = self.method.clone();
        *request.uri_mut() = self.uri.clone();
        *request.headers_mut() = headers::upstream_headers(&self.headers, self.forwarding, self.websocket);
        request
    }
}

/// Sends `request` on `conn` and waits for the response head. The clock
/// for the head starts when the request body has been sent completely.
async fn send(
    router: &Router,
    mut conn: Conn,
    mut request: Request<Box<UpBody>>,
    progress: &ReqProgress,
    head_timeout: Duration,
) -> Result<(Response<Incoming>, Conn), SendError> {
    loop {
        let attempt = conn.sender.try_send_request(request);
        let deadline = async {
            progress.wait_done().await;
            tokio::time::sleep(head_timeout).await;
        };
        tokio::select! {
            result = attempt => match result {
                Ok(response) => return Ok((response, conn)),
                Err(mut error) => match error.take_message() {
                    // A pooled connection the upstream closed in the
                    // meantime: nothing was sent, use a new one.
                    Some(unsent) if conn.reused => match router.pool.connect(conn.addr).await {
                        Ok(fresh) => {
                            conn = fresh;
                            request = unsent;
                        }
                        Err(e) => return Err(SendError::Refused(e.to_string(), Box::new(unsent))),
                    },
                    _ => return Err(SendError::Failed(error.into_error().to_string())),
                },
            },
            () = deadline => return Err(SendError::HeadTimeout),
        }
    }
}

/// Forwards a request to `service` and returns what goes back to the
/// client.
#[allow(clippy::too_many_arguments)]
async fn forward(
    router: &Arc<Router>,
    mut service: Arc<Service>,
    mut parts: http::request::Parts,
    body: Incoming,
    forwarding: &Forwarding<'_>,
    cookie_domain: Option<&str>,
    started: Instant,
    mut request: Place,
    client: &ConnInfo,
) -> Response<RespBody> {
    let config = &router.config;
    let of_sandbox = service.platform == Some(Platform::Sandbox);
    let has_body = !body.is_end_stream();
    // An upload has the place too: the app may answer before it is over.
    let mut upload = if has_body { request.shared() } else { None };
    let mut track = Track::start(service.state.clone(), request);
    let state = track.state();
    let counters = &state.counters;
    counters.requests.fetch_add(1, Ordering::Relaxed);
    counters.bytes_in.fetch_add(
        headers::head_len(parts.method.as_str().len() + parts.uri.path().len() + 12, &parts.headers),
        Ordering::Relaxed,
    );

    // Every answer the router gives itself goes through here.
    let refuse = |reason: Reason| {
        let response = pages::error(reason, Some(forwarding.request_id), config.retry_after_s);
        counters.record_status(response.status().as_u16());
        counters.latency.record(started.elapsed());
        response
    };
    let shed = |reason: Reason| {
        counters.shed.fetch_add(1, Ordering::Relaxed);
        refuse(reason)
    };

    if service.status == ServiceStatus::Suspended {
        return refuse(Reason::Suspended);
    }
    if let Some(max) = service.limits.max_requests
        && state.in_flight.load(Ordering::Acquire) > max
    {
        return shed(Reason::TooManyRequests);
    }
    let max_body = service.limits.max_body_bytes.unwrap_or(config.max_body_bytes);
    if body.size_hint().lower() > max_body {
        return refuse(Reason::BodyTooLarge);
    }
    let head_timeout = service.limits.response_head_timeout.unwrap_or(config.response_head_timeout);

    let mut client_upgrade =
        if headers::wants_websocket(&parts) { parts.extensions.remove::<OnUpgrade>() } else { None };
    let websocket = client_upgrade.is_some();
    let mut among_websockets = if websocket { router.websockets.take(None, 1).map(Arc::new) } else { None };
    if websocket && among_websockets.is_none() {
        count_overloaded(router, &service);
        return refuse(Reason::Overloaded);
    }
    let mut body = Some(body);
    // Only requests that are safe to send twice are retried.
    let retryable = !has_body && (parts.method == Method::GET || parts.method == Method::HEAD);
    let http::request::Parts { method, uri, headers, .. } = parts;
    let uri = uri.path_and_query().map_or(Uri::from_static("/"), |p| Uri::from(p.clone()));
    let head = UpstreamHead { method, uri, headers, forwarding, websocket };

    let mut attempts = Attempts::default();
    let mut hold: Option<Hold> = None;
    let mut led_wake = false;
    let mut wake_tries = 0u32;
    let mut refused_tries = 0u32;
    // A request a refused reconnect gave back, with its body unread.
    let mut unsent = None;
    // The agent's last answer was `404`/`409`: the routes are stale.
    let mut not_wakeable = false;
    let mut new_routes = NewRoutes::default();

    loop {
        // ---- pick an upstream, waking or holding if there is none ----------
        let spread = retryable || attempts.nothing_sent();
        let (addr, upstream) = match choose(&service, &attempts, spread, config.wake_cache) {
            Choice::Send(addr, upstream) => (addr, upstream),
            Choice::Wake(upstream) => {
                if hold.is_none() {
                    match Hold::begin(state, config.max_held) {
                        Some(h) => hold = Some(h),
                        None => return shed(Reason::TooManyRequests),
                    }
                }
                let deadline = started + config.wake_hold;
                match tokio::time::timeout_at(deadline, router.waker.wake(upstream)).await {
                    Err(_) if not_wakeable => return refuse(Reason::NoUpstream),
                    Err(_) => return refuse(Reason::WakingTimeout),
                    Ok((WakeOutcome::Ready { addr, woke }, leader)) => {
                        state.set_awake(&upstream.instance_id, addr);
                        attempts.woken.push(upstream.instance_id.clone());
                        led_wake |= leader && woke;
                        (addr, upstream)
                    }
                    Ok((WakeOutcome::NotWakeable, _)) => {
                        // The routes are stale (the instance was replaced
                        // or stopped) and new ones are on their way, or the
                        // agent has just restarted and not yet taken the
                        // instance back: wait for new routes, asking again.
                        not_wakeable = true;
                        let pause = wake_retry_pause(wake_tries);
                        wake_tries += 1;
                        let until = deadline.min(Instant::now() + pause);
                        if new_routes.arrive(&router.routes, &service, until).await {
                            match router.routes.snapshot().services.get(&service.id) {
                                Some(s) => service = s.clone(),
                                None => return refuse(Reason::NoUpstream),
                            }
                        } else if Instant::now() >= deadline {
                            return refuse(Reason::NoUpstream);
                        }
                        continue;
                    }
                    Ok((WakeOutcome::Failed(_), _)) => {
                        if listed(&attempts.asleep, upstream) {
                            // The routes call it running and neither it nor
                            // its agent answers: the node is gone, not asleep.
                            attempts.failed.push(upstream.instance_id.clone());
                            continue;
                        }
                        // The agent is unreachable (restarting) or could not
                        // start the instance in time: ask again.
                        not_wakeable = false;
                        let pause = wake_retry_pause(wake_tries);
                        wake_tries += 1;
                        tokio::time::sleep_until(deadline.min(Instant::now() + pause)).await;
                        if Instant::now() >= deadline {
                            return refuse(Reason::WakingTimeout);
                        }
                        continue;
                    }
                }
            }
            Choice::Hold => {
                if hold.is_none() {
                    match Hold::begin(state, config.max_held) {
                        Some(h) => hold = Some(h),
                        None => return shed(Reason::TooManyRequests),
                    }
                }
                if !new_routes.arrive(&router.routes, &service, started + config.release_hold).await {
                    return refuse(Reason::NoUpstream);
                }
                match router.routes.snapshot().services.get(&service.id) {
                    Some(s) => service = s.clone(),
                    None => return refuse(Reason::NoUpstream),
                }
                if service.status == ServiceStatus::Suspended {
                    return refuse(Reason::Suspended);
                }
                continue;
            }
            Choice::None if of_sandbox => {
                let nothing_listens = !attempts.refused.is_empty() && attempts.nothing_sent();
                return refuse(if nothing_listens { Reason::NothingListens } else { Reason::UpstreamFailed });
            }
            Choice::None => {
                // Every upstream refused the connection: the service is
                // restarting. Wait for it (or for new routes), then try again.
                // An app whose agent was asked for it has the time of a wake.
                let hold_for = if attempts.asleep.is_empty() { config.refused_hold } else { config.wake_hold };
                let deadline = started + hold_for;
                if !attempts.refused.is_empty() && attempts.nothing_sent() && Instant::now() < deadline {
                    if hold.is_none() {
                        match Hold::begin(state, config.max_held) {
                            Some(h) => hold = Some(h),
                            None => return shed(Reason::TooManyRequests),
                        }
                    }
                    let pause = refused_pause(refused_tries);
                    refused_tries += 1;
                    let until = deadline.min(Instant::now() + pause);
                    if new_routes.arrive(&router.routes, &service, until).await {
                        match router.routes.snapshot().services.get(&service.id) {
                            Some(s) => service = s.clone(),
                            None => return refuse(Reason::NoUpstream),
                        }
                        if service.status == ServiceStatus::Suspended {
                            return refuse(Reason::Suspended);
                        }
                    }
                    let refused = std::mem::take(&mut attempts.refused);
                    attempts.failed.retain(|f| !refused.contains(f));
                    continue;
                }
                let reason = if attempts.failed.is_empty() { Reason::NoUpstream } else { Reason::UpstreamFailed };
                return refuse(reason);
            }
        };

        // ---- connect ---------------------------------------------------------
        // The retry takes no pooled connection: an instance that restarts closes all of them at
        // the same moment, and there is only one retry.
        let pooled = if attempts.retried { None } else { router.pool.checkout(addr, !retryable).await };
        let conn = match pooled {
            Some(conn) => conn,
            None => match router.pool.connect(addr).await {
                Ok(conn) => conn,
                Err(error) => {
                    tracing::debug!(service = %service.id, instance = %upstream.instance_id, %addr, %error, "upstream connect failed");
                    state.forget_awake(&upstream.instance_id);
                    // Nothing was sent. A wakeable instance that refuses
                    // may have been put to sleep after the routes were
                    // written: ask its agent before giving up on it.
                    let may_sleep = upstream.wake.is_some()
                        && !listed(&attempts.woken, upstream)
                        && !listed(&attempts.asleep, upstream);
                    if may_sleep {
                        attempts.asleep.push(upstream.instance_id.clone());
                        if retryable {
                            attempts.retried = true;
                        }
                        continue;
                    }
                    // Another replica may take it, or the request waits
                    // for this one (`refused_hold`), whatever its method.
                    attempts.failed.push(upstream.instance_id.clone());
                    attempts.refused.push(upstream.instance_id.clone());
                    continue;
                }
            },
        };

        // ---- send and wait for the response head -----------------------------
        let (up_body, progress) = match (unsent.take(), body.take()) {
            (Some(back), _) => back,
            (None, Some(incoming)) if has_body => {
                let idle = config.idle_stream_timeout;
                UpBody::new(incoming, max_body, state.clone(), idle, upload.take(), client.h2.clone())
            }
            (None, Some(_) | None) if !has_body => UpBody::empty(),
            // The body went with an earlier attempt (never retried).
            _ => return refuse(Reason::UpstreamFailed),
        };
        let (mut response, conn) = match send(router, conn, head.request(up_body), &progress, head_timeout).await {
            Ok(sent) => sent,
            Err(SendError::HeadTimeout) => {
                tracing::debug!(service = %service.id, instance = %upstream.instance_id, "upstream response head timed out");
                return refuse(Reason::UpstreamTimeout);
            }
            Err(SendError::Refused(error, request)) => {
                tracing::debug!(service = %service.id, instance = %upstream.instance_id, %addr, %error, "upstream reconnect refused");
                state.forget_awake(&upstream.instance_id);
                attempts.failed.push(upstream.instance_id.clone());
                attempts.refused.push(upstream.instance_id.clone());
                // Nothing was sent: its body goes with the next try.
                unsent = Some((*request.into_body(), progress));
                continue;
            }
            Err(SendError::Failed(error)) => {
                if progress.too_large() {
                    return refuse(Reason::BodyTooLarge);
                }
                if progress.client_failed() {
                    return refuse(Reason::BadRequest);
                }
                tracing::debug!(service = %service.id, instance = %upstream.instance_id, %addr, %error, "upstream request failed");
                state.forget_awake(&upstream.instance_id);
                attempts.failed.push(upstream.instance_id.clone());
                if retryable && !attempts.retried {
                    attempts.retried = true;
                    continue;
                }
                return refuse(Reason::UpstreamFailed);
            }
        };
        drop(hold);

        // ---- answer ----------------------------------------------------------
        let status = response.status();
        let switching = status == StatusCode::SWITCHING_PROTOCOLS;
        // How the app's connection ends (crate::closer): a tunnel never with a reset; an app that
        // said it closes, with one instead of our FIN once its FIN is there.
        if switching {
            conn.router_ends();
        } else if headers::app_closes(response.version(), response.headers()) {
            conn.app_closes();
        }
        if switching && !websocket {
            // An upgrade nobody asked for cannot be relayed.
            return refuse(Reason::UpstreamFailed);
        }
        if led_wake {
            counters.record_wake(started.elapsed());
        }
        counters.record_status(status.as_u16());
        counters.latency.record(started.elapsed());

        let upstream_upgrade = if switching { Some(hyper::upgrade::on(&mut response)) } else { None };
        let (response_parts, incoming) = response.into_parts();
        let mut response_headers = response_parts.headers;
        headers::strip_response_headers(&mut response_headers, switching);
        if let Some(domain) = cookie_domain {
            let dropped = headers::drop_apps_domain_cookies(&mut response_headers, domain);
            if dropped > 0 {
                counters.cookies_dropped.fetch_add(dropped, Ordering::Relaxed);
                // Never the cookie itself: names and values are the app's.
                tracing::debug!(service = %service.id, dropped, "dropped Set-Cookie for the apps domain");
            }
        }
        if of_sandbox {
            sandbox::keep_cookie(&mut response_headers);
        }
        if let Some(port) = forwarding.local {
            sandbox::lead_back(&mut response_headers, forwarding.host, port);
        }
        track.add_bytes_out(headers::head_len(15, &response_headers));

        let body = match (upstream_upgrade, client_upgrade.take()) {
            (Some(upstream_side), Some(client_side)) => {
                let held = [client.place.clone(), among_websockets.take(), track.release_request()];
                tokio::spawn(tunnel(client_side, upstream_side, track, config.idle_stream_timeout, held));
                RespBody::Empty
            }
            _ => {
                // A connection that was offered an upgrade is not reused.
                let reusable = !websocket;
                let shares = crate::pieces::Shares::new(router.requests.clone(), track.source());
                RespBody::streamed(incoming, track, conn, reusable, progress, config.idle_stream_timeout, shares)
            }
        };
        let mut out = Response::new(body);
        *out.status_mut() = status;
        *out.headers_mut() = response_headers;
        return out;
    }
}

/// Relays an upgraded (WebSocket) connection until either side closes or
/// nothing has moved for the idle timeout. It is still a client's connection: until it ends it
/// has that one's place, its own among the WebSockets and the share of its request (`held`).
async fn tunnel(client: OnUpgrade, upstream: OnUpgrade, track: Track, idle: Duration, held: [Option<Arc<Slot>>; 3]) {
    let (client, upstream) = match tokio::try_join!(client, upstream) {
        Ok(pair) => pair,
        Err(error) => {
            tracing::debug!(%error, "upgrade failed");
            return;
        }
    };
    // The client side already runs over the connection's idle timeout.
    let closing = Arc::new(Notify::new());
    let mut client = EofSignal::new(TokioIo::new(client), closing.clone());
    let upstream = IdleStream::new(Counted::new(TokioIo::new(upstream), track.state().clone()), idle);
    let mut upstream = EofSignal::new(upstream, closing.clone());
    // A WebSocket has no half-open state: once one side has closed, the
    // other gets a moment to finish and then the tunnel ends, so a peer
    // that never closes cannot keep the request slot.
    let linger = async {
        closing.notified().await;
        tokio::time::sleep(TUNNEL_LINGER).await;
    };
    tokio::select! {
        _ = relay::relay(&mut client, &mut upstream) => {}
        () = linger => {}
    }
    drop((track, held));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::{Snapshot, parse_snapshot};
    use crate::stats::ServiceRegistry;

    fn service(status: &str, upstreams: serde_json::Value) -> Arc<Service> {
        let json = serde_json::json!({
            "generation": 1,
            "services": [ { "id": "s", "environment_id": "e", "name": "web", "status": status, "port": 80,
                            "upstreams": upstreams } ]
        });
        let registry = ServiceRegistry::default();
        let (snapshot, skipped) = parse_snapshot(json.to_string().as_bytes(), &Snapshot::default(), &registry).unwrap();
        assert!(skipped.0.is_empty(), "{skipped:?}");
        snapshot.services["s"].clone()
    }

    fn up(id: &str, last: u8, state: &str) -> serde_json::Value {
        serde_json::json!({ "instance_id": id, "node_id": "n", "address": format!("10.96.0.{last}"), "state": state,
                            "wake_url": format!("https://10.90.0.1:8491/node/v1/instances/{id}/wake") })
    }

    const CACHE: Duration = Duration::from_secs(15);

    fn sent_to(choice: Choice<'_>) -> String {
        match choice {
            Choice::Send(_, u) => format!("send:{}", u.instance_id),
            Choice::Wake(u) => format!("wake:{}", u.instance_id),
            Choice::Hold => "hold".to_owned(),
            Choice::None => "none".to_owned(),
        }
    }

    #[test]
    fn round_robin_skips_sleeping_and_draining() {
        let s = service(
            "active",
            serde_json::json!([
                up("a", 1, "running"),
                up("b", 2, "sleeping"),
                up("c", 3, "draining"),
                up("d", 4, "running")
            ]),
        );
        let attempts = Attempts::default();
        let picks: Vec<String> = (0..4).map(|_| sent_to(choose(&s, &attempts, true, CACHE))).collect();
        assert_eq!(picks, ["send:a", "send:d", "send:a", "send:d"]);
    }

    #[test]
    fn sleeping_is_woken_only_without_a_running_replica() {
        let s = service("active", serde_json::json!([up("a", 1, "sleeping"), up("b", 2, "draining")]));
        let mut attempts = Attempts::default();
        assert_eq!(sent_to(choose(&s, &attempts, false, CACHE)), "wake:a");
        // Once woken, the cached address is used without another wake.
        s.state.set_awake("a", "10.96.0.1:80".parse().unwrap());
        attempts.woken.push("a".into());
        assert_eq!(sent_to(choose(&s, &attempts, false, CACHE)), "send:a");
        assert_eq!(sent_to(choose(&s, &Attempts::default(), false, CACHE)), "send:a");
        // The cache is not trusted forever.
        assert_eq!(sent_to(choose(&s, &Attempts::default(), false, Duration::ZERO)), "wake:a");
        // Woken, then failed: nothing left.
        s.state.forget_awake("a");
        attempts.failed.push("a".into());
        assert_eq!(sent_to(choose(&s, &attempts, false, CACHE)), "none");
    }

    #[test]
    fn retries_prefer_another_replica() {
        let s = service("active", serde_json::json!([up("a", 1, "running"), up("b", 2, "running")]));
        let mut attempts = Attempts { retried: true, ..Attempts::default() };
        attempts.failed.push("a".into());
        assert_eq!(sent_to(choose(&s, &attempts, true, CACHE)), "send:b");
        // Not a retryable request: no other replica.
        assert_eq!(sent_to(choose(&s, &attempts, false, CACHE)), "none");

        let single = service("active", serde_json::json!([up("a", 1, "running")]));
        assert_eq!(sent_to(choose(&single, &attempts, true, CACHE)), "send:a");
        // It has ended, and takes no new connection yet.
        attempts.failed.push("a".into());
        attempts.refused.push("a".into());
        assert_eq!(sent_to(choose(&single, &attempts, true, CACHE)), "none");
    }

    #[test]
    fn a_running_instance_that_refuses_is_asked_to_wake() {
        let s = service("active", serde_json::json!([up("a", 1, "running")]));
        let mut attempts = Attempts::default();
        attempts.asleep.push("a".into());
        assert_eq!(sent_to(choose(&s, &attempts, false, CACHE)), "wake:a");
        attempts.woken.push("a".into());
        assert_eq!(sent_to(choose(&s, &attempts, false, CACHE)), "none");
    }

    #[test]
    fn releasing_holds_and_active_does_not() {
        let none = serde_json::json!([]);
        assert_eq!(sent_to(choose(&service("releasing", none.clone()), &Attempts::default(), true, CACHE)), "hold");
        assert_eq!(sent_to(choose(&service("active", none), &Attempts::default(), true, CACHE)), "none");
        let draining = serde_json::json!([up("a", 1, "draining")]);
        assert_eq!(sent_to(choose(&service("releasing", draining), &Attempts::default(), true, CACHE)), "hold");
    }

    #[test]
    fn refused_waits_grow_and_only_unsent_requests_wait() {
        let pauses: Vec<u64> = (0..6).map(|t| refused_pause(t).as_millis() as u64).collect();
        assert_eq!(pauses, [100, 200, 400, 800, 1000, 1000]);
        let mut a = Attempts::default();
        assert!(a.nothing_sent());
        a.failed.push("x".into());
        assert!(!a.nothing_sent(), "a failure after sending");
        a.refused.push("x".into());
        assert!(a.nothing_sent(), "refused: nothing sent");
    }

    /// Routes that arrive between the look-up of a service and the first wait are not waited for.
    #[tokio::test(start_paused = true)]
    async fn new_routes_are_heard_of_whenever_they_arrive() {
        let routes = RouteStore::new();
        let registry = ServiceRegistry::default();
        let install = |generation: u64, services: serde_json::Value| {
            let json = serde_json::json!({ "generation": generation, "services": services }).to_string();
            let before = routes.snapshot();
            routes.replace(parse_snapshot(json.as_bytes(), &before, &registry).unwrap().0);
        };
        let web = |last: u8| {
            serde_json::json!([{ "id": "s", "environment_id": "e", "name": "web", "status": "releasing", "port": 80,
                                 "upstreams": [up("a", last, "running")] }])
        };
        let soon = || Instant::now() + Duration::from_secs(1);
        install(1, web(1));
        let service = routes.snapshot().services["s"].clone();

        let mut waits = NewRoutes::default();
        assert!(!waits.arrive(&routes, &service, soon()).await, "nothing new");
        install(2, web(2));
        assert!(waits.arrive(&routes, &service, soon()).await, "after the first wait");
        assert!(!waits.arrive(&routes, &service, soon()).await, "heard of once");

        // Before the first wait: another one, and none any more.
        assert!(NewRoutes::default().arrive(&routes, &service, soon()).await);
        let service = routes.snapshot().services["s"].clone();
        install(3, serde_json::json!([]));
        let started = Instant::now();
        assert!(NewRoutes::default().arrive(&routes, &service, soon()).await);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[test]
    fn locations() {
        let uri: Uri = "/a/b?c=d".parse().unwrap();
        assert_eq!(https_location("example.com", 443, &uri), "https://example.com/a/b?c=d");
        assert_eq!(https_location("example.com", 8443, &uri), "https://example.com:8443/a/b?c=d");
        assert_eq!(https_location("example.com", 443, &Uri::from_static("*")), "https://example.com/");
    }
}

#[cfg(test)]
mod future_sizes {
    use super::*;

    fn size3<A, B, C, F>(_: fn(A, B, C) -> F) -> usize {
        std::mem::size_of::<F>()
    }

    fn size5<A, B, C, D, E, F>(_: fn(A, B, C, D, E) -> F) -> usize {
        std::mem::size_of::<F>()
    }

    #[allow(clippy::type_complexity)]
    fn size9<A, B, C, D, E, G, H, I, J, F>(_: fn(A, B, C, D, E, G, H, I, J) -> F) -> usize {
        std::mem::size_of::<F>()
    }

    /// What a request in flight holds in its future (one task per HTTP/2 stream).
    #[test]
    fn the_futures_of_a_request() {
        let handle = size3::<&'static Arc<Router>, &'static ConnInfo, Request<Incoming>, _>(super::handle);
        let handle_h2 = size5::<Arc<(Arc<Router>, ConnInfo)>, http::request::Parts, Incoming, Place, Option<Slot>, _>(
            serve_in_turn,
        );
        let forward = size9::<
            &'static Arc<Router>,
            Arc<Service>,
            http::request::Parts,
            Incoming,
            &'static Forwarding<'static>,
            Option<&'static str>,
            Instant,
            Place,
            &'static ConnInfo,
            _,
        >(super::forward);
        let send = size5::<&'static Router, Conn, Request<Box<UpBody>>, &'static ReqProgress, Duration, _>(super::send);
        // Debug build sizes (measured: 4 176, 3 424, 1 808 bytes); a request holds the first, which
        // holds the other two.
        assert!(
            handle <= 4608 && handle_h2 <= 5120 && forward <= 3840 && send <= 2048,
            "futures: {handle}, over HTTP/2 {handle_h2}, {forward}, {send} bytes"
        );
        // What is a task over HTTP/2, however many of them were refused.
        assert!(std::mem::size_of::<Answer>() <= 192, "{} bytes", std::mem::size_of::<Answer>());
        // hyper's channel to an upstream keeps 32 slots of a request for the connection's life
        // (296 bytes with the body inline).
        let slot = std::mem::size_of::<Request<Box<UpBody>>>();
        assert!(slot <= 192, "a request in the upstream's channel: {slot} bytes");
    }
}
