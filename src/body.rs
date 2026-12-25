//! The bodies the router streams: the client's request body towards the
//! upstream ([`UpBody`]) and the answer towards the client ([`RespBody`]).
//! Both pass frames through as they arrive (nothing is collected), count
//! bytes for the service's report and give up after the idle timeout.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use tokio::sync::Notify;
use tokio::time::{Instant, Sleep};

use crate::h2gate::{H2Shared, Place, Reader};
use crate::limits::{Slot, Source};
use crate::pieces::Shares;
use crate::pool::Conn;
use crate::stats::ServiceState;

pub type BodyError = Box<dyn std::error::Error + Send + Sync>;

/// A body made no progress for the idle timeout.
#[derive(Debug)]
pub struct IdleTimeout;

impl std::fmt::Display for IdleTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("body idle timeout")
    }
}

impl std::error::Error for IdleTimeout {}

/// The request body went over the service's limit.
#[derive(Debug)]
pub struct TooLarge;

impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("request body too large")
    }
}

impl std::error::Error for TooLarge {}

/// Measures how long a body has been waiting for its next frame. The
/// timer is armed once and re-armed only when it fires, so a body that
/// keeps moving costs one clock read per wait.
struct IdleTimer {
    idle: Duration,
    /// When the current wait began.
    waiting_since: Option<Instant>,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl IdleTimer {
    fn new(idle: Duration) -> Self {
        Self { idle, waiting_since: None, sleep: None }
    }

    /// A frame arrived.
    fn reset(&mut self) {
        self.waiting_since = None;
    }

    /// The body is pending: ready once it has been pending for `idle`.
    fn poll_expired(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let deadline = *self.waiting_since.get_or_insert_with(Instant::now) + self.idle;
        let sleep = self.sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        loop {
            ready!(sleep.as_mut().poll(cx));
            if Instant::now() >= deadline {
                return Poll::Ready(());
            }
            // Armed for an earlier wait: arm it for this one.
            sleep.as_mut().reset(deadline);
        }
    }
}

/// What the proxy needs to know about a request body while the upstream
/// request is in flight.
#[derive(Default)]
pub struct ReqProgress {
    /// The whole body was handed to the upstream connection.
    done: AtomicBool,
    /// It went over the limit (the upstream request was aborted).
    too_large: AtomicBool,
    /// Reading it from the client failed.
    client_failed: AtomicBool,
    notify: Notify,
}

impl ReqProgress {
    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    pub fn too_large(&self) -> bool {
        self.too_large.load(Ordering::Acquire)
    }

    pub fn client_failed(&self) -> bool {
        self.client_failed.load(Ordering::Acquire)
    }

    fn finish(&self) {
        self.done.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Resolves when the body has been sent completely.
    pub async fn wait_done(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_done() {
                return;
            }
            notified.await;
        }
    }
}

/// A piece of an upload on its way to the app, with its request's place: the app's connection may have it for longer
/// than the request is served.
struct Piece {
    data: Bytes,
    _place: Arc<Slot>,
}

impl AsRef<[u8]> for Piece {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// A request body on its way to an upstream.
pub struct UpBody {
    inner: Option<Incoming>,
    /// Bytes still allowed.
    remaining: u64,
    progress: Arc<ReqProgress>,
    state: Option<Arc<ServiceState>>,
    counted: u64,
    idle: IdleTimer,
    /// Its request's place, for as long as it is not over: the app may have answered before.
    place: Option<Arc<Slot>>,
    /// Tells the HTTP/2 connection's gate what was taken out of it (crate::h2gate). After `inner`, so that it is
    /// dropped after it.
    h2: Option<Reader>,
}

impl UpBody {
    /// A request without a body.
    pub fn empty() -> (Self, Arc<ReqProgress>) {
        let progress = Arc::new(ReqProgress::default());
        progress.done.store(true, Ordering::Release);
        let body = Self {
            inner: None,
            remaining: 0,
            progress: progress.clone(),
            state: None,
            counted: 0,
            idle: IdleTimer::new(Duration::ZERO),
            place: None,
            h2: None,
        };
        (body, progress)
    }

    pub fn new(
        inner: Incoming,
        limit: u64,
        state: Arc<ServiceState>,
        idle: Duration,
        place: Option<Arc<Slot>>,
        h2: Option<Arc<H2Shared>>,
    ) -> (Self, Arc<ReqProgress>) {
        let progress = Arc::new(ReqProgress::default());
        let body = Self {
            inner: Some(inner),
            remaining: limit,
            progress: progress.clone(),
            state: Some(state),
            counted: 0,
            idle: IdleTimer::new(idle),
            place,
            h2: h2.map(Reader::new),
        };
        (body, progress)
    }
}

impl Drop for UpBody {
    fn drop(&mut self) {
        if let Some(state) = &self.state {
            state.counters.bytes_in.fetch_add(self.counted, Ordering::Relaxed);
        }
    }
}

impl Body for UpBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let this = self.get_mut();
        loop {
            let Some(inner) = this.inner.as_mut() else {
                return Poll::Ready(None);
            };
            let frame = match Pin::new(inner).poll_frame(cx) {
                Poll::Ready(f) => f,
                Poll::Pending => {
                    ready!(this.idle.poll_expired(cx));
                    this.inner = None;
                    this.progress.client_failed.store(true, Ordering::Release);
                    return Poll::Ready(Some(Err(Box::new(IdleTimeout))));
                }
            };
            this.idle.reset();
            match frame {
                None => {
                    this.inner = None;
                    this.progress.finish();
                    return Poll::Ready(None);
                }
                Some(Err(e)) => {
                    this.inner = None;
                    this.progress.client_failed.store(true, Ordering::Release);
                    return Poll::Ready(Some(Err(Box::new(e))));
                }
                Some(Ok(frame)) => {
                    // Trailers are not forwarded (the `Trailer` header is
                    // hop-by-hop and HTTP/1.1 upstreams rarely read them).
                    let Ok(data) = frame.into_data() else { continue };
                    // Counted as delivered once the app's connection has written it.
                    let data = match (&this.h2, &this.place) {
                        (Some(h2), _) => h2.until_written(data),
                        (None, Some(place)) if !data.is_empty() => {
                            Bytes::from_owner(Piece { data, _place: place.clone() })
                        }
                        (None, _) => data,
                    };
                    let len = data.len() as u64;
                    if len > this.remaining {
                        this.inner = None;
                        this.progress.too_large.store(true, Ordering::Release);
                        return Poll::Ready(Some(Err(Box::new(TooLarge))));
                    }
                    this.remaining -= len;
                    this.counted += len;
                    if this.inner.as_ref().is_some_and(Body::is_end_stream) {
                        this.inner = None;
                        this.progress.finish();
                    }
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        match &self.inner {
            Some(inner) => inner.size_hint(),
            None => SizeHint::with_exact(0),
        }
    }
}

/// Accounting of one proxied request, from routing to the last body byte.
pub struct Track {
    state: Arc<ServiceState>,
    bytes_out: u64,
    /// The request's place among those in flight.
    request: Place,
}

impl Track {
    /// Counts the request against the service's concurrency, and keeps its place among those in flight until the
    /// last body byte.
    pub fn start(state: Arc<ServiceState>, request: Place) -> Self {
        state.in_flight.fetch_add(1, Ordering::AcqRel);
        Self { state, bytes_out: 0, request }
    }

    /// The address the request is counted for.
    pub fn source(&self) -> Option<Source> {
        self.request.source()
    }

    /// The request's place, for its upload.
    pub fn place(&mut self) -> Option<Arc<Slot>> {
        self.request.shared()
    }

    /// An upgraded connection (a WebSocket) is a connection now, no longer a request in flight:
    /// its share goes over to the tunnel, shrunk to what a tunnel can hold (crate::relay), for
    /// as long as the tunnel lives.
    pub fn release_request(&mut self) -> Option<Arc<Slot>> {
        let mut slot = self.request.release()?;
        // The whole of it with an upload that is not over.
        if let Some(slot) = Arc::get_mut(&mut slot) {
            slot.shrink(crate::relay::TUNNEL_COST);
        }
        Some(slot)
    }

    pub fn state(&self) -> &Arc<ServiceState> {
        &self.state
    }

    pub fn add_bytes_out(&mut self, n: u64) {
        self.bytes_out += n;
    }
}

impl Drop for Track {
    fn drop(&mut self) {
        self.state.in_flight.fetch_sub(1, Ordering::AcqRel);
        self.state.counters.bytes_out.fetch_add(self.bytes_out, Ordering::Relaxed);
    }
}

/// An upstream response body on its way to the client. When it ends
/// cleanly the upstream connection goes back to the pool.
pub struct Streamed {
    inner: Incoming,
    track: Track,
    /// Kept until the body ends: dropping the sender earlier would close
    /// the connection under the body.
    conn: Option<Conn>,
    /// Whether the connection goes back to the pool afterwards; otherwise it is closed.
    reusable: bool,
    request: Arc<ReqProgress>,
    idle: IdleTimer,
    /// What its pieces hold until written (crate::pieces).
    shares: Shares,
    /// A frame read from the app that waits for its share.
    waiting: Option<Frame<Bytes>>,
}

impl Streamed {
    /// The upstream sent everything: its connection can serve another
    /// request, provided the request body was sent completely too.
    fn finish(&mut self) {
        if let Some(conn) = self.conn.take()
            && self.reusable
            && self.request.is_done()
        {
            conn.put_back();
        }
    }
}

impl Drop for Streamed {
    fn drop(&mut self) {
        // hyper stops polling a body with a known length after its last
        // byte, so a clean end is also seen here.
        if self.inner.is_end_stream() {
            self.finish();
        } else if let Some(conn) = &self.conn {
            // Cut off (the visitor went away): the router ends it, with a FIN.
            conn.router_ends();
        }
    }
}

impl Streamed {
    /// `frame` with its share, or `Pending` with it kept until a share is free.
    fn send(&mut self, frame: Frame<Bytes>, cx: &Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let len = frame.data_ref().map_or(0, Bytes::len);
        // The last piece of an answer with nothing waiting to be written goes as it is: an answer
        // of one piece costs no allocation and no count.
        if self.inner.is_end_stream() && self.shares.idle() {
            return Poll::Ready(Some(Ok(frame)));
        }
        if len > 0 && !self.shares.ready(len, cx) {
            self.waiting = Some(frame);
            return Poll::Pending;
        }
        Poll::Ready(Some(Ok(match frame.into_data() {
            Ok(data) => Frame::data(self.shares.carry(data)),
            Err(frame) => frame,
        })))
    }
}

/// A response body.
pub enum RespBody {
    Empty,
    Full(Option<Bytes>),
    Streamed(Box<Streamed>),
}

impl RespBody {
    pub fn full(bytes: impl Into<Bytes>) -> Self {
        Self::Full(Some(bytes.into()))
    }

    /// The body of an upstream response. When it ends, `conn` goes back to the pool if it is `reusable`.
    pub fn streamed(
        inner: Incoming,
        track: Track,
        conn: Conn,
        reusable: bool,
        request: Arc<ReqProgress>,
        idle: Duration,
        shares: Shares,
    ) -> Self {
        let mut streamed = Streamed {
            inner,
            track,
            conn: Some(conn),
            reusable,
            request,
            idle: IdleTimer::new(idle),
            shares,
            waiting: None,
        };
        if streamed.inner.is_end_stream() {
            // No body (HEAD, 204, 304, `Content-Length: 0`): hyper will not
            // poll it.
            streamed.finish();
            return Self::Empty;
        }
        Self::Streamed(Box::new(streamed))
    }
}

impl Body for RespBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        match self.get_mut() {
            Self::Empty => Poll::Ready(None),
            Self::Full(bytes) => Poll::Ready(bytes.take().filter(|b| !b.is_empty()).map(|b| Ok(Frame::data(b)))),
            Self::Streamed(s) => {
                if let Some(frame) = s.waiting.take() {
                    return s.send(frame, cx);
                }
                let frame = match Pin::new(&mut s.inner).poll_frame(cx) {
                    Poll::Ready(f) => f,
                    Poll::Pending => {
                        ready!(s.idle.poll_expired(cx));
                        s.conn = None;
                        return Poll::Ready(Some(Err(Box::new(IdleTimeout))));
                    }
                };
                s.idle.reset();
                match frame {
                    None => {
                        s.finish();
                        Poll::Ready(None)
                    }
                    Some(Err(e)) => {
                        s.conn = None;
                        Poll::Ready(Some(Err(Box::new(e))))
                    }
                    Some(Ok(frame)) => {
                        if let Some(data) = frame.data_ref() {
                            s.track.add_bytes_out(data.len() as u64);
                        }
                        if s.inner.is_end_stream() {
                            s.finish();
                        }
                        s.send(frame, cx)
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Full(bytes) => bytes.as_ref().is_none_or(Bytes::is_empty),
            // Lets HTTP/2 end the stream with the last DATA frame instead
            // of an empty one; `Drop` returns the connection to the pool.
            Self::Streamed(s) => s.waiting.is_none() && s.inner.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Empty => SizeHint::with_exact(0),
            Self::Full(bytes) => SizeHint::with_exact(bytes.as_ref().map_or(0, |b| b.len() as u64)),
            Self::Streamed(s) => s.inner.size_hint(),
        }
    }
}
