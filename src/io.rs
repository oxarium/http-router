//! I/O wrappers: the idle timeout of client connections, byte counting
//! for upgraded (WebSocket) streams and the TLS buffer that follows the memory's pressure.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::{Instant, Sleep};

use crate::config::{TLS_BUFFER_CALM, TLS_BUFFER_LIMIT};
use crate::pressure::Pressure;
use crate::stats::ServiceState;

/// Fails reads and writes with `TimedOut` once the stream has carried no
/// byte in either direction for `idle`. The timer is only touched when the
/// stream would block, so a busy stream pays one clock read per operation.
pub struct IdleStream<S> {
    inner: S,
    idle: Duration,
    last: Instant,
    sleep: Pin<Box<Sleep>>,
    unsent: Option<Arc<Unsent>>,
}

impl<S> IdleStream<S> {
    pub fn new(inner: S, idle: Duration) -> Self {
        let now = Instant::now();
        Self { inner, idle, last: now, sleep: Box::pin(tokio::time::sleep_until(now + idle)), unsent: None }
    }

    /// Notes in `unsent` whether what was written has left.
    pub fn noting(self, unsent: Arc<Unsent>) -> Self {
        Self { unsent: Some(unsent), ..self }
    }

    /// `written` of `given` bytes were taken.
    fn note_write(&self, given: usize, written: &Poll<io::Result<usize>>) {
        if let Some(unsent) = &self.unsent
            && !matches!(written, Poll::Ready(Ok(taken)) if *taken == given)
        {
            unsent.waits.store(true, Ordering::Relaxed);
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Pending until the idle deadline passes; then the timeout error.
    fn poll_idle(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        loop {
            ready!(self.sleep.as_mut().poll(cx));
            let deadline = self.last + self.idle;
            if Instant::now() >= deadline {
                return Poll::Ready(io::Error::new(io::ErrorKind::TimedOut, "idle timeout"));
            }
            // There was traffic since the timer was armed: arm it again.
            self.sleep.as_mut().reset(deadline);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(r) => {
                this.last = Instant::now();
                Poll::Ready(r)
            }
            Poll::Pending => this.poll_idle(cx).map(Err),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.note_write(buf.len(), &written);
        match written {
            Poll::Ready(r) => {
                this.last = Instant::now();
                Poll::Ready(r)
            }
            Poll::Pending => this.poll_idle(cx).map(Err),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.note_write(bufs.iter().map(|buf| buf.len()).sum(), &written);
        match written {
            Poll::Ready(r) => {
                this.last = Instant::now();
                Poll::Ready(r)
            }
            Poll::Pending => this.poll_idle(cx).map(Err),
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let flushed = Pin::new(&mut this.inner).poll_flush(cx);
        if this.unsent.as_ref().is_some_and(|unsent| unsent.flushed(flushed.is_ready())) {
            // A request that was sent ahead may wait for this, and nothing else wakes its connection.
            cx.waker().wake_by_ref();
        }
        flushed
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Whether what was written to a stream has left ([`IdleStream::noting`]).
#[derive(Default)]
pub struct Unsent {
    waits: AtomicBool,
}

impl Unsent {
    /// Resolves when all of it has left. For what is a part of the connection's own task, which is woken then
    /// ([`IdleStream`]).
    pub async fn left(&self) {
        poll_fn(|_| if self.waits.load(Ordering::Relaxed) { Poll::Pending } else { Poll::Ready(()) }).await;
    }

    /// `true`: something has waited, and now all of it has left.
    fn flushed(&self, all: bool) -> bool {
        let changed = self.waits.load(Ordering::Relaxed) == all;
        if changed {
            self.waits.store(!all, Ordering::Relaxed);
        }
        changed && all
    }
}

/// Signals `closed` when the stream reaches end of file or fails on read:
/// the peer has closed its side.
pub struct EofSignal<S> {
    inner: S,
    closed: Arc<Notify>,
}

impl<S> EofSignal<S> {
    pub fn new(inner: S, closed: Arc<Notify>) -> Self {
        Self { inner, closed }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for EofSignal<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
        if result.is_err() || (buf.filled().len() == before && buf.remaining() > 0) {
            self.closed.notify_one();
        }
        Poll::Ready(result)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for EofSignal<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The upstream side of an upgraded stream: what is written to it counts as
/// the service's `bytes_in`, what is read from it as `bytes_out`.
pub struct Counted<S> {
    inner: S,
    state: Arc<ServiceState>,
}

impl<S> Counted<S> {
    pub fn new(inner: S, state: Arc<ServiceState>) -> Self {
        Self { inner, state }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = ready!(Pin::new(&mut this.inner).poll_read(cx, buf));
        let n = buf.filled().len() - before;
        this.state.counters.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
        Poll::Ready(r)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = ready!(Pin::new(&mut this.inner).poll_write(cx, buf));
        if let Ok(n) = &r {
            this.state.counters.bytes_in.fetch_add(*n as u64, Ordering::Relaxed);
        }
        Poll::Ready(r)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// A client's TLS stream whose buffer of ciphertext the socket has not taken is rustls's
/// default in calm and [`TLS_BUFFER_LIMIT`] while memory is tight (crate::pressure), for the
/// connections already open too: looked at on each write, which costs one atomic load.
pub struct TightTls {
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    pressure: Arc<Pressure>,
    tight: bool,
}

impl TightTls {
    pub fn new(tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>, pressure: Arc<Pressure>) -> Self {
        let mut this = Self { tls, pressure, tight: false };
        this.follow();
        this
    }

    fn follow(&mut self) {
        let tight = self.pressure.tight();
        if tight != self.tight {
            self.tight = tight;
            let limit = if tight { TLS_BUFFER_LIMIT } else { TLS_BUFFER_CALM };
            self.tls.get_mut().1.set_buffer_limit(Some(limit));
        }
    }

    pub fn session(&self) -> &rustls::ServerConnection {
        self.tls.get_ref().1
    }
}

impl AsyncRead for TightTls {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_read(cx, buf)
    }
}

impl AsyncWrite for TightTls {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.follow();
        Pin::new(&mut self.tls).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.follow();
        Pin::new(&mut self.tls).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tls.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(start_paused = true)]
    async fn idle_stream_times_out_only_when_quiet() {
        let (a, mut b) = tokio::io::duplex(64);
        let mut a = IdleStream::new(a, Duration::from_secs(300));
        // Traffic every 200 s for 1000 s: never idle for 300 s.
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_secs(200)).await;
            b.write_all(b"x").await.unwrap();
            let mut byte = [0u8; 1];
            a.read_exact(&mut byte).await.unwrap();
        }
        // Writes count as traffic too.
        tokio::time::sleep(Duration::from_secs(200)).await;
        a.write_all(b"y").await.unwrap();
        let started = Instant::now();
        let mut byte = [0u8; 1];
        let e = a.read_exact(&mut byte).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        let waited = started.elapsed();
        assert!(waited >= Duration::from_secs(299) && waited <= Duration::from_secs(301), "{waited:?}");
    }
}
