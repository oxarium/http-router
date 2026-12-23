//! Upstream connections: HTTP/1.1 over plain TCP to instance addresses,
//! reused between requests and closed after 30 s idle so that a pooled
//! connection never keeps an app awake (`compute.md`, "Sleep and wake").

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::body::UpBody;

/// Largest response head (and read buffer) per upstream connection (compute.md: an app's
/// response head 64 KiB; a session in chunked cookies is more than 20 KiB of `Set-Cookie`).
const MAX_RESPONSE_BUFFER: usize = 64 * 1024;
/// The most one read from an app takes. The chunks of an answer are cut from the read buffer
/// and keep its allocation alive while a client that does not read leaves them queued; hyper
/// grows the buffer past 16 KiB only after a read that filled 16 KiB, so reads that never do
/// keep it at 16 KiB, while a head still collects up to [`MAX_RESPONSE_BUFFER`]. 16 375 bytes
/// with the 9 bytes of an HTTP/2 frame head fill one TLS record exactly.
pub const APP_READ: u64 = 16_375;

/// An app's socket whose reads take at most [`APP_READ`] (without a copy: `Take` hands the
/// read buffer on, shortened); writes go to the socket itself.
struct AppStream(tokio::io::Take<TcpStream>);

impl AppStream {
    fn new(stream: TcpStream) -> Self {
        Self(stream.take(APP_READ))
    }
}

impl AsyncRead for AppStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.0.set_limit(APP_READ);
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for AppStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(self.0.get_mut()).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.0.get_mut()).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.get_ref().is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.0.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.0.get_mut()).poll_shutdown(cx)
    }
}
/// The receive buffer the router asks for on its sockets to apps (the kernel doubles it to what
/// an unread socket starts with, 128 KiB; it only stops it from growing to `tcp_rmem`'s 6 MiB).
/// The router stops reading an app whose client does not read: without it each such socket
/// holds megabytes of the answer in the kernel, charged to the router's container. Never on
/// client sockets: a small window slows uploads from far away.
pub const APP_RECEIVE_BUFFER: u32 = 64 << 10;

/// Connects to an app with [`APP_RECEIVE_BUFFER`], set before `connect` so that the window
/// scale fits it.
async fn connect_app(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    socket.set_recv_buffer_size(APP_RECEIVE_BUFFER)?;
    socket.connect(addr).await
}

/// One upstream connection, ready for a request.
pub struct Conn {
    pub sender: SendRequest<UpBody>,
    pub addr: SocketAddr,
    /// Taken from the pool: the upstream may have closed it meanwhile.
    pub reused: bool,
    /// Counted as in use for its address until dropped (also when put back).
    _out: Out,
}

/// One connection in use for an address; the count goes down when it is dropped.
struct Out(Arc<AtomicUsize>);

impl Drop for Out {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Idle {
    sender: SendRequest<UpBody>,
    since: Instant,
}

/// How long the most connections in use at once counts in full; after that it falls by an
/// eighth per reap (every 5 s), to what is in use or the floor.
const PEAK_HOLD: Duration = Duration::from_secs(30);

/// An address's idle connections and how many it used at once lately.
struct Addr {
    /// Oldest first.
    idle: Vec<Idle>,
    out: Arc<AtomicUsize>,
    /// The most in use at once lately: so many may wait idle for the next burst, so that a
    /// burst that comes back together is not closed and opened again (each closing leaves a
    /// port in TIME_WAIT for 60 s and an entry in the kernel's connection table).
    peak: usize,
    peak_at: Instant,
}

impl Addr {
    fn new() -> Self {
        Self { idle: Vec::new(), out: Arc::new(AtomicUsize::new(0)), peak: 0, peak_at: Instant::now() }
    }
}

pub struct Pool {
    idle: Mutex<HashMap<SocketAddr, Addr>>,
    idle_timeout: Duration,
    /// The fewest an address may keep idle: it keeps as many as it used at once lately, at
    /// least this.
    max_idle_per_addr: usize,
    /// Idle connections to all upstreams together (many apps one after the other leave
    /// `max_idle_per_addr` each): over it, the oldest goes.
    max_idle: usize,
    connect_timeout: Duration,
}

impl Pool {
    pub fn new(idle_timeout: Duration, max_idle_per_addr: usize, max_idle: usize, connect_timeout: Duration) -> Self {
        Self { idle: Mutex::new(HashMap::new()), idle_timeout, max_idle_per_addr, max_idle, connect_timeout }
    }

    /// The newest idle connection to `addr` that is ready; if none is, the newest (its task has
    /// not yet seen the end of its last answer). Closed and expired ones are dropped on the way.
    fn take(&self, addr: SocketAddr) -> Option<Idle> {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let a = idle.get_mut(&addr)?;
        a.idle.retain(|e| !e.sender.is_closed() && e.since.elapsed() < self.idle_timeout);
        match a.idle.iter().rposition(|e| e.sender.is_ready()) {
            Some(i) => Some(a.idle.remove(i)),
            None => a.idle.pop(),
        }
    }

    /// Counts a connection to `addr` as in use, and the most in use at once.
    fn out(&self, addr: SocketAddr) -> Out {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let a = idle.entry(addr).or_insert_with(Addr::new);
        let now = a.out.fetch_add(1, Ordering::Relaxed) + 1;
        if now >= a.peak {
            (a.peak, a.peak_at) = (now, Instant::now());
        }
        Out(a.out.clone())
    }

    /// An idle connection to `addr` that is still open: the newest that is ready.
    pub async fn checkout(&self, addr: SocketAddr) -> Option<Conn> {
        while let Some(mut entry) = self.take(addr) {
            if entry.sender.is_ready() {
                return Some(Conn { sender: entry.sender, addr, reused: true, _out: self.out(addr) });
            }
            // None was ready: the connection task has not yet noticed the end of the last
            // response; that takes one scheduling round.
            if let Ok(Ok(())) = tokio::time::timeout(Duration::from_millis(100), entry.sender.ready()).await {
                return Some(Conn { sender: entry.sender, addr, reused: true, _out: self.out(addr) });
            }
        }
        None
    }

    /// Opens a new connection to `addr`.
    pub async fn connect(&self, addr: SocketAddr) -> io::Result<Conn> {
        let stream = match tokio::time::timeout(self.connect_timeout, connect_app(addr)).await {
            Ok(r) => r?,
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out")),
        };
        let _ = stream.set_nodelay(true);
        let (sender, conn) = http1::Builder::new()
            .max_buf_size(MAX_RESPONSE_BUFFER)
            .handshake::<_, UpBody>(TokioIo::new(AppStream::new(stream)))
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            // Ends when the upstream closes, the sender is dropped (idle
            // close) or an upgraded stream is taken over.
            let _ = conn.with_upgrades().await;
        });
        Ok(Conn { sender, addr, reused: false, _out: self.out(addr) })
    }

    /// Returns a connection whose response was read completely.
    pub fn put(&self, conn: Conn) {
        if conn.sender.is_closed() {
            return;
        }
        let Conn { sender, addr, _out, .. } = conn;
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let a = idle.entry(addr).or_insert_with(Addr::new);
        if a.idle.len() >= a.peak.max(self.max_idle_per_addr) {
            return;
        }
        if idle.values().map(|a| a.idle.len()).sum::<usize>() >= self.max_idle {
            // The oldest of all goes (lists are oldest first).
            let oldest = idle
                .iter()
                .filter_map(|(addr, a)| Some((*addr, a.idle.first()?.since)))
                .min_by_key(|(_, since)| *since);
            if let Some((addr, _)) = oldest
                && let Some(a) = idle.get_mut(&addr)
            {
                a.idle.remove(0);
            }
        }
        idle.entry(addr).or_insert_with(Addr::new).idle.push(Idle { sender, since: Instant::now() });
    }

    /// Closes connections idle for longer than the idle timeout (and those
    /// the upstream closed). Returns how many.
    pub fn reap(&self) -> usize {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let mut closed = 0;
        let floor = self.max_idle_per_addr;
        idle.retain(|_, a| {
            let before = a.idle.len();
            a.idle.retain(|e| !e.sender.is_closed() && e.since.elapsed() < self.idle_timeout);
            let out = a.out.load(Ordering::Relaxed);
            if a.peak_at.elapsed() >= PEAK_HOLD {
                a.peak = out.max(a.peak - a.peak.div_ceil(8));
            }
            // More idle than the address may keep now: the oldest go.
            let keep = a.peak.max(floor);
            if a.idle.len() > keep {
                a.idle.drain(..a.idle.len() - keep);
            }
            closed += before - a.idle.len();
            !a.idle.is_empty() || out > 0 || a.peak > floor
        });
        closed
    }

    pub fn idle_count(&self) -> usize {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner).values().map(|a| a.idle.len()).sum()
    }

    pub fn close_all(&self) {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }
}
