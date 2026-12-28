//! Upstream connections: HTTP/1.1 over plain TCP to instance addresses,
//! reused between requests and closed after 30 s idle so that a pooled
//! connection never keeps an app awake (`compute.md`, "Sleep and wake").
//!
//! Every connection that comes back is kept, as long as no more are open than were in use at
//! once lately: an idle one then takes the memory its last request had. A burst that comes back
//! together is so not closed and opened again (each closing leaves a port in TIME_WAIT for a
//! minute and an entry in the kernel's connection table).
//!
//! That a connection is open says little about the app behind it. Many apps close one after some
//! idle seconds, perhaps in this very moment, and one that was ended from outside (it was out of
//! memory, for example) has closed none of them: the router hears of it from the next request, or
//! when the connection was quiet for [`QUIET`]. A request that is sent only once therefore takes
//! one only within [`SURE_FOR`], and the new one that it opens otherwise takes the place of the
//! oldest.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::body::UpBody;
use crate::closer::{Closer, End};
use crate::pressure::Pressure;

/// Largest response head (and read buffer) per upstream connection (compute.md: an app's
/// response head 64 KiB; a session in chunked cookies is more than 20 KiB of `Set-Cookie`).
const MAX_RESPONSE_BUFFER: usize = 64 * 1024;
/// The most one read from an app takes. The chunks of an answer are cut from the read buffer
/// and keep its allocation alive while a client that does not read leaves them queued; hyper
/// grows the buffer past 16 KiB only after a read that filled 16 KiB, so reads that never do
/// keep it at 16 KiB, while a head still collects up to [`MAX_RESPONSE_BUFFER`]. 16 375 bytes
/// with the 9 bytes of an HTTP/2 frame head fill one TLS record exactly.
pub const APP_READ: u64 = 16_375;

/// How a connection to an app is to end (crate::closer), as the proxy learns it.
#[derive(Default)]
pub struct AppEnd(std::sync::atomic::AtomicU8);

impl AppEnd {
    const OPEN: u8 = 0;
    /// The answer said `Connection: close` or was HTTP/1.0: the app closes.
    const APP_CLOSES: u8 = 1;
    /// The router ends it (an answer cut off) or it became a tunnel: an ordinary close.
    const ROUTER_ENDS: u8 = 2;

    fn get(&self) -> u8 {
        self.0.load(Relaxed)
    }
}

/// An app's socket whose reads take at most [`APP_READ`] while memory is tight (without a copy:
/// `Take` hands the read buffer on, shortened), and what hyper asks for in calm; writes go to the
/// socket itself. When hyper is done with it, the socket goes to the closer (crate::closer):
/// hyper's shutdown sends no FIN, the drop decides.
struct AppStream {
    /// `None` only once dropped.
    io: Option<tokio::io::Take<TcpStream>>,
    pressure: Arc<Pressure>,
    end: Arc<AppEnd>,
    /// A read found the app's end of stream.
    eof: bool,
    /// A write has waited for the app once: [`STANDS_STILL`] holds since then.
    waited: bool,
    closer: Arc<Closer>,
}

impl AppStream {
    fn new(stream: TcpStream, pressure: Arc<Pressure>, end: Arc<AppEnd>, closer: Arc<Closer>) -> Self {
        Self { io: Some(stream.take(u64::MAX)), pressure, end, eof: false, waited: false, closer }
    }

    fn socket(&mut self) -> io::Result<&mut TcpStream> {
        self.io.as_mut().map(tokio::io::Take::get_mut).ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    /// What a write to the socket said. The first time that it has no room, the kernel hears how
    /// long the app may leave it so. Most apps never let a write wait, and a connection to them
    /// needs no call for it.
    fn written(&mut self, write: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if write.is_pending() && !self.waited {
            self.waited = true;
            if let Some(io) = &self.io
                && let Err(error) = socket2::SockRef::from(io.get_ref()).set_tcp_user_timeout(Some(STANDS_STILL))
            {
                tracing::warn!(%error, "cannot set the TCP user timeout of an app");
            }
        }
        write
    }
}

impl AsyncRead for AppStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let limit = if self.pressure.tight() { APP_READ } else { u64::MAX };
        let this = &mut *self;
        let Some(io) = this.io.as_mut() else { return Poll::Ready(Err(io::ErrorKind::NotConnected.into())) };
        io.set_limit(limit);
        let (before, room) = (buf.filled().len(), buf.remaining() > 0);
        let read = Pin::new(io).poll_read(cx, buf);
        if room && matches!(read, Poll::Ready(Ok(()))) && buf.filled().len() == before {
            this.eof = true;
        }
        read
    }
}

impl AsyncWrite for AppStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let write = Pin::new(self.socket()?).poll_write(cx, buf);
        self.written(write)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let write = Pin::new(self.socket()?).poll_write_vectored(cx, bufs);
        self.written(write)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.as_ref().is_some_and(|io| io.get_ref().is_write_vectored())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.socket()?).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A tunnel half-closes as the visitor did; otherwise hyper is done and the drop ends it.
        if self.end.get() == AppEnd::ROUTER_ENDS {
            return Pin::new(self.socket()?).poll_shutdown(cx);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for AppStream {
    fn drop(&mut self) {
        let Some(io) = self.io.take() else { return };
        let end = match self.end.get() {
            AppEnd::ROUTER_ENDS => End::RouterCloses,
            AppEnd::APP_CLOSES => End::AppCloses,
            _ if self.eof => End::AppCloses,
            // hyper may be done with a short answer before the proxy has read its head.
            _ => End::Unsure,
        };
        self.closer.close(io.into_inner(), end);
    }
}
/// The receive buffer the router asks for on its sockets to apps (the kernel doubles it to what
/// an unread socket starts with, 128 KiB; it only stops it from growing to `tcp_rmem`'s 6 MiB).
/// The router stops reading an app whose client does not read: without it each such socket
/// holds megabytes of the answer in the kernel, charged to the router's container. Never on
/// client sockets: a small window slows uploads from far away.
pub const APP_RECEIVE_BUFFER: u32 = 64 << 10;

/// How long an app may leave unread what the router sent it: as long as a stream may be idle. The
/// router keeps what it still has for the app meanwhile, also when the app has answered.
const STANDS_STILL: Duration = Duration::from_secs(300);

/// When so long nothing has come on a connection, the app's network is asked whether it still
/// knows it, and so long later again (TCP keepalive). The network of an app is in its sandbox and
/// ends with it, without a word to anybody: a request that the app had taken would wait for its
/// whole minute and a stream for five, although the app has long been started again. Its new start
/// does not know the connection, and says so when it is asked. The app sees nothing of a question,
/// and none keeps it awake: what counts for that is an open connection, not a packet on it.
const QUIET: Duration = Duration::from_secs(5);
/// So many questions in a row without an answer end a connection, a minute after the last sign of
/// life. An answer may take as long to begin, so an app that stands still for a while (its disk is
/// being copied, its server has no memory left) loses no request that it would have answered.
const UNANSWERED: u32 = 11;

fn ask_when_quiet(app: &TcpStream) {
    let ask = socket2::TcpKeepalive::new().with_time(QUIET).with_interval(QUIET).with_retries(UNANSWERED);
    if let Err(error) = socket2::SockRef::from(app).set_tcp_keepalive(&ask) {
        tracing::warn!(%error, "cannot set the TCP keepalive of an app");
    }
}

/// Connects to an app; while memory is tight with [`APP_RECEIVE_BUFFER`], set before `connect`
/// so that the window scale fits it. In calm the kernel sizes it as it likes.
async fn connect_app(addr: SocketAddr, tight: bool) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    if tight {
        socket.set_recv_buffer_size(APP_RECEIVE_BUFFER)?;
    }
    socket.connect(addr).await
}

/// When an app has not answered a connection by then, another one goes out beside it, and again
/// after twice as long each time. An app whose queue of new connections is full drops them
/// without a word, and the kernel repeats one only after a second. Longer than the 100 ms after
/// which an instance that has used up its CPU time gets more: it answers late, but it answers.
const ASK_AGAIN: Duration = Duration::from_millis(200);

/// Connects to an app within `limit`: the first of the connections it answers.
async fn reach(addr: SocketAddr, tight: bool, limit: Duration) -> io::Result<TcpStream> {
    let mut first = pin!(connect_app(addr, tight));
    let soon = ASK_AGAIN.min(limit);
    if let Ok(answer) = tokio::time::timeout(soon, &mut first).await {
        return answer;
    }
    tokio::time::timeout(limit - soon, ask_again(first, addr, tight))
        .await
        .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out")))
}

async fn ask_again(
    mut first: Pin<&mut impl Future<Output = io::Result<TcpStream>>>,
    addr: SocketAddr,
    tight: bool,
) -> io::Result<TcpStream> {
    let mut more = Vec::new();
    let mut pause = ASK_AGAIN;
    loop {
        more.push(Box::pin(connect_app(addr, tight)));
        pause *= 2;
        let answer = std::future::poll_fn(|cx| {
            let mut answer = first.as_mut().poll(cx);
            if answer.is_ready() {
                return answer;
            }
            more.retain_mut(|again| match again.as_mut().poll(cx) {
                Poll::Pending => true,
                // The router's own trouble (no port, no descriptor): the others still wait.
                Poll::Ready(Err(e)) if e.kind() != io::ErrorKind::ConnectionRefused => false,
                Poll::Ready(result) => {
                    answer = Poll::Ready(result);
                    false
                }
            });
            answer
        });
        if let Ok(answer) = tokio::time::timeout(pause, answer).await {
            return answer;
        }
    }
}

/// One upstream connection, ready for a request.
pub struct Conn {
    pub sender: SendRequest<Box<UpBody>>,
    pub addr: SocketAddr,
    /// Taken from the pool: the upstream may have closed it meanwhile.
    pub reused: bool,
    lease: Lease,
    end: Arc<AppEnd>,
}

impl Conn {
    /// The answer said the app closes the connection (`Connection: close`, HTTP/1.0).
    pub fn app_closes(&self) {
        let _ = self.end.0.compare_exchange(AppEnd::OPEN, AppEnd::APP_CLOSES, Relaxed, Relaxed);
    }

    /// The router ends the connection (an answer cut off), or it becomes a tunnel: an ordinary
    /// close, never a reset.
    pub fn router_ends(&self) {
        self.end.0.store(AppEnd::ROUTER_ENDS, Relaxed);
    }

    /// Back to the pool, once its answer was read completely.
    pub fn put_back(self) {
        let Self { sender, mut lease, end, .. } = self;
        if sender.is_closed() || end.get() != AppEnd::OPEN {
            return;
        }
        let since = Instant::now();
        lease.home.idle().push_back(Idle { sender, since, end });
        lease.put_back = true;
    }
}

/// How long the most connections in use at once counts: from one to two of these.
const PEAK_WINDOW: Duration = Duration::from_secs(15);
/// How many of the connections that came back last are asked whether they are ready.
const ASKED: usize = 4;
/// How long after its last answer a connection is as good as a new one. Apps keep an idle one for
/// two seconds and more.
const SURE_FOR: Duration = Duration::from_secs(1);
/// How long a request waits at most for a connection that has not yet seen the end of its last
/// answer.
const READY_WAIT: Duration = Duration::from_millis(100);

/// The connections of the pool to all addresses.
#[derive(Default)]
struct Counts {
    /// In use or idle.
    open: AtomicUsize,
    in_use: AtomicUsize,
    /// The most in use at once, in this window and in the one before.
    peak: AtomicUsize,
    peak_before: AtomicUsize,
}

/// One address's idle connections, oldest first.
struct Addr {
    idle: Mutex<VecDeque<Idle>>,
    counts: Arc<Counts>,
}

impl Addr {
    fn idle(&self) -> MutexGuard<'_, VecDeque<Idle>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Idle {
    sender: SendRequest<Box<UpBody>>,
    since: Instant,
    end: Arc<AppEnd>,
}

/// A connection in use: counted until it is dropped (closed) or put back.
struct Lease {
    home: Arc<Addr>,
    put_back: bool,
}

impl Lease {
    fn new(home: Arc<Addr>) -> Self {
        let in_use = home.counts.in_use.fetch_add(1, Relaxed) + 1;
        if in_use > home.counts.peak.load(Relaxed) {
            home.counts.peak.fetch_max(in_use, Relaxed);
        }
        Self { home, put_back: false }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.home.counts.in_use.fetch_sub(1, Relaxed);
        if !self.put_back {
            self.home.counts.open.fetch_sub(1, Relaxed);
        }
    }
}

pub struct Pool {
    addrs: RwLock<HashMap<SocketAddr, Arc<Addr>>>,
    counts: Arc<Counts>,
    /// When the window of `Counts::peak` began.
    window: Mutex<Instant>,
    peak_window: Duration,
    idle_timeout: Duration,
    /// So many may be open however few were in use at once (many apps one after the other
    /// leave an idle one each). Over this and the peak, the one idle longest goes.
    max_idle: usize,
    connect_timeout: Duration,
    pressure: Arc<Pressure>,
    /// Where the sockets go that hyper is done with.
    closer: Arc<Closer>,
}

impl Pool {
    pub fn new(idle_timeout: Duration, max_idle: usize, connect_timeout: Duration, pressure: Arc<Pressure>) -> Self {
        Self {
            addrs: RwLock::default(),
            counts: Arc::default(),
            window: Mutex::new(Instant::now()),
            peak_window: PEAK_WINDOW,
            idle_timeout,
            max_idle,
            connect_timeout,
            pressure,
            // Counted like idle connections: no more wait than may be idle.
            closer: Arc::new(Closer::new(max_idle.min(crate::closer::MOST_WAITING))),
        }
    }

    /// Sockets waiting for their app's end of stream.
    pub fn closing(&self) -> usize {
        self.closer.waiting()
    }

    fn home(&self, addr: SocketAddr) -> Arc<Addr> {
        if let Some(home) = self.addrs.read().unwrap_or_else(PoisonError::into_inner).get(&addr) {
            return home.clone();
        }
        let mut addrs = self.addrs.write().unwrap_or_else(PoisonError::into_inner);
        let new = || Arc::new(Addr { idle: Mutex::default(), counts: self.counts.clone() });
        addrs.entry(addr).or_insert_with(new).clone()
    }

    /// An idle connection to `addr`: the newest that is ready among the last few, else the
    /// oldest if it is (its task has long seen the end of its last answer), else the newest.
    /// For a request that is sent only `once`, one of those that came back within [`SURE_FOR`].
    /// Never walks the whole list: a busy app has hundreds, and every request comes here.
    fn take(&self, addr: SocketAddr, once: bool) -> Option<(SendRequest<Box<UpBody>>, Lease, Arc<AppEnd>)> {
        let home = self.addrs.read().unwrap_or_else(PoisonError::into_inner).get(&addr)?.clone();
        let now = Instant::now();
        let mut gone = 0;
        let taken = {
            let mut idle = home.idle();
            while idle.front().is_some_and(|e| self.over(e, now)) {
                idle.pop_front();
                gone += 1;
            }
            // The oldest is the first.
            let first = if once { idle.partition_point(|e| now.duration_since(e.since) >= SURE_FOR) } else { 0 };
            let (mut i, mut asked) = (idle.len(), 0);
            loop {
                if i == first || asked == ASKED {
                    break if idle.get(first).is_some_and(|e| e.sender.is_ready()) {
                        idle.remove(first)
                    } else if idle.len() > first {
                        idle.pop_back()
                    } else {
                        // An app that gets a form every few seconds would have one more after each of them.
                        gone += usize::from(idle.pop_front().is_some());
                        None
                    };
                }
                i -= 1;
                if idle[i].sender.is_closed() {
                    idle.remove(i);
                    gone += 1;
                } else if idle[i].sender.is_ready() {
                    break idle.remove(i);
                } else {
                    asked += 1;
                }
            }
        };
        self.counts.open.fetch_sub(gone, Relaxed);
        taken.map(|e| (e.sender, Lease::new(home), e.end))
    }

    /// Whether an idle connection is of no use any more: closed by the app, or idle too long.
    fn over(&self, idle: &Idle, now: Instant) -> bool {
        idle.sender.is_closed() || now.duration_since(idle.since) >= self.idle_timeout
    }

    /// An idle connection to `addr` that is still open, for a request that is sent only `once` or
    /// may be sent again.
    pub async fn checkout(&self, addr: SocketAddr, once: bool) -> Option<Conn> {
        while let Some((mut sender, lease, end)) = self.take(addr, once) {
            // Not ready: its task has not yet noticed the end of the last answer; that takes
            // one scheduling round.
            let ready = match sender.is_ready() {
                true => Ok(Ok(())),
                false => tokio::time::timeout(READY_WAIT, sender.ready()).await,
            };
            match ready {
                Ok(Ok(())) => return Some(Conn { sender, addr, reused: true, lease, end }),
                // The app has closed it: the next one.
                Ok(Err(_)) => {}
                // A new connection takes less than waiting for the next like it.
                Err(_) => return None,
            }
        }
        None
    }

    /// Opens a new connection to `addr`.
    pub async fn connect(&self, addr: SocketAddr) -> io::Result<Conn> {
        let stream = reach(addr, self.pressure.tight(), self.connect_timeout).await?;
        let _ = stream.set_nodelay(true);
        ask_when_quiet(&stream);
        let end = Arc::new(AppEnd::default());
        let io = AppStream::new(stream, self.pressure.clone(), end.clone(), self.closer.clone());
        let (sender, conn) = http1::Builder::new()
            .max_buf_size(MAX_RESPONSE_BUFFER)
            .handshake::<_, Box<UpBody>>(TokioIo::new(io))
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            // Ends when the upstream closes, the sender is dropped (idle
            // close) or an upgraded stream is taken over.
            let _ = conn.with_upgrades().await;
        });
        self.counts.open.fetch_add(1, Relaxed);
        let lease = Lease::new(self.home(addr));
        self.trim();
        Ok(Conn { sender, addr, reused: false, lease, end })
    }

    /// Closes idle connections, the one idle longest first, while more are open than
    /// `max_idle` and than were in use at once lately.
    fn trim(&self) -> usize {
        let mut closed = 0;
        let c = &self.counts;
        while c.open.load(Relaxed) > self.max_idle.max(c.peak.load(Relaxed)).max(c.peak_before.load(Relaxed)) {
            let addrs = self.addrs.read().unwrap_or_else(PoisonError::into_inner);
            let oldest =
                addrs.values().filter_map(|a| Some((a.idle().front()?.since, a))).min_by_key(|(since, _)| *since);
            let Some((_, home)) = oldest else { break };
            // Taken by a request in between: look again.
            if home.idle().pop_front().is_some() {
                c.open.fetch_sub(1, Relaxed);
                closed += 1;
            }
        }
        closed
    }

    /// Closes connections idle for longer than the idle timeout (and those the upstream
    /// closed), and those over the peak once it has passed. Returns how many.
    pub fn reap(&self) -> usize {
        let now = Instant::now();
        let mut closed = 0;
        self.addrs.write().unwrap_or_else(PoisonError::into_inner).retain(|_, home| {
            let mut idle = home.idle();
            let before = idle.len();
            idle.retain(|e| !self.over(e, now));
            closed += before - idle.len();
            !idle.is_empty() || Arc::strong_count(home) > 1
        });
        self.counts.open.fetch_sub(closed, Relaxed);
        {
            let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
            if now.duration_since(*window) >= self.peak_window {
                *window = now;
                let peak = self.counts.peak.swap(self.counts.in_use.load(Relaxed), Relaxed);
                self.counts.peak_before.store(peak, Relaxed);
            }
        }
        closed + self.trim()
    }

    pub fn idle_count(&self) -> usize {
        self.addrs.read().unwrap_or_else(PoisonError::into_inner).values().map(|a| a.idle().len()).sum()
    }

    pub fn close_all(&self) {
        for home in self.addrs.read().unwrap_or_else(PoisonError::into_inner).values() {
            let closed = std::mem::take(&mut *home.idle());
            self.counts.open.fetch_sub(closed.len(), Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::body::Incoming;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    /// An app that answers every request at once and counts its connections; `/hang` it never answers.
    async fn app() -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (addr, opened) = (listener.local_addr().unwrap(), Arc::new(AtomicUsize::new(0)));
        let count = opened.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                count.fetch_add(1, Relaxed);
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    while s.read_buf(&mut seen).await.is_ok_and(|n| n > 0) {
                        if seen.ends_with(b"\r\n\r\n") && !seen.starts_with(b"GET /hang") {
                            seen.clear();
                            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await.unwrap();
                        }
                    }
                });
            }
        });
        (addr, opened)
    }

    fn pool(max_idle: usize, idle_timeout: Duration, peak_window: Duration) -> Pool {
        Pool { peak_window, ..Pool::new(idle_timeout, max_idle, Duration::from_secs(5), Arc::default()) }
    }

    const LONG: Duration = Duration::from_secs(60);

    async fn get(pool: &Pool, addr: SocketAddr) -> Conn {
        match pool.checkout(addr, false).await {
            Some(conn) => conn,
            None => pool.connect(addr).await.unwrap(),
        }
    }

    /// Sends a request; the answer (dropping it before it is there closes the connection).
    fn ask(conn: &mut Conn, path: &str) -> impl Future<Output = hyper::Result<http::Response<Incoming>>> + use<> {
        conn.sender
            .send_request(http::Request::get(path).header("host", "app").body(Box::new(UpBody::empty().0)).unwrap())
    }

    fn counts(pool: &Pool) -> (usize, usize, usize) {
        (pool.counts.open.load(Relaxed), pool.counts.in_use.load(Relaxed), pool.idle_count())
    }

    #[tokio::test]
    async fn an_app_that_lets_a_write_wait_gets_a_time_to_take_it() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (_unread, _) = listener.accept().await.unwrap();
        let mut io = AppStream::new(stream, Arc::default(), Arc::default(), Arc::new(Closer::new(1)));
        let limit = |io: &AppStream| {
            let socket = socket2::SockRef::from(io.io.as_ref().unwrap().get_ref());
            socket.tcp_user_timeout().unwrap()
        };
        io.write_all(&[0; 1000]).await.unwrap();
        assert_eq!(limit(&io), None, "there was room");
        let more = vec![0; 256 << 10];
        while tokio::time::timeout(Duration::from_millis(200), io.write_all(&more)).await.is_ok() {}
        assert_eq!(limit(&io), Some(STANDS_STILL));
    }

    /// A minute without an answer, and not less: `tests/integration/unplugged.rs` takes apps off the network for it.
    #[tokio::test]
    async fn a_connection_is_given_up_after_a_minute_without_a_sign_of_life() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        ask_when_quiet(&stream);
        let socket = socket2::SockRef::from(&stream);
        assert!(socket.keepalive().unwrap());
        let (first, next) = (socket.tcp_keepalive_time().unwrap(), socket.tcp_keepalive_interval().unwrap());
        assert_eq!(first + next * socket.tcp_keepalive_retries().unwrap(), Duration::from_secs(60));
    }

    /// The app's queue of new connections is full: its kernel drops the next one without a word.
    #[tokio::test]
    async fn an_app_that_dropped_a_connection_is_asked_again_before_the_kernel_does() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut waiting = Vec::new();
        while let Ok(conn) = tokio::time::timeout(Duration::from_millis(150), TcpStream::connect(addr)).await {
            waiting.push(conn.unwrap());
            assert!(waiting.len() < 16, "a queue of one takes them all");
        }

        let (pool, started) = (pool(4, LONG, LONG), Instant::now());
        let connecting = tokio::spawn(async move { pool.connect(addr).await.map(drop) });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!connecting.is_finished(), "the queue had room");
        // The app takes what waits; what it dropped before, it does not know of.
        for _ in 0..waiting.len() {
            listener.accept().await.unwrap();
        }
        connecting.await.unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_millis(900), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn an_app_that_answers_no_connection_is_given_up_in_time() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut waiting = Vec::new();
        while let Ok(conn) = tokio::time::timeout(Duration::from_millis(150), TcpStream::connect(addr)).await {
            waiting.push(conn.unwrap());
        }
        let started = Instant::now();
        let error = reach(addr, false, Duration::from_millis(700)).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!((700..1_500).contains(&started.elapsed().as_millis()), "{:?}", started.elapsed());
        // One that does not listen says so at once.
        drop(listener);
        let started = Instant::now();
        let error = reach(addr, false, Duration::from_millis(700)).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(started.elapsed() < Duration::from_millis(150), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_burst_that_comes_back_together_stays_open() {
        let ((addr, opened), pool) = (app().await, pool(4, LONG, LONG));
        for _ in 0..3 {
            let mut burst = Vec::new();
            for _ in 0..50 {
                burst.push(get(&pool, addr).await);
            }
            for conn in &mut burst {
                assert_eq!(ask(conn, "/").await.unwrap().status(), 200);
            }
            assert_eq!(counts(&pool), (50, 50, 0));
            burst.into_iter().for_each(Conn::put_back);
            assert_eq!(counts(&pool), (50, 0, 50), "more than 4 idle: so many were in use at once");
        }
        assert_eq!(opened.load(Relaxed), 50);
        pool.close_all();
        assert_eq!(counts(&pool), (0, 0, 0));
    }

    #[tokio::test]
    async fn over_the_peak_the_one_idle_longest_goes() {
        let ((a, _), (b, _), pool) = (app().await, app().await, pool(2, LONG, LONG));
        let mut used = Vec::new();
        for _ in 0..5 {
            used.push(get(&pool, a).await);
        }
        used.drain(..).for_each(Conn::put_back);
        for n in 1..=5 {
            used.push(get(&pool, b).await);
            assert_eq!(counts(&pool), (5, n, 5 - n), "never more open than were in use at once");
        }
        used.push(get(&pool, b).await);
        assert_eq!(counts(&pool), (6, 6, 0));
    }

    #[tokio::test]
    async fn a_peak_that_has_passed_leaves_max_idle() {
        let ((addr, _), pool) = (app().await, pool(3, LONG, Duration::from_millis(300)));
        let mut used = Vec::new();
        for _ in 0..10 {
            used.push(get(&pool, addr).await);
        }
        used.drain(..).for_each(Conn::put_back);
        assert_eq!((pool.reap(), pool.idle_count()), (0, 10), "it still counts");
        tokio::time::sleep(Duration::from_millis(320)).await;
        assert_eq!((pool.reap(), pool.idle_count()), (0, 10), "as the window before");
        tokio::time::sleep(Duration::from_millis(320)).await;
        assert_eq!((pool.reap(), pool.idle_count()), (7, 3));
        assert_eq!(counts(&pool), (3, 0, 3));
    }

    #[tokio::test]
    async fn one_that_is_not_ready_is_passed_over() {
        let ((addr, opened), pool) = (app().await, pool(100, LONG, LONG));
        pool.connect(addr).await.unwrap().put_back();
        // More than are asked, all of them busy: the oldest is the one that is ready.
        let mut answers = Vec::new();
        for _ in 0..=ASKED {
            let mut busy = pool.connect(addr).await.unwrap();
            answers.push(ask(&mut busy, "/hang"));
            assert!(!busy.sender.is_ready());
            busy.put_back();
        }
        let started = Instant::now();
        let conn = pool.checkout(addr, false).await.unwrap();
        assert!(conn.sender.is_ready() && started.elapsed() < READY_WAIT, "no wait for one that is busy");
        // Only busy ones are left: one is waited for, once, and the others stay.
        assert!(pool.checkout(addr, false).await.is_none());
        assert!((READY_WAIT..READY_WAIT * 5).contains(&started.elapsed()));
        assert_eq!((counts(&pool), opened.load(Relaxed)), ((1 + ASKED, 1, ASKED), 2 + ASKED));
        drop((conn, answers));
    }

    #[tokio::test]
    async fn closed_and_expired_ones_are_not_given() {
        let ((addr, _), pool) = (app().await, pool(100, Duration::from_millis(80), LONG));
        let (one, two) = (get(&pool, addr).await, get(&pool, addr).await);
        one.put_back();
        two.put_back();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(pool.checkout(addr, false).await.is_none());
        assert_eq!(counts(&pool), (0, 0, 0));
        // The address is forgotten with its last connection.
        assert_eq!(pool.reap(), 0);
        assert!(pool.addrs.read().unwrap().is_empty());
        let conn = get(&pool, addr).await;
        assert_eq!((pool.reap(), counts(&pool)), (0, (1, 1, 0)));
        assert!(pool.addrs.read().unwrap().contains_key(&addr), "kept while one is in use");
        drop(conn);
        assert_eq!(counts(&pool), (0, 0, 0), "dropped: closed");
    }

    #[tokio::test]
    async fn a_request_that_is_sent_only_once_takes_none_that_has_been_idle_for_long() {
        let ((addr, opened), pool) = (app().await, pool(100, LONG, LONG));
        let used = [get(&pool, addr).await, get(&pool, addr).await, get(&pool, addr).await];
        used.into_iter().for_each(Conn::put_back);
        let conn = pool.checkout(addr, true).await.unwrap();
        tokio::time::sleep(SURE_FOR + Duration::from_millis(20)).await;
        assert!(pool.checkout(addr, true).await.is_none());
        assert_eq!(counts(&pool), (2, 1, 1), "the one that is opened now takes the place of the oldest");
        let old = pool.checkout(addr, false).await.unwrap();
        assert_eq!((counts(&pool), opened.load(Relaxed)), ((2, 2, 0), 3), "one that may be sent again takes it");
        conn.put_back();
        let conn = pool.checkout(addr, true).await.unwrap();
        drop((conn, old));
    }
}
