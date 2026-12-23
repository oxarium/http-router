//! Upstream connections: HTTP/1.1 over plain TCP to instance addresses,
//! reused between requests and closed after 30 s idle so that a pooled
//! connection never keeps an app awake (`compute.md`, "Sleep and wake").

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;

use crate::body::UpBody;

/// Largest response head (and read buffer) per upstream connection. The chunks of an answer
/// are cut from this buffer and keep it alive while a client that does not read leaves them
/// queued: with 64 KiB a stalled request held about 300 KiB.
const MAX_RESPONSE_BUFFER: usize = 16 * 1024;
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
}

struct Idle {
    sender: SendRequest<UpBody>,
    since: Instant,
}

pub struct Pool {
    idle: Mutex<HashMap<SocketAddr, Vec<Idle>>>,
    idle_timeout: Duration,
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

    fn take(&self, addr: SocketAddr) -> Option<Idle> {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let list = idle.get_mut(&addr)?;
        let entry = list.pop();
        if list.is_empty() {
            idle.remove(&addr);
        }
        entry
    }

    /// An idle connection to `addr` that is still open, most recently used
    /// first.
    pub async fn checkout(&self, addr: SocketAddr) -> Option<Conn> {
        while let Some(mut entry) = self.take(addr) {
            if entry.sender.is_closed() || entry.since.elapsed() >= self.idle_timeout {
                continue;
            }
            if entry.sender.is_ready() {
                return Some(Conn { sender: entry.sender, addr, reused: true });
            }
            // The connection task has not yet noticed the end of the last
            // response; that takes one scheduling round.
            if let Ok(Ok(())) = tokio::time::timeout(Duration::from_millis(100), entry.sender.ready()).await {
                return Some(Conn { sender: entry.sender, addr, reused: true });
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
            .handshake::<_, UpBody>(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            // Ends when the upstream closes, the sender is dropped (idle
            // close) or an upgraded stream is taken over.
            let _ = conn.with_upgrades().await;
        });
        Ok(Conn { sender, addr, reused: false })
    }

    /// Returns a connection whose response was read completely.
    pub fn put(&self, conn: Conn) {
        if conn.sender.is_closed() {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.get(&conn.addr).is_some_and(|l| l.len() >= self.max_idle_per_addr) {
            return;
        }
        if idle.values().map(Vec::len).sum::<usize>() >= self.max_idle {
            // The oldest of all goes (lists are oldest first).
            let oldest = idle.iter().filter_map(|(a, l)| Some((*a, l.first()?.since))).min_by_key(|(_, since)| *since);
            if let Some((addr, _)) = oldest
                && let Some(list) = idle.get_mut(&addr)
            {
                list.remove(0);
                if list.is_empty() {
                    idle.remove(&addr);
                }
            }
        }
        idle.entry(conn.addr).or_default().push(Idle { sender: conn.sender, since: Instant::now() });
    }

    /// Closes connections idle for longer than the idle timeout (and those
    /// the upstream closed). Returns how many.
    pub fn reap(&self) -> usize {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let mut closed = 0;
        idle.retain(|_, list| {
            let before = list.len();
            list.retain(|e| !e.sender.is_closed() && e.since.elapsed() < self.idle_timeout);
            closed += before - list.len();
            !list.is_empty()
        });
        closed
    }

    pub fn idle_count(&self) -> usize {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner).values().map(Vec::len).sum()
    }

    pub fn close_all(&self) {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }
}
