//! Copies both ways between the two sides of an upgraded connection (a WebSocket).
//!
//! `tokio::io::copy_bidirectional` keeps two buffers for as long as the tunnel lives. Here a
//! direction reads into a buffer of its worker thread and writes from it at once; only what the
//! writer does not take is kept, in a buffer of the tunnel's own until it is written. A quiet
//! WebSocket costs little more than its connection, and a moving one allocates nothing. While a tunnel moves data it holds a share of the request
//! budget (crate::limits) for what it can then hold: its two buffers and the client's unsent
//! TLS. When there is no share to be had it does not read until there is: a tunnel whose
//! client does not read cannot make the router hold more than the budget allows.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use crate::config::TLS_BUFFER_LIMIT;
use crate::limits::{Limit, Slot, Source};

/// One direction's buffer, while it has something in it.
pub const RELAY_BUFFER: usize = 8 << 10;
/// What a moving tunnel can hold: its two buffers and the client's unsent TLS.
pub const TUNNEL_COST: usize = 2 * RELAY_BUFFER + TLS_BUFFER_LIMIT;
/// How soon a tunnel that found no share asks again.
const RETRY: Duration = Duration::from_millis(100);

/// Where a tunnel's share comes from.
pub struct Budget {
    pub limit: Arc<Limit>,
    pub source: Option<Source>,
    /// A tunnel that finds no share for this long ends, as an idle one does (its streams'
    /// idle timers run only while they are polled).
    pub idle: Duration,
}

thread_local! {
    /// Where a direction reads, one per worker thread: what the writer takes at once never
    /// leaves it, so a moving tunnel allocates nothing.
    static SCRATCH: std::cell::RefCell<[u8; RELAY_BUFFER]> = const { std::cell::RefCell::new([0; RELAY_BUFFER]) };
}

#[derive(Default)]
struct Direction {
    /// Read and not yet written (only what the writer did not take at once).
    rest: Vec<u8>,
    pos: usize,
    /// Written since the last flush.
    unflushed: bool,
    /// The reader has ended.
    eof: bool,
}

enum Step {
    /// Ended, the writer shut down.
    Done,
    /// Waiting to read with nothing held.
    Quiet,
    /// Waiting with something held (in the buffer or unflushed).
    Busy,
}

/// What one read into the scratch buffer came to.
enum Read {
    /// Bytes, all written.
    Written,
    /// Bytes, some kept in `rest` (the writer is full).
    Kept,
    Eof,
    Nothing,
}

impl Direction {
    fn holds(&self) -> bool {
        self.pos < self.rest.len() || self.unflushed
    }

    /// Moves what it can; `may_read`: whether it may read more (it holds a share).
    fn poll<R, W>(&mut self, cx: &mut Context<'_>, r: &mut R, w: &mut W, may_read: bool) -> Poll<io::Result<Step>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            while self.pos < self.rest.len() {
                match Pin::new(&mut *w).poll_write(cx, &self.rest[self.pos..]) {
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.unflushed = true;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Ready(Ok(Step::Busy)),
                }
            }
            if !self.rest.is_empty() {
                // All written: the buffer goes.
                (self.rest, self.pos) = (Vec::new(), 0);
            }
            if self.eof {
                ready!(Pin::new(&mut *w).poll_shutdown(cx))?;
                return Poll::Ready(Ok(Step::Done));
            }
            if !may_read {
                return Poll::Ready(Ok(if self.unflushed { Step::Busy } else { Step::Quiet }));
            }
            let read = SCRATCH.with_borrow_mut(|scratch| -> io::Result<Read> {
                let mut rb = ReadBuf::new(scratch);
                match Pin::new(&mut *r).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => return Err(e),
                    Poll::Pending => return Ok(Read::Nothing),
                }
                let n = rb.filled().len();
                if n == 0 {
                    return Ok(Read::Eof);
                }
                let mut at = 0;
                while at < n {
                    match Pin::new(&mut *w).poll_write(cx, &scratch[at..n]) {
                        Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                        Poll::Ready(Ok(m)) => {
                            at += m;
                            self.unflushed = true;
                        }
                        Poll::Ready(Err(e)) => return Err(e),
                        Poll::Pending => {
                            self.rest = scratch[at..n].to_vec();
                            return Ok(Read::Kept);
                        }
                    }
                }
                Ok(Read::Written)
            })?;
            match read {
                Read::Written => {}
                Read::Kept => return Poll::Ready(Ok(Step::Busy)),
                Read::Eof => self.eof = true,
                Read::Nothing => {
                    if self.unflushed {
                        match Pin::new(&mut *w).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.unflushed = false,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Ready(Ok(Step::Busy)),
                        }
                    }
                    return Poll::Ready(Ok(Step::Quiet));
                }
            }
        }
    }
}

/// Copies between `client` and `upstream` until both have ended (or one fails). With a
/// `budget`, a share of [`TUNNEL_COST`] is held while the tunnel moves data.
pub async fn relay<A, B>(client: &mut A, upstream: &mut B, budget: Option<Budget>) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut up, mut down) = (Direction::default(), Direction::default());
    let (mut up_done, mut down_done) = (false, false);
    let mut share: Option<Slot> = None;
    let mut retry: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let mut waiting_since: Option<Instant> = None;
    poll_fn(|cx| {
        // A share before reading anything; without one, ask again soon.
        let may_read = match &budget {
            None => true,
            Some(_) if share.is_some() => true,
            Some(b) => {
                if retry.as_mut().is_some_and(|t| t.as_mut().poll(cx).is_pending()) {
                    false
                } else if let Some(slot) = b.limit.take(b.source, TUNNEL_COST) {
                    retry = None;
                    waiting_since = None;
                    share = Some(slot);
                    true
                } else if waiting_since.get_or_insert_with(Instant::now).elapsed() >= b.idle {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "no share within the idle timeout",
                    )));
                } else {
                    let mut t = Box::pin(tokio::time::sleep(RETRY));
                    let _ = t.as_mut().poll(cx);
                    retry = Some(t);
                    false
                }
            }
        };
        let mut busy = false;
        for (direction, done, from_client) in [(&mut up, &mut up_done, true), (&mut down, &mut down_done, false)] {
            if *done {
                continue;
            }
            let step = if from_client {
                direction.poll(cx, &mut *client, &mut *upstream, may_read)
            } else {
                direction.poll(cx, &mut *upstream, &mut *client, may_read)
            };
            match step {
                Poll::Ready(Ok(Step::Done)) => *done = true,
                Poll::Ready(Ok(Step::Busy)) => busy = true,
                Poll::Ready(Ok(Step::Quiet)) | Poll::Pending => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        if up_done && down_done {
            return Poll::Ready(Ok(()));
        }
        if !busy && !up.holds() && !down.holds() {
            // Waiting to read with nothing held: the share goes back.
            share = None;
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn copies_both_ways_and_ends_when_both_have() {
        let (mut client, mut client_far) = tokio::io::duplex(1024);
        let (mut upstream, mut upstream_far) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move { relay(&mut client_far, &mut upstream_far, None).await });
        let big = vec![7u8; 100_000];
        let (writer, reader) = tokio::join!(
            async {
                client.write_all(&big).await.unwrap();
                client.shutdown().await.unwrap();
                client
            },
            async {
                let mut got = Vec::new();
                upstream.read_to_end(&mut got).await.unwrap();
                got
            }
        );
        assert_eq!(reader, big);
        upstream.write_all(b"back").await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut client = writer;
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"back");
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_moving_tunnel_holds_a_share_and_a_quiet_one_none() {
        let limit = Limit::new(TUNNEL_COST);
        let (mut client, mut client_far) = tokio::io::duplex(64);
        let (mut upstream, mut upstream_far) = tokio::io::duplex(1 << 20);
        let budget = Budget { limit: limit.clone(), source: None, idle: Duration::from_secs(60) };
        let task = tokio::spawn(async move { relay(&mut client_far, &mut upstream_far, Some(budget)).await });
        // Nobody reads what the app sends: the tunnel holds its share.
        upstream.write_all(&[1u8; 4096]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(limit.take(None, 1).is_none(), "the share is held");
        // Read: quiet again, the share goes back.
        let mut buf = vec![0u8; 4096];
        client.read_exact(&mut buf).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(limit.take(None, 1).is_some(), "the share is back");
        drop((client, upstream));
        let _ = task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_tunnel_without_a_share_ends_after_the_idle_timeout() {
        let limit = Limit::new(TUNNEL_COST);
        let taken = limit.take(None, TUNNEL_COST).unwrap();
        let (_client, mut client_far) = tokio::io::duplex(64);
        let (_upstream, mut upstream_far) = tokio::io::duplex(64);
        let budget = Budget { limit: limit.clone(), source: None, idle: Duration::from_secs(5) };
        let started = tokio::time::Instant::now();
        let ended = relay(&mut client_far, &mut upstream_far, Some(budget)).await;
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_secs(5));
        drop(taken);
    }
}
