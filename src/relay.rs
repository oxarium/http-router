//! Copies both ways between the two sides of an upgraded connection (a WebSocket).
//!
//! `tokio::io::copy_bidirectional` keeps two buffers for as long as the tunnel lives. Here a
//! direction reads into a buffer of its worker thread and writes from it at once; only what the
//! writer does not take is kept, in a buffer of the tunnel's own until it is written. A
//! direction reads again only once its last read is written and flushed whole, so a tunnel
//! never holds more than one read each way: [`TUNNEL_COST`], which the tunnel's share counts
//! from its start to its end (the request's share, shrunk to it), beside the place of the
//! connection that it was. A quiet WebSocket costs little more than its connection, and a
//! moving one allocates nothing.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The most one read takes, each way.
pub const RELAY_BUFFER: usize = 8 << 10;
/// What a tunnel can hold: one read each way, and the TLS records of the client's.
pub const TUNNEL_COST: usize = 2 * RELAY_BUFFER + (1 << 10);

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
    /// Moves what it can.
    fn poll<R, W>(&mut self, cx: &mut Context<'_>, r: &mut R, w: &mut W) -> Poll<io::Result<Step>>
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
            // The last read flushed whole before the next: never more than one read held.
            if self.unflushed {
                match Pin::new(&mut *w).poll_flush(cx) {
                    Poll::Ready(Ok(())) => self.unflushed = false,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Ready(Ok(Step::Busy)),
                }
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
                Read::Nothing => return Poll::Ready(Ok(Step::Quiet)),
            }
        }
    }
}

/// Copies between `client` and `upstream` until both have ended (or one fails).
pub async fn relay<A, B>(client: &mut A, upstream: &mut B) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut up, mut down) = (Direction::default(), Direction::default());
    let (mut up_done, mut down_done) = (false, false);
    poll_fn(|cx| {
        if !up_done {
            match up.poll(cx, &mut *client, &mut *upstream) {
                Poll::Ready(Ok(Step::Done)) => up_done = true,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                _ => {}
            }
        }
        if !down_done {
            match down.poll(cx, &mut *upstream, &mut *client) {
                Poll::Ready(Ok(Step::Done)) => down_done = true,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                _ => {}
            }
        }
        if up_done && down_done { Poll::Ready(Ok(())) } else { Poll::Pending }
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
        let task = tokio::spawn(async move { relay(&mut client_far, &mut upstream_far).await });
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

    /// Reads `n` counted.
    struct Counting<R>(R, std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl<R: AsyncRead + Unpin> AsyncRead for Counting<R> {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let read = Pin::new(&mut self.0).poll_read(cx, buf);
            self.1.fetch_add(buf.filled().len() - before, std::sync::atomic::Ordering::Relaxed);
            read
        }
    }

    impl<R: AsyncWrite + Unpin> AsyncWrite for Counting<R> {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    /// A client that does not read: the tunnel holds one read of what the app sends, no more.
    #[tokio::test]
    async fn a_tunnel_holds_one_read_each_way_at_most() {
        let read = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (_client, mut client_far) = tokio::io::duplex(64);
        let (mut upstream, upstream_far) = tokio::io::duplex(1 << 20);
        let mut upstream_far = Counting(upstream_far, read.clone());
        let task = tokio::spawn(async move { relay(&mut client_far, &mut upstream_far).await });
        upstream.write_all(&vec![3u8; 256 << 10]).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let n = read.load(std::sync::atomic::Ordering::Relaxed);
        assert!(n > 0 && n <= RELAY_BUFFER, "{n} bytes read from the app");
        task.abort();
    }
}
