//! The end of a connection to an app.
//!
//! A TCP endpoint that closes first keeps the connection in TIME_WAIT. In an app's sandbox
//! (gVisor) that is about 20 KiB of the app's own memory for 60 s, for every connection the app
//! closed first: an HTTP/1.0 app at 60 requests a second holds 70 MiB for it. A reset sent
//! **instead of** our FIN, once the app's FIN is there, ends the connection on the app's side
//! at once (in FIN_WAIT_1/2; in TIME_WAIT a reset would be dropped, RFC 1337).
//!
//! So a connection the app is expected to close (its answer said `Connection: close`, it was
//! HTTP/1.0, or its EOF is there) is handed to [`close`]: once the app's EOF is there,
//! `SO_LINGER` 0 and drop (the kernel sends the reset); not yet, it waits for it, at most
//! [`WAIT`], then closes as usual. Any other connection (one the router ends itself) gets an
//! ordinary FIN at once: then the router closes first and TIME_WAIT is the host's, which is
//! cheap.
//!
//! Only the socket waits: nothing of a request or an answer. Never hand over a connection with
//! an answer not completely read, or a tunnel before all was passed on: a reset discards what
//! the kernel still holds unread or unsent.
//!
//! Knows nothing of HTTP: the Postgres router can use it as it is.

use std::io;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::Interest;
use tokio::net::TcpStream;

/// The longest a connection waits for the app's EOF.
pub const WAIT: Duration = Duration::from_secs(1);

/// How long one of [`End::Unsure`] waits: an app that closes after its answer sends its FIN
/// right behind it.
pub const GRACE: Duration = Duration::from_millis(5);

/// The most connections that wait at once, however much memory there is; over it, an ordinary
/// close.
pub const MOST_WAITING: usize = 1024;

/// How a connection ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The app is expected to close (or already did): reset once its EOF is there.
    AppCloses,
    /// The router ends it: an ordinary close (FIN) at once.
    RouterCloses,
    /// Not known (the caller may learn the answer's `Connection: close` only after it is done):
    /// a reset if the app's EOF comes within [`GRACE`], else an ordinary close.
    Unsure,
}

/// Connections waiting for their app's EOF.
#[derive(Debug)]
pub struct Closer {
    waiting: AtomicUsize,
    most: usize,
}

impl Closer {
    /// At most `most` wait at once.
    pub fn new(most: usize) -> Self {
        Self { waiting: AtomicUsize::new(0), most }
    }

    /// Ends `stream` as `end` says (see the module).
    pub fn close(self: &std::sync::Arc<Self>, stream: TcpStream, end: End) {
        if end == End::RouterCloses {
            drop(stream);
            return;
        }
        match eof(&stream) {
            Some(true) => reset(stream),
            // Bytes the app sent after its answer, or an error: as usual.
            None => drop(stream),
            Some(false) => {
                let wait = if end == End::Unsure { GRACE } else { WAIT };
                let Ok(runtime) = tokio::runtime::Handle::try_current() else {
                    drop(stream);
                    return;
                };
                if self.waiting.fetch_add(1, Ordering::AcqRel) >= self.most {
                    self.waiting.fetch_sub(1, Ordering::AcqRel);
                    drop(stream);
                    return;
                }
                let closer = self.clone();
                runtime.spawn(async move {
                    if let Ok(true) = tokio::time::timeout(wait, wait_for_eof(&stream)).await {
                        reset(stream);
                    } else {
                        drop(stream);
                    }
                    closer.waiting.fetch_sub(1, Ordering::AcqRel);
                });
            }
        }
    }

    /// Connections waiting now.
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }
}

/// `Some(true)`: the app's EOF is there and nothing before it; `Some(false)`: nothing yet;
/// `None`: bytes are there, or the socket failed.
fn eof(stream: &TcpStream) -> Option<bool> {
    let mut one = [MaybeUninit::<u8>::uninit()];
    // tokio's sockets do not block: an empty receive queue is `WouldBlock`.
    match socket2::SockRef::from(stream).peek(&mut one) {
        Ok(0) => Some(true),
        Ok(_) => None,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Some(false),
        Err(_) => None,
    }
}

/// Until the app's EOF (`true`) or bytes or an error (`false`).
async fn wait_for_eof(stream: &TcpStream) -> bool {
    loop {
        if stream.readable().await.is_err() {
            return false;
        }
        let mut one = [MaybeUninit::<u8>::uninit()];
        // Through `try_io`, so that a readiness that was not real is cleared.
        match stream.try_io(Interest::READABLE, || socket2::SockRef::from(stream).peek(&mut one)) {
            Ok(0) => return true,
            Ok(_) => return false,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return false,
        }
    }
}

/// `SO_LINGER` 0, then close: the kernel sends a reset instead of a FIN.
fn reset(stream: TcpStream) {
    // If it fails the close is an ordinary one: still correct, only TIME_WAIT on the app side.
    if let Err(e) = stream.set_zero_linger() {
        tracing::debug!(error = %e, "cannot reset an app connection that is over");
    }
    drop(stream);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (app, _) = listener.accept().await.unwrap();
        (router, app)
    }

    /// What the app reads after the router closed: `Ok(0)` for a FIN, an error for a reset.
    async fn app_sees(app: &mut TcpStream) -> io::Result<usize> {
        let mut buf = [0u8; 16];
        tokio::time::timeout(Duration::from_secs(3), app.read(&mut buf)).await.unwrap()
    }

    #[tokio::test]
    async fn the_router_closing_sends_a_fin() {
        let closer = Arc::new(Closer::new(MOST_WAITING));
        let (router, mut app) = pair().await;
        closer.close(router, End::RouterCloses);
        assert_eq!(app_sees(&mut app).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn after_the_apps_eof_a_reset_instead_of_a_fin() {
        let closer = Arc::new(Closer::new(MOST_WAITING));
        let (router, mut app) = pair().await;
        app.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        closer.close(router, End::AppCloses);
        assert!(app_sees(&mut app).await.is_err(), "a reset, not a FIN");
        assert_eq!(closer.waiting(), 0);
    }

    #[tokio::test]
    async fn it_waits_for_the_apps_eof_then_resets() {
        let closer = Arc::new(Closer::new(MOST_WAITING));
        let (router, mut app) = pair().await;
        closer.close(router, End::AppCloses);
        assert_eq!(closer.waiting(), 1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        app.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(closer.waiting(), 0);
        assert!(app_sees(&mut app).await.is_err(), "a reset, not a FIN");
    }

    #[tokio::test]
    async fn without_the_apps_eof_an_ordinary_close_after_the_wait() {
        let closer = Arc::new(Closer::new(MOST_WAITING));
        let (router, mut app) = pair().await;
        closer.close(router, End::AppCloses);
        tokio::time::sleep(WAIT + Duration::from_millis(200)).await;
        assert_eq!(closer.waiting(), 0);
        assert_eq!(app_sees(&mut app).await.unwrap(), 0, "a FIN");
    }

    #[tokio::test]
    async fn unsure_waits_only_a_moment() {
        let closer = Arc::new(Closer::new(MOST_WAITING));
        let (router, mut app) = pair().await;
        closer.close(router, End::Unsure);
        tokio::time::sleep(GRACE * 4).await;
        assert_eq!(closer.waiting(), 0);
        assert_eq!(app_sees(&mut app).await.unwrap(), 0, "a FIN");
        let (router, mut app) = pair().await;
        closer.close(router, End::Unsure);
        app.shutdown().await.unwrap();
        assert!(app_sees(&mut app).await.is_err(), "a reset, not a FIN");
    }

    #[tokio::test]
    async fn bytes_after_the_answer_mean_an_ordinary_close() {
        let closer = Arc::new(Closer::new(MOST_WAITING));
        let (router, mut app) = pair().await;
        app.write_all(b"late").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        closer.close(router, End::AppCloses);
        assert_eq!(closer.waiting(), 0);
    }
}
