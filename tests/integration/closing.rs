//! How connections to apps end (crate::closer): one the app closes first leaves nothing in the
//! app's TIME_WAIT, one the router ends gets an ordinary FIN, and no answer loses a byte.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use oxarium_http_router_testkit::client;

use crate::harness::{Stack, eventually};

/// An app on raw TCP: `serve` gets each connection.
async fn raw_app<F, Fut>(serve: F) -> SocketAddr
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serve = Arc::new(serve);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream));
        }
    });
    addr
}

/// Reads one request head; `false` at the end of the stream (or an error).
async fn read_head(stream: &mut TcpStream) -> bool {
    let mut seen = Vec::new();
    let mut byte = [0u8; 1024];
    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => return false,
            Ok(n) => seen.extend_from_slice(&byte[..n]),
        }
    }
    true
}

/// Connections in TIME_WAIT (state 06) whose local port is `port` (`/proc/net/tcp`:
/// `sl local_address rem_address st …`).
fn time_wait_on(port: u16) -> usize {
    let local = format!(":{port:04X}");
    let mut n = 0;
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(table) = std::fs::read_to_string(file) else { continue };
        for line in table.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() > 3 && f[1].ends_with(&local) && f[3] == "06" {
                n += 1;
            }
        }
    }
    n
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_that_closes_first_keeps_no_time_wait() {
    let stack = Stack::start(&[]).await;
    // HTTP/1.0: the app closes after every answer.
    let app = raw_app(|mut s| async move {
        if read_head(&mut s).await {
            let _ = s.write_all(b"HTTP/1.0 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
        }
    })
    .await;
    let host = stack.app("closes", app).await;
    let mut conn = stack.h1(&host).await;
    for _ in 0..200 {
        let r = conn.get(&host, "/").await.unwrap();
        assert_eq!((r.status, &r.body[..]), (200, &b"ok"[..]));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(time_wait_on(app.port()), 0, "the app's side kept connections in TIME_WAIT");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pooled_connections_the_app_closes_when_idle_keep_no_time_wait() {
    let stack = Stack::start(&[]).await;
    // Keep-alive, each answer after 200 ms (so that 50 at once need 50 connections), and an idle
    // timeout of 300 ms.
    let app = raw_app(|mut s| async move {
        while let Ok(true) = tokio::time::timeout(Duration::from_millis(300), read_head(&mut s)).await {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await.is_err() {
                return;
            }
        }
    })
    .await;
    let host = stack.app("idle", app).await;
    let mut asked = Vec::new();
    for _ in 0..50 {
        let mut conn = stack.h1(&host).await;
        let host = host.clone();
        asked.push(tokio::spawn(async move { conn.get(&host, "/").await.unwrap().status }));
    }
    for a in asked {
        assert_eq!(a.await.unwrap(), 200);
    }
    // The app closes them all after 300 ms.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(time_wait_on(app.port()), 0, "the app's side kept connections in TIME_WAIT");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_the_router_ends_gets_an_ordinary_close() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_UPSTREAM_IDLE_TIMEOUT_MS", "300")]).await;
    let ends = Arc::new(Mutex::new(Vec::new()));
    let app = {
        let ends = ends.clone();
        raw_app(move |mut s| {
            let ends = ends.clone();
            async move {
                loop {
                    if !read_head(&mut s).await {
                        break;
                    }
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
                }
                // How it ended: one more read tells a reset from an end of stream.
                let end = match s.read(&mut [0u8; 1]).await {
                    Ok(0) => "eof",
                    Ok(_) => "bytes",
                    Err(_) => "reset",
                };
                ends.lock().unwrap().push(end);
            }
        })
        .await
    };
    let host = stack.app("ended", app).await;
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    eventually("the router to close the idle connection", Duration::from_secs(10), || {
        let ends = ends.clone();
        async move { !ends.lock().unwrap().is_empty() }
    })
    .await;
    assert_eq!(*ends.lock().unwrap(), vec!["eof"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_that_half_closes_and_reads_on_gets_its_answer_through() {
    let stack = Stack::start(&[]).await;
    const N: usize = 256 << 10;
    // nginx's lingering close: answer, shut its side, read until the other side closes.
    let app = raw_app(|mut s| async move {
        if !read_head(&mut s).await {
            return;
        }
        let head = format!("HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {N}\r\n\r\n");
        let _ = s.write_all(head.as_bytes()).await;
        let _ = s.write_all(&vec![b'l'; N]).await;
        let _ = s.shutdown().await;
        let mut rest = Vec::new();
        let _ = s.read_to_end(&mut rest).await;
    })
    .await;
    let host = stack.app("lingers", app).await;
    for _ in 0..20 {
        let mut conn = stack.h1(&host).await;
        let r = conn.get(&host, "/").await.unwrap();
        assert_eq!((r.status, r.body.len()), (200, N));
        assert!(r.body.iter().all(|&b| b == b'l'));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_answer_with_connection_close_reaches_a_slow_reader_whole() {
    let stack = Stack::start(&[]).await;
    const N: usize = 2 << 20;
    let app = raw_app(|mut s| async move {
        if !read_head(&mut s).await {
            return;
        }
        let head = format!("HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {N}\r\n\r\n");
        let _ = s.write_all(head.as_bytes()).await;
        let _ = s.write_all(&vec![b'e'; N]).await;
    })
    .await;
    let host = stack.app("large", app).await;
    let mut tls = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    tls.write_all(format!("GET / HTTP/1.1\r\nhost: {host}\r\n\r\n").as_bytes()).await.unwrap();
    let head = client::read_head(&mut tls).await.unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    let mut got = 0;
    let mut buf = vec![0u8; 64 << 10];
    while got < N {
        let n = tokio::time::timeout(Duration::from_secs(10), tls.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0, "ended after {got} of {N} bytes");
        assert!(buf[..n].iter().all(|&b| b == b'e'));
        got += n;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(got, N);
}
