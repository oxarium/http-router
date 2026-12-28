//! Integration tests: a router started in this process, a fake control
//! plane and fake agents over mTLS, upstream servers and clients, all on
//! random loopback ports. No containers and no files outside a temporary
//! identity directory per router.
//!
//! `cargo test --test integration [-- <name filter>]`. Set
//! `OXARIUM_TEST_LOG=1` to see the routers' logs. Those of `unplugged` change
//! this machine's firewall with `sudo` and run only with `-- --ignored`.

// Test code: panicking is how a test reports.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

mod analytics;
mod closing;
mod control;
mod failures;
mod harness;
mod headers;
mod internal;
mod paths;
mod routing;
mod sandboxes;
mod security;
mod stopping;
mod streaming;
mod tls;
mod unplugged;
mod wake;
