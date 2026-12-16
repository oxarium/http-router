# oxarium-http-router

The internet-facing HTTP/TLS router of Oxarium. It terminates TLS for app hostnames, routes
requests by `Host` to app instances, wakes sleeping instances through the node agent and serves
`<service>.internal` to the instances themselves. The node agent runs it; routes and certificates
come from the control plane and live in memory only.

Using Oxarium? Start at **[oxarium/oxarium](https://github.com/oxarium/oxarium)**: installation, documentation and issues.

## Build and test

```sh
scripts/check.sh                   # fmt, clippy -D warnings, tests, cargo audit, cargo deny
cargo test --lib                   # unit tests
cargo test --test integration      # the router in-process against the test kit (no containers)
scripts/bench.sh                   # static binary, idle memory and added latency
```

The output is a single static binary (Rust, tokio, hyper, rustls; no OpenSSL).

## Licence

Not chosen yet. Until a `LICENSE` file is added, no licence is granted.
