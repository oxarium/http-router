# oxarium-http-router

[![ci](https://github.com/oxarium/http-router/actions/workflows/ci.yml/badge.svg)](https://github.com/oxarium/http-router/actions/workflows/ci.yml)

The internet-facing HTTP/TLS router of Oxarium. It terminates TLS for app hostnames, routes
requests by `Host` to app instances, wakes sleeping instances through the node agent and serves
`<service>.internal` to the instances themselves. The node agent runs it; routes and certificates
come from the control plane and live in memory only.

**Status:** early development, version 0.1, with no release yet. APIs, configuration and the
self-host layout may still change before 1.0.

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

[GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`). If you run a modified
version as a network service, its users must be able to get its source. Contributions: see
[CONTRIBUTING.md](CONTRIBUTING.md).
