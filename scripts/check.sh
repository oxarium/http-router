#!/usr/bin/env bash
# All gates: formatting, lints, unit tests, integration tests (in-process,
# loopback only), RustSec audit and cargo-deny.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --lib --bins
cargo test --test integration
cargo audit --deny warnings
cargo deny check
