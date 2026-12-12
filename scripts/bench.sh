#!/usr/bin/env bash
# Measurements of the static release binary (built in Docker, as shipped):
# idle RSS, and latency through the router against the upstream directly.
# Results go to bench/out/. The only things it creates outside the
# repository are the image oxarium-httprouter-test-build:local and a
# short-lived container oxarium-httprouter-test-extract (removed again).
#
#   scripts/bench.sh            # build the image, extract the binary, measure
#   ROUTER_BIN=path scripts/bench.sh   # measure an existing binary
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p bench/out
if [ -z "${ROUTER_BIN:-}" ]; then
  docker build -q -t oxarium-httprouter-test-build:local . >/dev/null
  docker rm -f oxarium-httprouter-test-extract >/dev/null 2>&1 || true
  docker create --name oxarium-httprouter-test-extract oxarium-httprouter-test-build:local >/dev/null
  docker cp oxarium-httprouter-test-extract:/oxarium-http-router bench/out/oxarium-http-router >/dev/null
  docker rm oxarium-httprouter-test-extract >/dev/null
  ROUTER_BIN=bench/out/oxarium-http-router
fi
cargo build --release -p oxarium-http-router-testkit --bin loadtest
{
  echo "# $(date -u +%FT%TZ) $(uname -m), $(nproc) CPUs, load: $(cut -d' ' -f1-3 /proc/loadavg)"
  target/release/loadtest --router-bin "$ROUTER_BIN" \
    --requests "${REQUESTS:-20000}" --connections "${CONNECTIONS:-8}"
} | tee bench/out/results.txt
