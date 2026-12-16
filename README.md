# oxarium-http-router

The internet-facing HTTP/TLS router of Oxarium. It terminates TLS for app
hostnames, routes requests by `Host` to app instances over the overlay
network, wakes sleeping instances through the node agent, and serves
`<service>.internal` to the instances themselves.

It implements "The HTTP router" of `contract-it4/compute.md` and the
"Iteration 4 additions" of `contract-it4/fleet-protocol.md`. The output is a
single static binary (Rust 2024, tokio, hyper, rustls; no OpenSSL). It
writes no files: routes, certificates and private keys live in memory only.

## Architecture

```
            internet / Cloudflare                     app instances (overlay)
                 |          |                                   |
        https :443      http :80                        internal :80
     TLS 1.2+/1.3, SNI   ACME HTTP-01,              plain HTTP/1.1, service by
     HTTP/1.1 + HTTP/2   308 to https              `<service>.internal` + source
                 \          |                                   /
                  +---------+-----------------------------------+
                  |  routes snapshot (hosts, services, sources, |
                  |  certificates) swapped atomically           |
                  +----------------------+----------------------+
                                         |
                     proxy: limits, headers, round robin,
                     wake / hold / retry, streaming bodies
                                         |
                 upstream pool: HTTP/1.1 keep-alive, 30 s idle close
                                         |
                              instance `address:port`

   control plane (mTLS, service certificate):      node agent (mTLS):
     GET  /agent/v1/http-router/routes  long-poll    POST <wake_url>
     POST /agent/v1/http-router/report  every 10 s
```

| Module | What it does |
| --- | --- |
| `config` | Configuration from the environment |
| `identity`, `tls` | Service certificate (reloaded when renewed); TLS configurations; node certificate check for the wake API |
| `routes` | Parsing and validation of the snapshot; the lookup tables; certificate selection by SNI |
| `cpclient`, `https` | Routes long-poll and reports to the control plane |
| `listener` | Accept loops, TLS handshake, HTTP/1.1 and HTTP/2 serving, connection cap, health endpoint |
| `proxy` | One request: routing, limits, wake/hold/retry, response, WebSocket tunnel |
| `headers`, `pages` | Header rules; the router's own error pages and redirects |
| `body`, `io` | Streaming bodies with limits, idle timers and byte counting |
| `pool` | Upstream connections |
| `wake` | Wake calls, one per instance at a time |
| `stats` | Per-service counters and latency histograms |
| `analytics` | `/_oxarium/a.js` and `/_oxarium/e`: checks, visitor hash, per-service event buffer, per-address limit |

Everything a request needs is read from one immutable snapshot behind an
atomic pointer. A new snapshot replaces it in one step; requests and TLS
handshakes in flight keep the one they started with, so routes and
certificates change without dropping a connection. Certificates that did not
change are not parsed again.

## Running

The node agent runs the router as the system workload `http-router`
(`network: host`) and provides:

| Variable | Meaning |
| --- | --- |
| `OXARIUM_NODE_ID`, `OXARIUM_INSTANCE_ID` | Identity (logged) |
| `OXARIUM_ADVERTISE_ADDRESS` | `https` listener `<advertise>:443` and `http` listener `<advertise>:80` |
| `OXARIUM_OVERLAY_ADDRESS` | `internal` listener `<overlay>:80` |
| `OXARIUM_CONTROL_PLANE_URL` | `https://…` base URL for `/agent/v1/http-router/*` |
| `OXARIUM_IDENTITY_DIR` | `ca.pem`, `cert.pem`, `key.pem` of the service certificate (default `/run/oxarium/identity`; reloaded when renewed) |
| `TRUSTED_PROXIES` | Optional. Comma-separated CIDRs whose `X-Forwarded-For` / `CF-Connecting-IP` are believed, in addition to `trusted_proxies` of the snapshot |

Overrides (all optional; tests use them for random loopback ports and short
timeouts):

| Variable (`OXARIUM_HTTP_ROUTER_…`) | Default |
| --- | --- |
| `HTTPS_LISTEN`, `HTTP_LISTEN` | `<advertise>:443`, `<advertise>:80`; comma-separated lists are accepted (IPv4 and IPv6) |
| `INTERNAL_LISTEN` | `<overlay>:80` |
| `HEALTH_LISTEN` | `127.0.0.1:9480` |
| `PUBLIC_HTTPS_PORT` | 443 (port named in redirects to `https`) |
| `TRUSTED_PROXIES` | none (same meaning as `TRUSTED_PROXIES`) |
| `MAX_CLIENT_CONNECTIONS` | 20000 (all listeners together) |
| `MAX_HEAD_BYTES` | 32768 (request line and headers) |
| `MAX_BODY_BYTES` | 104857600 (when the route gives no `max_body_bytes`) |
| `RESPONSE_HEAD_TIMEOUT_MS` | 60000 (when the route gives no `response_head_timeout_s`) |
| `IDLE_STREAM_TIMEOUT_MS` | 300000 |
| `HEADER_TIMEOUT_MS` | 30000 (time for a complete request head; also the HTTP/1.1 keep-alive idle time) |
| `TLS_HANDSHAKE_TIMEOUT_MS` | 10000 |
| `H2_MAX_STREAMS` | 100 concurrent streams per HTTP/2 connection |
| `UPSTREAM_CONNECT_TIMEOUT_MS` | 2000 |
| `UPSTREAM_IDLE_TIMEOUT_MS` | 30000 |
| `UPSTREAM_IDLE_PER_ADDRESS` | 32 idle connections kept per upstream |
| `WAKE_HOLD_MS` | 30000 |
| `RELEASE_HOLD_MS` | 30000 |
| `REFUSED_HOLD_MS` | 10000 (every upstream of a service refuses the connection, as while compose restarts it: the request waits for it, whatever its method, since nothing was sent; `0`: `502` at once) |
| `MAX_HELD` | 100 held requests per service |
| `WAKE_CACHE_MS` | 15000 (how long a wake is trusted while the routes still say `sleeping`) |
| `RETRY_AFTER_S` | 2 |
| `REPORT_INTERVAL_MS` | 10000 |
| `ROUTES_WAIT_S` | 55 (long-poll `wait`, at most 60) |
| `SHUTDOWN_GRACE_MS` | 10000 |
| `WORKER_THREADS` | number of CPUs |
| `LOG` / `LOG_FORMAT` | `info` / `json` (`text`) |

Subcommands: `oxarium-http-router serve` (default), `healthcheck` (used by
the image's `HEALTHCHECK`), `version`.

`GET /healthz` on the health listener answers `200` with
`{ status, version, routes_loaded, routes_generation, hosts, services,
certificates, connections, upstream_idle_connections }`, and `503` while
shutting down. A router without its first snapshot is healthy (the process
works) and says `routes_loaded: false`.

On SIGTERM the router stops accepting connections, finishes requests in
flight for the grace period (HTTP/2 connections get `GOAWAY`, HTTP/1.1
responses `Connection: close`), then exits.

## Behaviour

### Listeners and routing

* **`https`**: TLS 1.3 and 1.2 (rustls, ring), ALPN `h2` and `http/1.1`. SNI
  is required. The certificate is chosen by SNI: the certificate of the
  host entry, else an exact name of any certificate, else a wildcard one
  label up. No certificate: the handshake is refused. `Host` (or
  `:authority`) must equal the SNI name, else `421`. A name with a
  certificate but no host entry gets `404`.
* **`http`**: `GET /.well-known/acme-challenge/<token>` answers the
  `key_authorization` of the snapshot when token and hostname match;
  everything else is `308` to `https://<host><path>`.
* **`internal`**: plain HTTP/1.1. The source address selects the
  environment (`environments[].sources`); `Host` selects the service by its
  `internal_name` inside that environment only. A source in no environment
  gets `403`; a name that is not a service of the source's environment gets
  `404`, whether or not another environment has it.
* **Upstream**: HTTP/1.1 to `address:port` of a `running` upstream, round
  robin, keep-alive connections reused and closed after 30 s idle.
  `draining` upstreams get no new requests.
* `redirect_to` on a host answers `308` to the same path on that hostname.
* **Path routes** (`hosts[].paths`, iteration 5): a request whose path
  matches a `prefix` per segment (`/api` matches `/api` and `/api/x`, not
  `/apix`; case-sensitive, on the path as sent, without decoding) goes to
  that entry's service instead of the host's; the longest prefix wins. The
  path is passed through unchanged and `X-Forwarded-Prefix` is set to the
  prefix. Waking, holds, limits (`max_requests`, body size, head timeout),
  status (`releasing`, `suspended`) and report counters are those of the
  mounted service. A mount whose service is not in the snapshot answers
  `503 no_upstream`, never with the host's service. Prefixes are checked
  and sorted once per snapshot (leading `/`, no trailing `/`, no `.`/`..`
  segments, `//`, `*`, `?` or `#`, at most 64 bytes); an invalid or
  duplicate one is skipped and logged, the rest of the host still routes.
  A snapshot without the field (or with an empty list) behaves as before.
  `paths` apply to the `https` listener only; `<service>.internal` names a
  service directly.
* **Platform services** (`services[].platform`, iteration 5): `"auth"` is
  the auth runtime behind the sign-in hosts (`<slug>.<AUTH_DOMAIN>`). Such
  a service needs no `environment_id`, is never woken (its `wake_url`s are
  ignored, so only `running` upstreams are used), gets no `internal_name`,
  cannot be the target of a path route, and is left out of the reports
  (its counters are reset each interval). Its own limits apply when the
  snapshot gives them. An unknown `platform` value skips the service.

### Headers

* Set by the router, replacing the client's: `X-Forwarded-For` (the peer
  address), `X-Forwarded-Proto` (`https`, or `http` on the internal
  listener), `X-Forwarded-Host`, `X-Request-Id` (32 hex digits, also on the
  router's own error pages).
* When the peer is a trusted proxy (the snapshot's `trusted_proxies` or
  `TRUSTED_PROXIES`): `X-Forwarded-For` is the proxy's value (or
  `CF-Connecting-IP` when it sent none) followed by the peer, and
  `CF-Connecting-IP` passes. From anyone else `CF-Connecting-IP`,
  `Forwarded` and `X-Real-IP` are removed.
* Hop-by-hop headers are removed in both directions (`Connection` and what
  it names, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`, `Transfer-Encoding`,
  `Upgrade`), except for a WebSocket upgrade.
* `Upgrade: websocket` (HTTP/1.1) is passed through and the connection
  becomes a byte tunnel. Other upgrade protocols are not passed.
* `Expect: 100-continue` is answered by the router; trailers are dropped.
* `X-Forwarded-Prefix` is the router's own: set to the matched prefix of a
  path route, removed from every other request (also from trusted
  proxies), so an app can trust it.
* **`Set-Cookie` for the apps domain** (`compute.md`, "`APPS_DOMAIN` is a
  public suffix"): on a host that is the snapshot's `apps_domain` or under
  it, an upstream `Set-Cookie` whose `Domain` attribute (the last one, as
  browsers read it) equals `apps_domain` is dropped: case-insensitive, a
  leading dot ignored. Cookies without `Domain`, for the app's own host or
  for any other domain pass. Custom domains are not touched. The check runs
  only when the response has a `Set-Cookie`; whether a host is under the
  apps domain is computed once per snapshot. Drops are counted per service
  in the report as `cookies_dropped` (sent only when non-zero) and logged at
  `debug` with the service id, never the cookie.

### Limits

| Limit | Value | Answer |
| --- | --- | --- |
| Request head | 32 KiB, 128 header lines | `431` |
| Request body | `limits.max_body_bytes`, default 100 MiB | `413` |
| Upstream response head | `limits.response_head_timeout_s`, default 60 s, counted from the end of the request body | `504` |
| Idle stream | 300 s without a byte in either direction | closed |
| Request head time | 30 s for a complete head | closed (`408` when hyper can still write) |
| TLS handshake | 10 s | closed |
| Client connections | 20 000 per router | closed at accept |
| Concurrent requests per service | `limits.max_requests` (none when absent) | `503 too_many_requests` |
| Held requests per service | 100 | `503 too_many_requests` |

Bodies are streamed in both directions with back-pressure; the router never
holds more than its socket and frame buffers.

### Failures

| Situation | What the router does |
| --- | --- |
| No `running` upstream, a `sleeping` one exists | One `POST <wake_url>` per instance (concurrent requests share it), requests held up to 10 s, then `503 waking_timeout` with `Retry-After: 2` |
| A `running` upstream with a `wake_url` refuses the connection | It may have gone to sleep since the snapshot: woken the same way |
| `releasing` and no `running` upstream | Held up to 30 s for a snapshot with one, then `503 no_upstream` |
| Upstream refuses, resets or answers garbage before a response byte | `GET`/`HEAD` without a body: one retry, on another replica when there is one. Otherwise `502 upstream_failed` |
| No response head in time | `504 upstream_timeout` (not retried) |
| Host without a deployed service, or service without instances | `503 no_upstream` |
| `suspended` | `503 suspended` |

Error pages are small static HTML with no user data. Answers hyper gives
before a request reaches the router's code (unparseable heads, a head over
the read buffer) are bare `400`/`431` without the header. `X-Oxarium-Error`
carries the reason: `waking_timeout`, `no_upstream`, `upstream_failed`,
`too_many_requests` (contract) and `bad_request` (400), `unknown_source`
(403), `unknown_host` (404), `body_too_large` (413), `misdirected_request`
(421), `head_too_large` (431), `suspended` (503), `upstream_timeout` (504).

### Control plane

* Routes: `GET /agent/v1/http-router/routes?since=<generation>&wait=55`,
  mTLS with the service certificate, TLS 1.3. `200` is a full snapshot,
  `204` means no change. Failures back off from 1 s to 60 s with jitter;
  the last snapshot keeps being served. A router that starts during an
  outage refuses TLS handshakes (it has no certificate) until its first
  snapshot.
* An entry of a snapshot that fails validation (a certificate whose key
  does not match, an unknown service status, a bad address) is skipped and
  logged by its id; the rest of the snapshot is used.
* Report: `POST /agent/v1/http-router/report` every 10 s with the counters
  since the last accepted report; services without traffic are left out. A
  report that fails (`503 overloaded` included) is added to the next one,
  analytics events too. A report over 4 MiB goes out as several.

### Analytics (iteration 7)

For a service whose snapshot entry has `analytics`, the router answers
`GET /_oxarium/a.js` (the sdk's script, `assets/a.js`, pinned in
`assets/a.js.pin`; `scripts/sync-analytics-script.sh` refreshes it) and
`POST /_oxarium/e` on its hostnames; the app never sees these requests and
they are not counted as its requests. An event (≤ 4 KiB, else `400`) is
answered `202` and dropped when the `User-Agent` is empty or on the bot list,
the `Origin` is not the request's host, the address sent more than 60 this
minute, it is malformed, or its path is excluded. Kept events get the visitor
hash (`contract/insights.md`) and their arrival time and wait in the service's
buffer: at most 2 000 per report, beyond that every n-th with a weight. Other
paths pay one prefix check.

With analytics v2 (`services[].analytics.v2: true`), events also carry the
request's host, its `User-Agent` (≤ 256 bytes), the truncated client address
(`net`: /24 for IPv4, /48 for IPv6) and the script's v2 fields: `title`,
`screen`, `language`, `utm_term`, `utm_content`, `props` (≤ 30, ≤ 1 KiB),
the `engagement` and `vitals` numbers, and `identity` (the app's access token
from `oxarium.identify`, which only the control plane checks). Values out of
bounds are left out; the event stays.

## What the backend must match

* **Workload**: system workload `http-router`, `network: host`, identity
  `http-router` (service certificate SAN URI
  `urn:oxarium:service:http-router:<instance_id>`), pool `edge`. The agent's
  standard variables above are all the configuration it needs.
  `TRUSTED_PROXIES` may be passed in the workload's environment or in the
  snapshot (`trusted_proxies`); both are used.
* **Ports**: `443` and `80` on the advertise address, `80` on the overlay
  address, `9480` on loopback. Advertise and overlay address must differ
  (both carry port 80).
* **Endpoints**: `/agent/v1/http-router/routes` (long-poll: `200` snapshot
  when `generation > since`, `204` after `wait`) and
  `/agent/v1/http-router/report` (`204`), accepting only `http-router`
  service certificates.
* **Snapshot**: the shape of `fleet-protocol.md`. Every host of a service
  needs `certificate_id` (or a certificate with that name); `internal_name`
  must be unique inside an environment; `upstreams[].address` must be an IP
  address; `wake_url` must be `https://<ip>:<port>/…` and the agent there
  must present the node certificate `urn:oxarium:node:<node_id>` of the
  upstream's `node_id`. `chain_pem` holds the leaf first, then the
  intermediates; `key_pem` a PKCS#8, PKCS#1 or SEC1 key.
* **`generation`** must grow with every change, including a certificate
  renewal and a new or withdrawn ACME challenge.
* **Health check** of the workload: `GET http://127.0.0.1:9480/healthz`, or
  `oxarium-http-router healthcheck`.

### What the node agent must provide

* **Binding 80 and 443 as a non-root user.** The image runs as uid 65532.
  The agent currently puts capabilities in the bounding, effective and
  permitted sets only, which a non-root process loses at `execve`. For this
  workload it must either add `CAP_NET_BIND_SERVICE` to the inheritable and
  ambient sets, or set `net.ipv4.ip_unprivileged_port_start=0` (not
  possible in the host network namespace without changing the host), or
  run the workload as uid 0 with only `CAP_NET_BIND_SERVICE`.
* The wake API accepting `http-router` certificates for `container`
  instances, and `ingress_from` rules that let the router's overlay address
  reach app instances.
* The hosts file of app instances pointing `<service>.internal` at an HTTP
  router's overlay address.

## Deviations and choices

Where the contract is silent or cannot be met literally:

* **Iteration 5.** `cookies_dropped` in the report is an extra field
  (omitted when zero; the backend ignores unknown fields). A
  `Set-Cookie` for a parent of the apps domain (`Domain=example.com` under
  `apps.example.com`) is not dropped: the contract names the apps domain
  itself. A client's `X-Forwarded-Prefix` is removed on every request,
  also on hosts without path routes. Platform services may not be mounted
  under a path. Compatibility: a router older than iteration 5 ignores
  `paths` and serves everything from the host's service (the contract's
  rule), and skips a platform service without `environment_id` (so the
  sign-in hosts answer `503` there until the routers are upgraded).

* **Public address**: `<public>` of the contract is taken to be
  `OXARIUM_ADVERTISE_ADDRESS`. Where that address is not on an interface
  of the node (NAT, cloud 1:1 addresses) the backend must set
  `OXARIUM_HTTP_ROUTER_HTTPS_LISTEN` and `OXARIUM_HTTP_ROUTER_HTTP_LISTEN`
  to the interface address. `0.0.0.0:80` cannot be used for `http`, because
  `internal` listens on port 80 of the overlay address.
* **`Host` and SNI differ**: `421 Misdirected Request`. The contract says
  only that they must match.
* **`Content-Length` together with `Transfer-Encoding`**: hyper follows
  RFC 9112 §6.3: `Transfer-Encoding` wins, `Content-Length` is dropped
  before forwarding, and the client connection is closed after the
  response. The router does not answer `400`, but the request cannot be
  smuggled: the upstream receives one framing, and nothing after the
  message is read. All other ambiguous framing (several different lengths,
  any `Transfer-Encoding` other than a single `chunked`, several `Host`
  headers, a request target for another host, whitespace before a header
  colon, folded headers) is refused with `400`.
* **Request head limit**: the exact 32 KiB check happens after parsing;
  hyper's read buffer (also 32 KiB) can take up to twice that before the
  parse completes. Memory per connection stays bounded either way.
* **Slow request heads and idle keep-alive** share one timeout (30 s): a
  complete head must arrive within it, and an idle HTTP/1.1 connection is
  closed after it. HTTP/2 connections are closed after 300 s without a byte.
* **Retry**: only `GET`/`HEAD` without a body. With a single replica the
  retry goes to the same replica on a new connection. A request that could
  not be written at all because a pooled connection had just been closed by
  the upstream is sent again on a new connection whatever its method
  (nothing reached the app).
* **Wake cache**: the address of a successful wake is trusted for 15 s
  while the routes still say `sleeping`, so the requests that follow do not
  ask the agent again.
* **Wake latency** in reports is request received → response head of the
  upstream, for the request that started a wake the agent answered with
  `woke: true`.
* **Report counters**: `101` counts as `status_2xx`. `bytes_in`/`bytes_out`
  are HTTP bytes (heads approximated, bodies and tunnelled bytes exact),
  without TLS overhead. Latency is request received → response head and
  includes time held. Requests refused before a service is known (unknown
  host, `421`, `400`) belong to no service and are not reported.
* **WebSocket over HTTP/2** (RFC 8441 extended CONNECT) is not offered;
  browsers use HTTP/1.1 for WebSocket when the server does not advertise
  it. A tunnel ends 2 s after either side closes.
* **`node suspect`** is not visible in the snapshot. The router holds when
  the service's status is `releasing`; the control plane is expected to set
  that (or drop the upstreams) for a suspect node.
* **Trusted proxies** come from both the environment and the snapshot.

## Development

```
scripts/check.sh    # fmt, clippy -D warnings, tests, cargo audit, cargo deny
scripts/bench.sh    # static binary from Docker, idle RSS and added latency
```

* `cargo test --lib`: unit tests (configuration, snapshot parsing, header
  rules, upstream choice, histograms, timers).
* `cargo test --test integration`: the router in-process against the test
  kit, on random loopback ports; no containers, no fixed ports. Test
  certificates are generated at run time (`rcgen`); nothing secret is in
  the repository.
* `testkit/`: test PKI, fake control plane (routes long-poll and reports
  over mTLS), fake agent wake API, upstream servers (echo, streaming,
  WebSocket, resetting), HTTP/1.1 and HTTP/2 clients, and the `loadtest`
  binary.

## Measurements

Measured on 2026-12-12 with the `loadtest` binary of the test kit (what
`scripts/bench.sh` runs) against the static musl binary built by the
`Dockerfile` (3.98 MB; image 5.9 MB). Host: x86_64, 4 CPUs, 12 GiB, shared
with other builds during the runs (load average 6 to 13, swapping), so the
latencies include scheduling delay and vary from run to run. Ranges are over
three runs with one connection and three with eight.

**Idle memory.** Routes, the wildcard certificate and all listeners loaded,
no client, 12 s after start:

| | RSS |
| --- | --- |
| Before the first snapshot | 2.9 MiB |
| Idle, 1 host | 4.3 to 4.5 MiB |
| Idle, 2001 hosts and services (one sleeping instance each, 667 environments) | 9.7 MiB |
| After 80 000 requests on 8 connections | 5.8 to 6.1 MiB |

The target is 15 MiB. By the second and third row a service with its host,
instance and environment entries costs about 2.7 KiB, so the target holds
up to roughly 4 000 services per router. mimalloc is built with `no_thp`:
with transparent huge pages the same idle router measured 13.5 MiB, 8 MiB
of it four 2 MiB huge pages behind a few hundred KiB of heap.

**Iteration 5 (2026-12-13).** Not the Docker/musl binary above: one
`cargo build --release` on the host (glibc, mimalloc as shipped), measured
under a 0.9-CPU session cap on the shared host (load average 4.6 to 5.4),
two runs. `loadtest --extra-hosts 2000 --connections 1 --requests 5000`:
2001 hosts and services, every fourth host with a path route (500 path
routes), plus the bench host's `/api` mount.

| | Run 1 | Run 2 |
| --- | --- | --- |
| Idle RSS (peak) | 10.97 MiB (12.25) | 10.95 MiB (12.25) |
| `https` HTTP/1.1, host route: p50 / p99 | 177 / 586 µs | 177 / 611 µs |
| `https` HTTP/1.1, path route: p50 / p99 | 212 / 962 µs | 164 / 730 µs |
| direct to the upstream: p50 / p99 | 50 / 82 µs | 49 / 74 µs |

The path route's cost is one prefix comparison per route of the host and a
reference-counted header clone; the difference between the two rows is
within the run-to-run spread on this host (−13 to +35 µs at p50). The idle
RSS is about 1.25 MiB above the 9.7 MiB of the table above, but the two
builds differ (glibc host build here, static musl there) and no baseline of
the previous version was built under the same conditions, so how much of it
the 500 path routes cost is not separated.

**Added latency.** Closed-loop keep-alive clients, `GET` with a 1 KiB
response, 20 000 requests per run after 2 000 warm-up. "Added" is the
median through the router minus the median directly to the upstream on
loopback.

| Path | Added p50, 1 connection | Added p50, 8 connections |
| --- | --- | --- |
| direct (the baseline itself) | 35 to 56 µs | 233 to 423 µs |
| `internal` listener (plain HTTP/1.1) | 85 to 145 µs | 518 to 1 070 µs |
| `https` listener, HTTP/1.1 | 96 to 162 µs | 442 to 1 332 µs |
| `https` listener, HTTP/2 | 171 to 334 µs | 146 to 1 809 µs |

The low end of each one-connection range is the run with the least load on
the host (load average 6.4). With 8 connections the client, the upstream
and the router compete for 4 CPUs that were already oversubscribed: the
direct median itself is several times its one-connection value, and the
numbers say more about the host than about the router. Throughput in those
runs was 1 900 to 9 900 requests/s through the router against 10 200 to
26 500 direct.

Not measured here: wake latency with real app templates (the contract's
p95 ≤ 3 s target needs a compute node; the router's part is the hold, which
the integration tests cover with a fake agent), behaviour at 20 000 client
connections, and latency on an idle host.

## Security notes

* `unsafe` is forbidden in the crate (`#![forbid(unsafe_code)]` through the
  workspace lints).
* Private keys of app certificates exist only in memory: the snapshot body
  is wiped after parsing, the PEM strings are zeroized, nothing is written
  to disk, and no log line carries snapshot content (parse errors report a
  position, validation errors an id). The integration tests capture every
  log line at `TRACE` and search it for the test keys.
* The control plane and the agents are verified against the fleet CA of
  the identity directory (TLS 1.3); a wake call additionally requires the
  node certificate of the route's `node_id`.
* Request smuggling: see "Deviations and choices". Hop-by-hop headers are
  not forwarded; the upstream request is always re-framed by the router.
* Client-supplied forwarding headers are replaced unless the peer is a
  trusted proxy.
* Slowloris and resource limits: head timeout, handshake timeout, head
  size, header count, HTTP/2 stream and header-list limits, connection
  cap, per-service request and hold caps, idle timeouts on every stream.
* The image is `scratch` with one static binary, running as uid 65532.
