# rubydns

A Rust DNS server, support multi backend

## Features

### Bind

- [x] bind UDP
- [ ] bind TCP
- [X] bind DoH
- [X] bind DoT
- [X] bind QUIC
- [X] bind DoH3

### Backend

- [x] UDP backend
- [X] DoH backend
- [X] DoT backend
- [X] QUIC backend
- [X] DoH3 backend

### Others

- [x] Cache
- [X] Route based backend choice
  - [x] dnsmasq rule support
  - [x] normal domain list support

## Tuning for personal use vs. high QPS

The cache is shared by all worker threads, while each worker owns its own
TLS connection pool (compio streams are thread-local).  Useful knobs:

- `workers`: `auto` for a server; `1` or `2` is usually enough for a personal
  or home-network instance.
- `cache.capacity`: total number of responses kept by the process (default
  `8192`).  The cache is shared, so this no longer multiplies by the worker
  count.
- `idle_timeout` (TLS backend): a pooled connection idle for longer than this
  is dropped instead of being reused.  Keep it below the upstream server's
  idle timeout.  A smaller value (for example `5s`) is friendlier to
  low-QPS/personal use because it avoids handing out connections that the
  upstream has already closed; high QPS traffic keeps reusing connections
  well before the timeout.
- `request_timeout` / `connect_timeout`: bound one query and one
  TCP+TLS handshake, so a half-open connection cannot hang a request forever.
- `max_connections`: upper bound on concurrent pooled connections per worker.

NXDOMAIN and NODATA responses are cached using the SOA minimum TTL
(RFC 2308), so negative answers and AAAA lookups of IPv4-only names do not
hit the upstream on every query.
