# Changelog

## Unreleased

- Experimental multi-client TCP and UDP server with bounded admission,
  address pools, account policy, session accounting, opt-in UDP float and
  a [Linux TUN example](examples/server/README.md).
- Opt-in AES-192-GCM, configurable UDP replay windows and byte or packet
  rekey triggers on both roles.
- Client support for explicit classic KM2, interactive authentication,
  additional TLS restrictions, ordered pull filters, opt-in live route and
  DNS updates, session expiry, MSS clamping, UDP fragmentation and
  uncompressed framing. [Migration guide](docs/MIGRATION.md)
- Explicit password-only client authentication with verified server trust.
- Redacted, line-numbered profile capability reports.
- Authenticated address, route, gateway, MTU and DNS snapshots with push policy.
- Transactional tunnel setup on reconnect and generation-bound Xray DNS sockets.
  [Tunnel and DNS contracts](docs/TUNNEL.md)
- Consistent Key Method 2 advertised `tun-mtu` and effective inner packet
  ceiling across UDP, TCP, DATA_V1/DATA_V2, IPv6, fragmentation, rekey and
  reconnect, with live OpenVPN 2.6.23 and 2.7.9 boundary qualification.
- Native and external load-harness warmup rejection on both pending-cap hits
  and failed tunnels (including counter resets and fatal I/O errors) while
  preserving measured failed-row diagnostic serialization.
- Deterministic multi-loss UDP soft-reset reliability regression coverage and
  recorded pre-beta No-Go/deferred decisions keeping the pure-Go userspace
  transport and data plane as the sole shipped `v0.1.0-beta` backend.
- Reduced steady-state data-path allocations and UDP dispatcher lock contention
  via reusable serialized write deadlines, cached transport cancellation
  watchers, native `AddrPort` UDP dispatch with lock-free outbound endpoint
  snapshots, and restored `BenchmarkReconnect` within its allocation budget.

## v0.1.0-beta

- Embeddable OpenVPN TLS client with UDP and framed TCP transport, verified
  certificates, optional username/password, tls-auth, tls-crypt and tls-crypt-v2.
- AEAD-only DATA_V2 with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305,
  replay protection, keepalives and rekey.
- OVPN profile parsing with inline or confined external material, ordered
  connection profiles, TLS identity policies and redacted diagnostics.
- Configurable failover and reconnect, cancellation, custom dialers and
  bounded redacted telemetry.
- Linux Xray egress adapter for a preconfigured host TUN and the stock
  Xray `freedom` outbound. The adapter keeps assigned tunnel addresses
  pinned through reconnect.
- Verified OpenVPN reference peers are Community 2.6.22 and 2.6.23.
  The Xray integration target is 26.10.21. The beta scope is TLS-mode IP
  traffic. See the compatibility matrix and integration guide for bounds.

[Compatibility matrix](docs/COMPATIBILITY_MATRIX.md) · [Xray integration](integrations/xray/README.md) · [Release policy](docs/RELEASE.md)
