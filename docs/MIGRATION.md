# Migrating an OpenVPN Go embedding

This guide covers the unreleased SDK changes. Keep the previous binary,
module revision, profile and host configuration together for rollback.
Pin the revision under evaluation and build your consumer with Go 1.26.11.
Use keyed Go struct literals so new optional fields can take their defaults.

## Existing clients

Keep `client.New`, `Connect`, `Run` and `Close` for an existing packet
device with fixed host settings. The caller still owns the device.
There is no required server import or change to the module path.
Reparse profiles with the same authorized root and review diagnostics.
Test against the actual peer before replacing a running instance.

| Feature | Check on upgrade |
|---|---|
| Exporter negotiation | Keep `DataCiphers` empty to retain the default offer. AES-192-GCM needs explicit selection. Classic KM2 and its optional fallback require [explicit peer policy](PROFILE.md#classic-key-method-2-imports). |
| Imported profiles | Check [TLS restrictions](PROFILE.md#tls-restrictions), [authentication callbacks](CONNECTION_POLICIES.md#interactive-authentication-and-federation) and [pull filters](TUNNEL.md#ordered-pull-filters). Only enable fragmentation or uncompressed framing for matching peers. |
| Host routes or DNS | Check canonical routes, exclusions, redirect flags and DNS restrictions for each generation. Reject settings your adapter cannot enforce. Use [transactional setup](TUNNEL.md#transactional-reconnect) before forwarding. |
| Session lifetime or inactivity limits | Handle `client.CodeSessionExpired` as terminal. Authenticated peer limits can shorten a connection. Rekey preserves the current timers. [Expiry rules](CONNECTION_POLICIES.md#session-expiry) |
| Replay or rekey tuning | Zero-valued `ReplayPolicy` keeps the existing UDP window. `RekeyBytes` and `RekeyPackets` can request earlier rekeys. Hard key limits still apply. [Policy](SECURITY_MODEL.md#bounds-and-cryptographic-policy) |

For [live route and DNS updates](TUNNEL.md#live-route-and-dns-updates),
first move setup into a non-nil `Client.RunConfigured` callback. Then enable
`Config.PushUpdate` before `client.New` for modern exporter peers. Use
`TunnelGeneration.Number` for host resources and `Connection` for connection
reports. Return a rollback even after partial setup. On
`client.ErrTunnelCleanup`, reconcile host state before creating a new client.
The [quickstart](../examples/quickstart/main.go) observes these transitions
with a discard device.

## Native server evaluation

Existing [3x-ui/Xray outbounds](INTEGRATIONS.md#3x-ui-integration-paths)
can remain unchanged. Start an experimental inbound separately using the
[isolated Linux example](../examples/server/README.md). When upgrading
from the single-session prototype, make these changes.

1. Run `Server.Start` once per instance and retain its result. Admission
   persists across disconnects. Set session and pending limits and size the
   address pool accordingly. A fixed `ClientIP` or `ClientIPv6` leaves a
   single usable slot for that family.
2. Keep certificate-only authentication and duplicate rejection unless
   explicitly changing policy. Register account and final accounting
   callbacks before construction. Follow the [panel contract](INTEGRATIONS.md#callback-lifecycle-and-3x-ui-embedding-contract)
   for revocation, stable IDs and idempotent traffic totals.
3. Test reconnect, rekey, policy denial, traffic counters and clean shutdown.
   For replacement or rollback, cancel the old instance, wait for `Start`,
   reconcile final snapshots and close its device. Remove only its host
   resources before restarting with a new instance ID.

Check the [compatibility matrix](COMPATIBILITY_MATRIX.md),
[CLI and installation guides](INSTALL.md) and
[release gates](RELEASE.md) before rollout.

## Standalone CLI adoption

Existing SDK embedders and `ovpn-inspect`/`ovpn-xray` callers do not need to
migrate; all existing packages, flags and module paths remain unchanged.
Operators deploying standalone tunnels without writing Go code can adopt
`cmd/openvpn-go` (`openvpn-go` / `openvpn-go.exe`) following
[docs/INSTALL.md](INSTALL.md) and [docs/QUICKSTART.md](QUICKSTART.md).
Profile callers migrating away from deprecated vendor-specific
`profile.Options` fields should consult the capability replacement table in
[docs/PROFILE.md](PROFILE.md#import-capabilities).
