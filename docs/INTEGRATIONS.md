# Optional connection and host integrations

## 3x-ui integration paths

| Direction | What the panel runs | Lifecycle and traffic |
|---|---|---|
| Outbound to a remote OpenVPN server | [Linux Xray adapter](../integrations/xray/README.md) with the stock `freedom` outbound bound to a provisioned TUN | The host pins expected addresses and routes selected flows. Verify interface binding, DNS and fail-closed routing through reconnect. |
| Inbound from OpenVPN clients | A Go host embedding the experimental [native server](#embedding-the-native-openvpn-server-in-a-management-panel) per listener or socket | The host owns the packet device and account callbacks. The panel persists cumulative traffic by instance and local session ID. |

An existing outbound can stay in place while evaluating an inbound on
separate host resources. The [server example](../examples/server/README.md)
demonstrates certificate-only admission. It supplies no account store.
The [callback contract](#callback-lifecycle-and-3x-ui-embedding-contract)
describes the additional work for panel-managed users.

## TCP proxies

Set `client.Config.Dialer` from `integrations/proxy.HTTPConnect` or
`integrations/proxy.SOCKS5`. Both reuse the normal OpenVPN stream
framing and retain the original server verification policy, including
pins and CRLs. The proxy address, optional TLS roots, and credentials
come from the application. The proxy credentials are independent from
VPN credentials. By default the proxy connection and negotiation share
a ten-second deadline within the client's socket budget.

HTTP uses CONNECT with an optional Basic proxy credential. SOCKS5
uses CONNECT with either the no-authentication method or RFC 1929
username/password. Credentials require verified TLS to the proxy.
`tcp` may delegate destination DNS to the proxy. For `tcp4` or `tcp6`,
specify a literal or configure a family-aware `client.Resolver` to
provide a matching address. A locally rejected target reports `CodeConfig`
and is skipped for the rest of the current retry sequence. Eligible
alternates still share the configured attempt budget. UDP ASSOCIATE, HTTP
authentication negotiation and proxy directives in untrusted profiles are disabled.
For imported profiles using delegated TCP DNS, set `resolv-retry 0`
and leave the explicit resolver unset.
Rejected replies, malformed responses, and TLS failures produce
redacted proxy errors. [HTTP CONNECT](https://www.rfc-editor.org/rfc/rfc9110.html#name-connect) · [SOCKS5](https://www.rfc-editor.org/rfc/rfc1928) · [SOCKS5 authentication](https://www.rfc-editor.org/rfc/rfc1929)

An HTTP 407 or SOCKS5 username/password rejection stops the client retry
sequence with `CodeAuthentication`. Direct dialer callers can check
`transport.ErrProxyAuthentication` or the general `proxy.ErrProxy` with
`errors.Is`. Network failures remain eligible for retry under the client policy.

## Session leases and reports

`integrations/sessions.Manager` reserves a unique caller-supplied ID,
one worker, and a configured packet-budget share for each active client.
Admission is immediate with no waiting queue. The aggregate packet
budget is the sum of configured frame ceilings. The core separately
bounds forwarding buffers, protocol queues and dial candidates. Each
lease opens its own packet device and generation callback through a
`DeviceFactory`. The factory must provide independently owned
network state and honor cancellation. The manager closes the device
on partial failures and returns the quota after connecting, forwarding,
and teardown have finished. `Stop` requests cancellation and `Wait`
joins cleanup. Session identifiers are operator labels and must be
chosen without credentials or host names.

Use `lease.WaitReady(ctx)` after admission to wait for an authenticated
generation whose tunnel setup succeeded. A lease without a configurator
becomes ready when the client enters forwarding. A disconnect invalidates
readiness. During automatic recovery a new wait follows the next generation.
This is a snapshot and the connection can drop immediately afterward.
Canceling a wait affects only that caller. If startup fails or the lease
ends, waiters receive a redacted `*client.Error` after cleanup. Use
`lease.Wait(ctx)` for the complete status.

For a network change, call `manager.Restart(ctx, lease, config, open)`
on the current lease. Supply configuration and a factory again so the
manager need not retain credentials for a future restart. Exactly one
restart can claim the handle. A stale or stopping lease returns
`sessions.ErrInactive`. A pre-canceled context leaves the lease alone.
Once accepted, restart stops the old lease permanently. If the context
expires during cleanup the manager finishes teardown without starting a
replacement. The old handle remains usable for `Wait` and `Status`.

After clean cancellation or a recoverable transport outcome, restart
requests fresh admission with the same ID and adapter reservation.
Terminal outcomes and cleanup failures block readmission. Admission
can fail if another caller claimed the ID or quota, validation fails or
the manager closed. On success, the restart context owns the new lease.
Call `WaitReady` on the returned handle. Keep blocking waits and restart
outside device, configuration and rollback callbacks.

The native bridge already joins the old lease on network change. It
shares the same readmission policy and stops on revocation. The current
adapters have no use for retaining a suspended session or resuming its
keys, so the API omits `Suspend` and `Resume`. For a longer pause, use
`Stop`, join cleanup with `Wait` and request a fresh lease when appropriate.

`sessions.New` retains the 64-lease limit. Use `sessions.NewWithResources`
to configure a higher limit with an explicit aggregate packet-buffer
estimate and optional file-descriptor budget. Each reservation includes
both receive queues, working packet buffers, UDP scratch, and fragment
reassembly when enabled. `StartWithResources` adds caller-declared
adapter costs. `Usage` includes establishing and closing leases.
The estimate excludes TLS state, goroutine stacks, kernel socket memory
and transient allocations. Size the host from measured process and
kernel resource use.

A completed lease keeps its original outcome in `Status.Code` and
reports independent device and client teardown failures in
`Status.Cleanup`. The manager releases its reservation and permits
identifier reuse after both close calls return. After a cleanup flag,
the caller must account for resources the device or transport may
still hold before reusing its external allocation.

To bound simultaneous initial attempts, reconnects and TLS rekeys, share
a `client.HandshakeLimiter` through `client.Config`. Each shared limiter
has an independent in-flight limit and FIFO wait queue. Full queues
return `CodeCapacity` from an explicit initial `Connect`. During
automatic recovery, the client counts each admission rejection against
the retry budget, applies the configured jittered backoff, and retries
the same endpoint. Reconnects stay disabled when `DisableReconnect`
is set. Cancellation releases the slot or removes the entry.
Waiting initial attempts use the configured dial timeout, and
rekeys use the existing handshake timeout. Set the queue to cover the
rekeys and recovery burst the deployment can admit. Healthy packet
forwarding uses no admission slot between handshakes.
[Load and reconnect tests](NATIVE_LOAD.md)

`Client.AttemptReports(afterSequence)` returns up to 64 recent completed
attempts with outcome stage, redacted code, timing, endpoint number,
retry reason and connection generation. Under the default dialer,
OS-managed DNS is part of the dial stage. Explicit resolver failures
report the resolve stage. A resolver timeout or expired explicit DNS
budget reports `CodeTimeout`. A lookup with an ordinary failure or
without an eligible address reports `CodeNetwork`.
Failed teardown of an unpublished socket or session sets
`AttemptReport.CleanupFailed`, preserves the primary error and
prevents the same client from dialing again. An already-closed result
is benign.
`Client.GenerationReports(afterGeneration)`
returns up to 64 finished connection generations and the current
snapshot. Counters count successfully forwarded plaintext packets and
bytes. Rekey retains the generation ID. Both histories are safe to
serialize without including endpoint configuration or peer messages.

## Linux network leases

`integrations/hostnet.Controller.Configure` implements
`client.TunnelConfigurer`. Scope each controller to a dedicated,
pre-provisioned interface, a dedicated routing table, and a private
journal directory. Reserve one journal per scope. The trusted policy
allowlists assigned addresses, on-link destination prefixes, resolver
addresses and split DNS domains. Plan fields cannot select the device,
table or binaries. The Linux backend only uses fixed iproute2 commands
for addresses and scoped routes and an optional systemd-resolved
per-link configuration for DNS. Policies and privileged provisioning
belong to the embedding application.

For a service deployment, the VPN worker runs unprivileged with a
pre-opened packet device. Place the controller/backend in a separate
local service with `CAP_NET_ADMIN` in the target network namespace.
Provision routes into that service's table through a host policy rule
owned by the operator. Allow only the needed resolved per-link
authorization if DNS is enabled. Keep a dedicated interface and table
free of resources owned by other processes. A future IPC wrapper
should authenticate the local caller, bind credentials to one
preassigned scope, and expose lease setup and release only. The
repository provides the typed controller and Linux reference backend
for local embedding.

The file journal locks its private directory, syncs intent before any
mutation, and deletes the record after all cleanup succeeds. Run
`Recover` before accepting a lease. It validates journal scope and
policy and removes any owned resources left by a killed process,
including partially applied leases. Rollback uses a separate five-second
cleanup context. A failed cleanup retains the journal and blocks the
next setup. Keep the recovery policy stable until its pending lease has
been removed. The caller closes the journal after stopping its controller.
Linux address and route cleanup has an isolated namespace test. DNS
transaction ordering and failed cleanup are exercised with a simulated
backend. The systemd-resolved backend requires a host running resolved
with per-link permission. [systemd-resolved D-Bus API](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html) · [OpenVPN 3 Linux separation](https://github.com/OpenVPN/openvpn3-linux)

## Native VPN integration evaluation

The supported boundary is `tunnel.PacketConn` for whole IP packets,
`client.TunnelConfigurer` for each authenticated generation, and
`integrations/platform.Run` for native network changes and revocation.
The bridge tears down and joins the previous lease before reopening the
device and transport. Each platform wrapper should use its own signing,
packaging, permission declaration and packet I/O shim.

| Target | Native entry point | Evidence and next qualification |
|---|---|---|
| Linux | TUN, optionally managed by the network lease controller | Packet I/O and routed traffic tested in Linux namespaces. Run a host-specific check for resolved and routing policy integration. |
| Android | `VpnService.Builder`, `ParcelFileDescriptor`, `protect()`, and `ConnectivityManager` network callbacks | Design only. Obtain VPN consent, protect the outer socket before connect, and verify revocation and Wi-Fi/cellular transitions on an authorized device. [Android VPN API](https://developer.android.com/reference/android/net/VpnService) |
| iOS, iPadOS, macOS | Network Extension `NEPacketTunnelProvider`, packet flow, tunnel network settings | Design only. Test a signed extension with the required Network Extension entitlement, cancellation on stop, and transitions between host networks. [Apple Packet Tunnel Provider](https://developer.apple.com/documentation/NetworkExtension/packet-tunnel-provider) |
| Windows | Layer-3 Wintun `0.14.1` adapter (`integrations/tun`) + transactional `netsh`/NRPT backend (`integrations/hostnet`) + native SCM (`cmd/openvpn-go`) | Native Go implementation compiled and unit/mock tested on Windows 11 (`amd64`) with pinned SHA-256 and `WinVerifyTrust` verification (`CGO_ENABLED=0`, zero new Go dependencies). Privileged Administrator live Wintun driver traffic and Windows SCM start/stop qualification remain open pending an authorized elevated Windows test host. For UWP/store plug-ins (`Windows.Networking.Vpn.VpnChannel`), status remains design-only. |

The portable bridge is tested with synthetic devices and network-change
notifications. A native prototype should use isolated credentials and
measure socket exclusion from the tunnel, authenticated traffic before
and after a network change, removal of generation settings after
cancellation, and bounded shutdown during an OS-initiated revoke.

## Embedding the native OpenVPN server in a management panel

The native `server` package is an embeddable engine, not a panel backend.
An application such as 3x-ui owns accounts, database persistence, traffic
aggregation, policy changes and host networking. The SDK owns only one
validated server instance and its bounded session registry; the packet device
remains application-owned and is borrowed only for the duration of
`Server.Start`.

| Component | Owner | Contract boundary |
|---|---|---|
| TCP listener or UDP socket; server engine | Embedding application constructs and transfers it to `server.NewTCP`/`NewUDP` | Constructor ownership begins only on success; `Start` borrows the packet device and never closes it. |
| Linux TUN interface and packet adapter | Embedding application owns and closes it, optionally after `integrations/tun.Open` | Fresh exclusive nonpersistent interface only; bounded whole-packet I/O and race-safe `Close`; no address, route, DNS, NAT or firewall changes. |
| Addresses, MTU/link state, routes, DNS, forwarding/NAT/firewall, privilege provisioning | Embedding application / platform operator, preferably per-instance isolated network namespace | `PUSH_REPLY` route/DNS data is client metadata, not host configuration; the SDK never runs commands or edits global networking. |
| Accounts, credentials, quota/expiry/revocation, persistence, traffic database | Embedding application (for example 3x-ui) | Supplied through `Authenticate`, `SessionPolicy`, `DisconnectSession`/`DisconnectUser` and idempotent snapshot aggregation; no schema or panel code is added. |

Creating and configuring a Linux TUN interface requires `CAP_NET_ADMIN` (or
root in a user/network namespace with the capability). `integrations/tun`
never escalates privileges, installs helpers or persists the interface; the
host operator provisions that authority and cleans up only resources belonging
to the server instance. Non-Linux builds compile the package with
`ErrUnsupported`; an application may supply any other `tunnel.PacketConn`.

### Lifecycle and ownership

Configuration is snapshotted by `server.NewTCP`/`NewUDP`: `AuthMode`,
`Authenticate`, `SessionPolicy`, `OnSessionClosed`, trust material, limits,
push settings and all other `Config` fields must be assigned before
construction. Mutating the original `Config` afterward does not update the
running server; the callbacks themselves may read caller-owned,
concurrency-safe dynamic account state.

1. Load and validate one complete inbound configuration, including explicit
   certificate/key, client CA roots, gateway prefix(es), optional typed
   route/DNS/redirect metadata, authentication mode, `Authenticate`,
   `SessionPolicy`, `OnSessionClosed`, and bounded
   `MaxSessions`/admission limits.
2. Create the application-owned TCP listener or UDP socket.
3. Construct `server.NewTCP` or `server.NewUDP` with the complete
   configuration. Constructors snapshot configuration and callbacks. On
   success the server owns the listener/socket; on failure the caller closes
   it.
4. Open an application-owned packet device. The optional Linux adapter is
   `integrations/tun.Open`; applications may instead provide any
   `tunnel.PacketConn`. The adapter creates only a fresh nonpersistent TUN
   interface and leaves address, MTU, link, routes, DNS, forwarding, NAT,
   firewall and privilege provisioning to the application. Provision and
   validate the interface address, MTU/link state and routes before starting
   admission. If any setup step fails, retain the primary error and clean up
   already-owned socket, server and adapter resources in reverse order.
5. Call `srv.Start` with the application lifecycle context and retain a
   result/join path. `Start` borrows the application-owned device, never closes
   it, exits with an error, and returns only after all session workers exit.
   Read the returned error; do not treat fire-and-forget startup as success.
6. Read `srv.Sessions()`/`srv.Stats()` or receive `OnSessionClosed` snapshots
   for accounting and display.
7. When policy changes require cutoff, first commit the disabled/revoked
   application state so new admission and rekey checks fail, then call
   `srv.DisconnectUser(userID)` or `srv.DisconnectSession(id)` and observe the
   final callback or session removal before treating cleanup as complete.
8. For replacement or shutdown: stop admission for the old instance, cancel
   its context (or call `srv.Close` from the lifecycle owner), wait for
   `Start` to return, reconcile final callbacks, close the application-owned
   packet device and remove only that instance's host resources. Construct and
   start the replacement afterwards. Transparent listener handoff, live hot
   reload and session restoration are not provided.

Each server instance has its own listener/socket, session registry, address
pools, admission limits and packet boundary. `SessionSnapshot.ID` is local to
one server instance. Persist and aggregate using a unique
application-owned inbound-instance identity (unique across replacements and
process restarts) plus the session ID, never a reused inbound record ID alone,
`SessionSnapshot.ID` alone, PeerID, an assigned tunnel IP or an outer UDP
endpoint. Newly supplied host packets after an address is reused lack a
previous-session identity; the application must manage stale routes, NAT and
connection tracking where needed.

### Authentication and policy

Certificate-only (`AuthMode: server.CertificateOnly`) is the default and
requires explicit `ClientCAs`; TLS verification is never disabled. For
password-enabled modes, provide a concurrency-safe, context-aware verifier:

```go
cfg.AuthMode = server.CertificateAndPassword
cfg.Authenticate = func(ctx context.Context, req server.AuthRequest) (string, error) {
    return accounts.VerifyCredentials(ctx, req.Username, req.Password)
}
```

The callback receives a borrowed password slice only for the call, must not
retain or log it, must return a stable opaque account ID, and must return an
error on denial. The accounts store and credential policy remain
application-owned. Optional/required certificate modes and `PasswordOnly`
follow the existing `AuthMode` validation rules.

Account status, expiry, quota and revocation can be checked at admission and
rekey boundaries with:

```go
cfg.SessionPolicy = func(ctx context.Context, userID string) error {
    return accounts.CheckVPNAccess(ctx, userID)
}
```

Policy changes between handshakes are not polled by the SDK. Assign
`AuthMode`, `Authenticate`, `SessionPolicy` and `OnSessionClosed` to `Config`
before `NewTCP`/`NewUDP`; callbacks may read caller-owned concurrency-safe
dynamic account policy. For administrative revocation, commit the disabled or
revoked application state first so new admission and rekey verification fail,
then call `srv.DisconnectUser(userID)` (or `DisconnectSession(id)` for one
connection). Disconnect is asynchronous and is not an instantaneous
zero-overrun guarantee; observe the final callback or session removal before
treating cleanup as complete.

### Callback lifecycle and 3x-ui embedding contract

`OnSessionClosed` has one invocation attempt per activated session. The
callback runs after that session's workers and queue accounting have finished,
outside internal locks, with a detached final snapshot (`Online` false,
`EndedAt`, `TerminalReason`, frozen RX/TX and drop counters). Callbacks for
different sessions may run concurrently, are synchronous and must return
promptly; a panic is recovered and counted in `ServerStats.SessionCallbackFailures`.
Do not call blocking or reentrant `Server.Close`/`Start`/disconnect lifecycle
methods from the callback. A callback is not a durable write: a process crash
or lost notification requires application-side reconciliation from persisted
or otherwise observed state. Reconciliation can recover only counters the
application persisted or observed; it cannot guarantee recovery of unobserved
bytes. A retried write must use the same high-water delta operation.

For a 3x-ui integration, the panel owns the inbound record and an immutable
server-instance identity, account status/quota/expiry, traffic totals and
persistence; the Go host process owns one validated `server.Server`, its
optional `integrations/tun.Device` and the isolated per-instance host network
resources. The panel maps credentials through `Config.Authenticate`, checks
account eligibility through `Config.SessionPolicy`, applies revocation with
`DisconnectUser`/`DisconnectSession`, and ingests live and final snapshots
idempotently by `(instance identity, SessionSnapshot.ID)`. The SDK remains
in-process Go with no CGO requirement, no external OpenVPN daemon, no database
and no 3x-ui schema changes.

### Accounting integration

`SessionSnapshot.RXPackets`/`RXBytes` count authenticated client plaintext
packets successfully written to the borrowed tunnel; `TXPackets`/`TXBytes`
count plaintext packets successfully written to the client transport. TX does
not prove remote application receipt. Keepalives, protocol overhead and
unsuccessful writes are excluded. Live snapshots are cumulative and may be
concurrent with traffic; final callbacks run after session workers exit with
immutable counters and reservations still held, outside internal locks.
Callbacks may run concurrently, must return promptly and must not call
blocking/reentrant server shutdown functions. They are one invocation attempt
and are not durable exactly-once persistence.

The application should atomically apply cumulative snapshots using one
idempotent aggregation operation keyed by inbound instance identity plus
session ID, advancing each field high-water mark only by its positive delta:

```go
if current > previousHighWater {
    delta := current - previousHighWater
    // apply delta and advance high-water in the same application transaction
}
```

Duplicate callbacks, concurrent polling, stale snapshots and retries must not
double-count traffic. The SDK does not persist traffic or add a database,
quota scheduler, expiry worker or account registry.

### Host networking responsibility

Authenticated routes/DNS in `PUSH_REPLY` are client metadata produced by the
server. They do not configure the server operating system. The embedding
application must provision interface addresses, link/MTU, narrowly scoped
routes, test services, DNS policy, NAT/forwarding and firewall/connection
tracking for its own instance, and must remove only those resources. The SDK
never changes global forwarding, `/etc/resolv.conf`, default routes, global
firewall/sysctl or executes peer-supplied commands.
