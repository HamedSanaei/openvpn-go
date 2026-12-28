# Architecture

## Architectural style

The client and experimental server share packet boundaries and protocol
primitives. Each role has its own public lifecycle. Platform-specific
tunnel devices and application integrations live outside the protocol core.

## Package map

```text
openvpn-go/
  client/                 Public client lifecycle and configuration
  server/                 Experimental multi-client listener, sessions and accounting
  profile/                Public OVPN parser and validation
  transport/              Public packet transport contract; UDP/TCP adapters
  tunnel/                 Public packet I/O contract for the embedding app
  internal/
    wire/                 Packet headers, opcodes and control codecs
    control/              Control protection, reliability, ACK and replay windows
    tlscontrol/           TLS handshake, peer identity, key method and push
    data/                  Data packet formats, AEAD and replay checks
    crypt/                  Key derivation and cipher adapters
    session/               Client session state machine, keepalive and rekey
    failover/              Endpoint ordering, retry and backoff policy
    observability/         Redacted events, counters and timing
    testkit/               Fake transports and deterministic test fixtures
  cmd/ovpn-inspect/        Diagnostic profile/packet inspection CLI
  integrations/xray/       Optional adapter; never imported by core packages
  integrations/tun/        Optional Linux Layer 3 TUN for application-owned devices
  tests/interop/           Real OpenVPN server/client interoperability tests
  tests/fuzz/              Fuzz targets for untrusted input
  docs/                    Specifications, ADRs, security and roadmap
```

## Dependency direction

[ADR 0011](adr/0011-server-boundaries.md) defines the client and server
import graph and the original single-session plan. The current multi-client
lifecycle is described [below](#experimental-server-api).
The SDK build checks these boundaries with `go test -count=1 ./tests/architecture`.

- client depends on transport, tunnel and internal packages.
- server has its own admission and session registry and shares protocol
  packages with the client. Neither role imports the other.
- profile returns client configuration and shares validators with the
  internal packages. The client has no dependency on the profile grammar.
- transport defines the packet transport port; concrete UDP/TCP adapters implement it.
- tunnel defines the packet source/sink supplied by the caller.
- internal packages may depend on one another according to the protocol flow, but must not import integrations.
- integrations/xray depends on the public API only.
- no import cycle; no dependency from protocol core to 3x-ui/Xray.

## Core boundaries

### Transport boundary

The protocol engine consumes and emits complete OpenVPN packets. UDP maps one transport datagram to one protocol packet. TCP performs OpenVPN's 16-bit network-byte-order length framing and exposes the same packet abstraction to the protocol engine. Custom dialers/proxies implement the same contract.

### Tunnel boundary

The protocol engine moves IP packets, not Ethernet frames. The embedding application supplies a packet source/sink. A platform TUN device or an Xray adapter is a separate integration concern. The core must not open privileged devices or mutate routes.

### Session boundary

A session owns:
- one selected remote endpoint;
- one transport instance;
- one TLS control channel;
- control-channel reliability state;
- negotiated data-channel keys and key generations;
- replay windows and packet counters;
- timers and cancellation context.

The session state machine must make transitions explicit and reject invalid transitions.

### Cryptographic boundary

Use standard or established cryptographic primitives. Implement protocol-specific framing, key derivation and nonce construction from the published protocol rules, but do not invent or hand-roll primitives. Separate TLS identity verification from optional control-channel packet protection and data-channel AEAD.

## Data flow

The outbound client path connects a caller-owned packet device to the remote server.

```mermaid
flowchart TD
  App[Embedding application / 3x-ui adapter] --> Tunnel[Packet tunnel interface]
  Tunnel --> Client[Public client API]
  Client --> Session[Session state machine]
  Session --> Control[Control channel]
  Session --> Data[Data channel]
  Control --> TLS[TLS and control protection]
  Data --> AEAD[AEAD and replay protection]
  Control --> Wire[Wire codec]
  Data --> Wire
  Wire --> Transport[Packet transport]
  Transport --> Remote[OpenVPN server]
```

## Lifecycle

1. Parse and validate the profile.
2. Resolve endpoint order and transport policy.
3. Dial one endpoint with bounded timeout.
4. Establish TLS and authenticate the server identity.
5. Complete OpenVPN control negotiation and authenticate the client.
6. Derive data-channel keys and initialize replay/key-generation state.
7. Exchange IP packets through the packet API.
8. Maintain keepalive, control reliability and rekey.
9. On recoverable failure, close the failed transport and try the next endpoint under the configured policy.
10. On cancellation or Close, stop timers, unblock I/O and release all resources.

## M1 public API

| Entry point | Contract |
|---|---|
| `client.New(Config)` | Validate and copy the endpoints, apply packet and timeout defaults, and prepare an idle client without network I/O. |
| `Client.Connect(ctx)` | Try endpoints in candidate order under the retry policy. Each attempt has distinct dial and handshake deadlines. An authenticated session takes ownership of its transport. |
| `Client.State()`, `Client.ActiveEndpoint()` and `Client.ControlInfo()` | Concurrent-safe snapshots. Only an authenticated session publishes the active endpoint and its negotiated settings. |
| `Client.Run(ctx, tunnel.PacketConn)` | Start one bidirectional forwarding run on an authenticated session. Two bounded packet buffers support one worker per direction. Join both workers before reconnecting or returning. The embedding application retains ownership of its tunnel. |
| `Client.RunConfigured(ctx, device, configure)` | Acknowledge each tunnel configuration before forwarding. Return a rollback even on partial setup failure. With `Config.PushUpdate` enabled, a non-nil callback is required. |
| `Client.Close()` | Cancel in-flight dial, handshake and forwarding, release the owned session, join operations and permanently close the client. Concurrent Close calls share one result. |
| `client.Error` | Return a redacted operation and error code. Use `errors.As` to inspect the code and `errors.Is` for canceled, timed-out or closed operations. |
| `transport.SocketDialer` | Provide native UDP datagrams or TCP length-framed packets. Both use a 16 KiB default limit. An oversized TCP input closes the stream. UDP drops the offending datagram and preserves the next boundary. |

Callers may inject a cancellable `transport.Dialer`. The transport and
tunnel ports permit concurrent reading and writing, retain no caller buffer,
and discard a packet when the destination is too short. Cancellation before
any TCP frame bytes are read or written leaves the stream usable. An
interrupted partial frame closes it.

`TunnelGeneration.Number` identifies the adapter configuration. Use
`Connection` to correlate it with connection reports. A live update advances
only `Number`, a reconnect advances both and a soft rekey advances neither.
[Replacement and rollback](TUNNEL.md#live-route-and-dns-updates) ·
[Client API](../client/doc.go) · [Migration guide](MIGRATION.md)

## Experimental server API

| Entry point | Contract |
|---|---|
| `server.NewTCP(cfg, listener)`, `server.NewUDP(cfg, socket)` | Validate configuration and take ownership of the transport only on success. Supply callbacks before constructing the server. |
| `Server.Start(ctx, device)` | Run once with a borrowed, cancelable `tunnel.PacketConn`. Session exits leave admission running. On shutdown or fatal failure the server joins workers before returning. |
| `Server.Sessions()`, `Server.Stats()` | Return detached session records and aggregate server counters respectively. A pending reservation can appear before activation. |
| `Server.DisconnectSession(id)`, `Server.DisconnectUser(userID)` | Return whether one request was accepted or how many were accepted. Observe final accounting or record removal for completion. |
| `Server.Close()` | Idempotently stop admission and sessions, close the owned transport and wait for cleanup. The application closes the device after `Start` returns. |

See the [configuration contract](../server/doc.go), [accounting API](../server/accounting.go)
and [3x-ui ownership and policy guide](INTEGRATIONS.md#3x-ui-integration-paths).

## M2 control session

The reliable control driver validates a server reset before exposing ordered
bytes to TLS. It keeps ACK, retransmit and wrapper replay state separate and
bounds all retained messages. The optional outer protection covers the reset
and the later TLS records. With tls-crypt-v2, only an authenticated initial
server response can request an additional copy of the opaque wrapped key.

The control exchange progresses through reset, verified TLS, key method 2
and a complete authenticated `PUSH_REPLY`. The server selects an approved
cipher and peer ID and enables the TLS exporter. The session owns the
transport and its control workers.
[Protocol baseline](PROTOCOL_BASELINE.md) · [M2 evidence](MILESTONES.md#m2--control-channel-and-tls)

## M3 data session

`Connect` derives directional AEAD keys from the control TLS exporter.
The packet multiplexer dispatches `P_DATA_V2` and control records from one
transport reader. `Run` delivers authenticated IP packets to the tunnel,
with separate replay state for each data generation. It consumes encrypted
keepalives inside the session. The embedding application configures the
tunnel interface and routes.

A soft reset negotiates a verified TLS replacement. The previous control
stream stops when the replacement starts. The session sends with the current
data key until the replacement completes its reliable control flight, then
publishes the new key and retains the prior receive key for up to 30 seconds.
The key ID sequence advances from 0 through 7 and wraps to 1. Key use is
bounded before packet-ID exhaustion.
[Data channel](../internal/data/channel.go) · [Rekey lifecycle](../internal/session/rekey.go)

## M4 profile configuration

The profile parser accepts an input stream and optional caller-authorized
references. It resolves syntax and connection precedence before loading
materials, validates the material and produces a `client.Config` with
structured diagnostics. Client construction pairs each endpoint with
its own verified TLS settings and prepared control protection. Initial
remote randomization orders their original indexes so the endpoint and
handshake stay paired. [Profile contract](PROFILE.md)

## M5 lifecycle

The client coordinates one connection or forwarding operation at a time.
Each retry uses the next candidate and a fresh authenticated link.
The forwarding operation joins both workers and releases the old link
before reconnecting. A new connection gets its own TLS, key and token
state. Recoverable I/O failures and terminal protocol failures retain
separate redacted causes across the control bridge.

A lifecycle mutex serializes ownership transfers, snapshots and the
fixed-size event journal. Packet counters use atomics. `Close` removes the
active session under the mutex, cancels retry and forwarding contexts,
closes the owned session and joins the active operation outside the mutex.
[Retry, custom transport and observability contracts](LIFECYCLE.md)

## Design constraints

- Avoid a monolithic client.go implementation.
- Avoid exposing internal wire structs as public API.
- Avoid callback APIs that can deadlock session goroutines.
- Avoid shared mutable TLS configs across endpoints; clone endpoint-specific configuration.
- Bound every queue and packet buffer.
- Make ownership and Close semantics explicit.
