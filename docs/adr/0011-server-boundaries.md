# ADR 0011 — Client and server protocol boundaries

Status: Accepted for A01 ([#230](https://github.com/HamedSanaei/openvpn-go/issues/230)).
The [SDK roadmap](https://github.com/HamedSanaei/openvpn-go/issues/229)
extends the original client scope. A01 defines a configuration contract
and build rules. Server execution starts in [A02](https://github.com/HamedSanaei/openvpn-go/issues/231).

## Decision and import graph

Keep two role entry points. Share protocol operations when inputs,
validation, state transitions and ownership match. The client already
has a dial, retry and reconnect policy. A listener has different admission
and socket lifetimes. Keep these decisions at their respective entry
points. A role flag on the client session would expose client-only
handshake, credential and retry paths to inbound peers.

Arrows show permitted production imports, with the `internal/` prefix
omitted. Braces group alternatives. Server edges beyond the standard
library are reserved for A02.

```text
profile -> {client, control, crypt, tlscontrol, pemutil, tunnel}
client  -> {session, failover, hostname, cleanup, control, tlscontrol,
            crypt, data, observability, transport, tunnel}
server  -> {cleanup, control, tlscontrol, crypt, data, wire,
            observability, transport, tunnel}
session -> {control, tlscontrol, crypt, data, mss, observability, transport, tunnel}
tlscontrol -> {control, crypt, httpsurl, pemutil, observability, tunnel}
control -> {wire, transport, pemutil, observability}
data    -> {crypt, wire}
crypt   -> golang.org/x/crypto/chacha20poly1305
wire, transport, tunnel, cleanup, failover, hostname, httpsurl,
mss, observability, pemutil -> standard library
```

The [build guard](../../tests/architecture/imports_test.go) runs
`go test -count=1 ./tests/architecture` before each CI platform build. It walks
Go's target-specific production graph with `go list -mod=readonly -deps`
and `GOWORK=off`. It checks each direct edge and rejects unclassified
dependencies, including intermediate helpers. Test code may import
fixtures and both roles. Changes to the
graph require review alongside this decision. The release audit includes
both SDK roots. Host networking, optional adapters, persistence and panel
policy stay with consumers.

## Role inventory

| Package and code | Reusable behavior | Role decisions |
|---|---|---|
| [wire](../../internal/wire/control.go) | Header and control codecs, session IDs, ACK bounds. Parsed payload aliases input. | The receiving role validates reset direction, session binding and key generation before advancing state. A parsed header grants no authority. |
| [control](../../internal/control/reliable.go) | Bounded reliable window, retransmit, ordered delivery, ACK accounting, stream and mux queues. | The driver currently emits ClientReset or ClientV3 and expects ServerReset. Split reset echo, v2 wrapped-key resend and the direction chosen by [protection](../../internal/control/protection.go) are client behavior. A02 adds server reset handling to this driver and shares the established path. |
| [tlscontrol](../../internal/tlscontrol/handshake.go) | TLS stream boundary, bounded fields and commands, cipher validation, exporter. | Establish uses tls.Client, verifies server identity, sends client key-method fields and consumes pushes. The server uses tls.Server, verifies client purpose, reads client fields, selects the eligible cipher and writes a reply. Keep credential callbacks, peer-info and push directions explicit. |
| [crypt](../../internal/crypt/data.go) | Existing exporter and AEAD constructors, packet ceiling and directional key material. | The first half is client transmit, the second server transmit. The TLS server applies DataKeys.Peer once per generation. Classic derivation retains client/server seed order and its existing opt-in policy. |
| [data](../../internal/data/channel.go) | DATA_V2 codec, tag verification, replay commit, key IDs, counters and retirement work with local send/receive keys. | Server allocates a peer ID. Client accepts the negotiated ID. A peer ID alone cannot authorize a source address. Each session serializes its own channel. |
| [mss](../../internal/mss/mss.go) | Stateless TCP MSS parsing, budget arithmetic and checksum updates. No SDK imports. | The client session or Xray adapter supplies the packet and policy. The helper owns no buffers and performs no I/O. |
| [session](../../internal/session/session.go) | Packet budgets, bounded early data, liveness and key usage accounting are candidates for sharing when an inbound caller exists. | Open initiates a client handshake. Rekey uses client authentication and accepted push state. Keep this package client-owned until two callers demonstrate a smaller common operation. Reuse the data channel and reliable driver directly in A02. |
| [transport](../../transport/transport.go) and [tunnel](../../tunnel/tunnel.go) | Complete OpenVPN frames on the network side and IP packets on the application side. | SocketDialer owns outbound setup. A02 adapts accepted TCP streams with the existing length codec and dispatches UDP datagrams from a single reader. |

## Single-session contract

[Config](../../server/doc.go) specifies the server certificate and signer,
explicit client CA pool, gateway prefix and a fixed client IPv4 address.
The following signatures are the A02 implementation target. A01 exports
only Config, avoiding placeholder methods that could appear to start a VPN.

```go
func NewTCP(cfg Config, listener net.Listener) (*Server, error)
func NewUDP(cfg Config, socket net.PacketConn) (*Server, error)
func (s *Server) Start(ctx context.Context, packets tunnel.PacketConn) error
func (s *Server) Close() error
```

Each constructor validates inputs without starting workers. Require an
explicit client trust pool, usable certificate/key pair and distinct usable
IPv4 host addresses within one subnet. Reject missing inputs, network and
broadcast addresses and incompatible socket types. The transport-specific
constructors avoid ambiguous combinations of two sockets. Start blocks
for the lifetime of one session and may be called once. This lifecycle
and fixed client address are A02 constraints. Later milestones will
define address assignment and multiple-session lifecycles before the
server API stabilizes. Concurrent starts and starts after Close fail.
Cancellation returns the context error after cleanup. Close before
Start, during admission or during forwarding is idempotent and waits
for the same shutdown result.

| Resource | Owner and release rule |
|---|---|
| TCP listener or UDP socket | Caller creates it and retains it on constructor failure. Successful construction transfers exclusive ownership to Server. Cancellation or Close interrupts Accept or ReadFrom by closing it exactly once. |
| Accepted TCP connection or UDP peer | Server owns the accepted connection through handshake failure or session exit. The UDP dispatcher owns the shared socket. A peer borrows a bounded queue and a fixed remote address. Peer teardown releases the queue and binding. |
| TLS identity and trust | Caller keeps the signer valid and input material immutable through Close. Server snapshots the chain and roots at construction and releases references on shutdown. The caller owns signer shutdown. |
| Session state | One owner per handshake or active session. Bound pending work, timers, queues and retransmission. Stop admission, cancel workers, interrupt I/O, join workers and release reservations on every exit. Clear owned secret buffers when practical. |
| Packet device and buffers | Start borrows the caller's cancellable tunnel until return. Caller closes it. Never retain a borrowed packet slice after a call. Copy aliased wire data before queueing past its owner's lifetime. |

## A02 implementation and acceptance order

1. Exercise constructors, cancellation and repeated Close using loopback
   sockets and a generated packet pipe. Admit at most one pending or active
   session with a finite deadline. Reject malformed TCP frames and discard
   invalid UDP datagrams before allocating per-peer work.
2. Bind a validated client reset to a fresh server session ID. Respond with
   ServerReset and the matching ACK. Exercise duplicate, reordered,
   wrong-direction and wrong-session packets through the existing driver.
3. Require verified mutual TLS 1.2 or 1.3. Parse a bounded key-method-2
   request and negotiate AEAD, exporter and DATA_V2. Publish the fixed
   subnet and peer ID only after authentication. Fail closed on missing
   capabilities, an invalid identity or an empty cipher intersection.
4. Install server-oriented keys, verify the assigned source and exchange
   generated IP packets in both directions with a stock OpenVPN client on
   TCP and UDP. Reject reflected, tampered and replayed frames. Enforce
   usage limits even before multi-session rekey support. Repeat cancellation
   at each transition under the race detector and verify all owners exit.
5. Extend the existing isolated interop harness. Record server evidence
   separately from client results. Authentication policy, pools, broader
   admission, multi-client lifecycle and routing follow in #232–#236.

## Evidence and provenance

NFR-015 and FR-011–FR-013 use the [wire draft](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html)
and [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/).
The existing [independent vectors](../../internal/data/testdata/generate_vectors.py)
cover TLS 1.2 and 1.3 with all three AEAD ciphers. Both roles must match
the expected bytes, reject reflection without consuming the receive ID
and reject replay. Peer orientation preserves the packet limit and leaves
the original key view intact.

On Linux amd64 with Go 1.26.11 and the race detector, isolated Community
2.6.23 and 2.7.9 peers each passed TestControlOpenVPN26, all 120
TestDataOpenVPN26 cases and TestDataRekeyOpenVPN26. These runs exercised
the Go client against reference servers. Native server interoperability
is an A02 acceptance gate.
