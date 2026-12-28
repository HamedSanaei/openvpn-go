# Authenticated tunnel and DNS configuration

`client.ControlInfo().Tunnel` contains the peer's authenticated tunnel
configuration. The IPv4 and IPv6 prefixes preserve the assigned host
address. The snapshot supplies topology, point-to-point peers, default
VPN gateways, canonical routes with optional metrics and a pushed MTU.
`Addresses()`, `Routes()`, `ExcludedRoutes()` and `DNS()` return detached copies. An unset field has no
value from the peer or was ignored by policy. Route entries with an
unset gateway use the VPN gateway for that family. The embedding
application owns interface addresses, routes, DNS and privileges.
A packet discarded by a short local read, rejected by the effective MTU
or malformed on local input is a packet-local drop. Adapters can return
`tunnel.ErrMTUExceeded` or an error implementing `MTUExceeded() bool`.
The caller may inspect `Client.Stats` for packet drops and separate
bounded queue counters. `CiphertextQueue` counts DATA_V2 frames before
authentication. `InboundQueue` counts complete authenticated IP
packets. Each shows lifetime drops and an observed maximum occupancy.
Full queues discard new arrivals without holding up control traffic.
`client.Config.ReceiveQueueSize` sets both per-connection receive
queue depths to a value from 1 to 128. Zero keeps the default of 32.
A larger queue retains more of a short burst at the cost of memory
and waiting time if the consumer remains slow. Both outer TCP and UDP
use this bounded policy. Blocking the sole mux reader would also
stall control acknowledgments and key changes.

The local burst benchmarks stall the consumer until 128 records of
1,200 bytes arrive in one stage, then drain the retained records.
Depths 16, 32, 64 and 128 dropped 112, 96, 64 and zero records,
respectively, in both stages. On the Linux/amd64 test host the
mux burst took approximately 0.12–0.22 ms across these capacities
in a repeat with 20 bursts per sample and three samples per case.
The authenticated benchmark took approximately 0.15–0.23 ms, with
512 allocations per burst including the synthetic peer's sealing
work. The mux benchmark also delivered a control record before the
data queue was drained. These measurements use an in-memory
transport and are useful for comparing buffer pressure, with path
throughput and application scheduling outside the measured scope.

## Push policy

Set `client.Config.PushPolicy` to control four classes. Each class
defaults to `tunnel.PushAccept`. Choose `tunnel.PushIgnore` to omit its
metadata or `tunnel.PushReject` to reject the session when the peer sends
a directive in that class. The policy applies to authenticated pushes.
Unknown directives and unsupported protocol/security options still fail
negotiation. Malformed and duplicate accepted settings fail with a
redacted protocol error. Settings across continued replies are validated
together before publication.

| Class | Accepted metadata |
| --- | --- |
| Addresses | `topology`, `ifconfig`, `ifconfig-ipv6`; `tun-ipv6` is a compatibility hint. |
| Routes | `route`, `route-ipv6`, `route-gateway`, `route-ipv6-gateway`, `redirect-gateway` and `redirect-private`. IPv4 `net_gateway` exclusions are returned separately. |
| MTU | `tun-mtu` from 68 to 65535. When IPv6 is assigned, the minimum is 1280. The application sets its device MTU and selects a client packet-size limit that accommodates it. |
| DNS | Numeric `dhcp-option DNS` and `DNS6`, `DOMAIN`, `ADAPTER_DOMAIN_SUFFIX` and `DOMAIN-SEARCH`, plus `dns search-domains`, indexed `dns server` settings and `block-outside-dns`. Validated legacy hints `WINS`, `NBDD`, `NTP`, `NBT`, `NBT-SCOPE` and `DISABLE-NBT` have no host effect. Unknown suboptions fail under the accepting policy. |

An IPv4 `route` accepts `default` in the netmask, gateway and metric fields.
The netmask becomes /32, the gateway uses the existing VPN gateway
selection, and the metric uses `route-metric` when supplied. `route-delay`
is a validated host timing hint.
`dhcp-pre-release`, `dhcp-renew`, `dhcp-release` and `register-dns` are
validated DNS/platform hints with no automatic host effects. The route
and DNS push classes govern these directives.

An authenticated `block-ipv6` sets `Tunnel.BlockIPv6`. The core drops
IPv6 in both data directions, without consuming an outbound packet ID
or refreshing liveness on a blocked inbound packet. If the Addresses
policy does not accept the directive, negotiation fails rather than
silently discarding the restriction. This does not install host-wide
IPv6 leak prevention, routing rules, or synthesize ICMPv6 unreachable
responses. The embedding application remains responsible for traffic
outside the tunnel.

Authenticated `socket-flags TCP_NODELAY`, numeric `sndbuf` and `rcvbuf`
are validated transport hints. Socket flags and buffer sizes are owned by
the dialer. The optional legacy `explicit-exit-notify` retry count is
validated, and reliable exit notification still depends on the
authenticated `cc-exit` protocol flag.

### Routing and DNS policy

`Addresses()` returns assigned host prefixes in IPv4 then IPv6 order.
Existing consumers can still read `IPv4`, `IPv6`, the peer addresses and
`ControlInfo.TunnelIP` and `TunnelIPv6`. An omitted IPv6 peer leaves
`IPv6Peer` unset. The [2.6](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/)
and [2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/)
manuals describe a single assignment per family. Repeated assignments
within a family and IPv6 `net_gateway` semantics remain unverified and
fail negotiation under the accepting policy.

* `Routes()` contains only explicit VPN routes. An omitted route gateway
  uses the matching `GatewayIPv4` or `GatewayIPv6`, falling back to the
  corresponding peer if available. Never treat a subnet mask as a peer.
* `ExcludedRoutes()` contains IPv4 destinations requested via `net_gateway`.
  Resolve the original host gateway before changing any routes. Apply
  local authorization to each exclusion, including more-specific prefixes
  within VPN networks. Both lists share the 128-entry limit and inherit
  `route-metric` unless an explicit metric is present. The parser rejects
  repeated canonical prefixes across either list and a /0 exclusion.
* `Redirect.Mode` is empty, `tunnel.RedirectGateway` or
  `tunnel.RedirectPrivate`. Only the gateway mode requests default
  redirection. It includes IPv4 unless `NoIPv4` is set and includes IPv6
  when `IPv6` is set. Private mode preserves the host default gateway.
  The adapter evaluates all flags and preserves access to the control
  endpoint. The core never synthesizes redirect routes.
* A pushed `block-outside-dns` sets `BlockOutsideDNS`. It requests a
  host restriction on TCP and UDP port 53 outside the tunnel. Encrypted
  DNS and other ports require separate application policy. The parser
  rejects a simultaneous `bypass-dns` redirect flag. A local profile
  compatibility hint remains distinct from this authenticated request.

Use [transactional configuration](#transactional-reconnect) to check every
generation before forwarding. Install the required DNS guard before
changing resolver state. Reject setup if an exclusion, gateway or DNS
restriction cannot be safely applied. Return a rollback on partial failure
and keep the guard until the previous resolver and routes are restored.
`Client.Run` alone provides no host policy. An application requiring
DNS isolation must enforce its own policy even when the request is absent
or suppressed by filtering.

### Ordered pull filters

Use global profile rules to select a subset of authenticated pushes.
For example, this profile keeps the IPv4 routes whose text begins with
`10.42.`, ignores other IPv4 `route` entries and rejects a DNS server
with the specified address prefix.

~~~text
pull-filter accept "route 10.42."
pull-filter ignore "route "
pull-filter reject "dhcp-option DNS 192.0.2."
~~~

In Go, call `cfg.PushPolicy.WithPullFilter(tunnel.PushIgnore, "route ")`
and assign the returned policy to `cfg.PushPolicy` after checking the
error. Each call adds one rule to a copy. Each policy allows 128 rules
with nonempty UTF-8 prefixes of at most 1,024 bytes. Commas and control
characters are invalid. Use `cfg.PushPolicy.RouteNoPull = true` for
`route-nopull`.

1. Compare the original name and arguments of each option with the
   prefixes in declaration order, including on continued replies.
   Comparison is case-sensitive and preserves spaces. The first match
   wins. The space in `"route "` leaves `route-gateway` and `route-ipv6`
   alone. The prefix `"route"` matches both. This is a text comparison,
   so it cannot enforce network membership.
2. A matching `reject` or a class set to `PushReject` fails negotiation
   with a redacted `CodeProtocol` error before publishing a snapshot.
   The library does not initiate a signal-based restart.
3. A matching `ignore`, class `PushIgnore` or applicable `route-nopull`
   omits recognized optional metadata. `route-nopull` covers all Routes
   and DNS directives above, including gateways, DHCP, modern DNS and
   `block-outside-dns`, regardless of rule order. Interface addresses
   and MTU remain subject to their own policies. An `ignore` rule can
   also omit validated ping timers. Transport hints remain validated.
4. `accept` stops the search. Accepted and unmatched options still
   undergo class policy and ordinary validation. Unknown directives fail.
   Attempts to ignore the cipher, peer ID, key derivation, protocol flags,
   token fields, compression framing, continuation or `block-ipv6` fail.
   Byte and continuation limits apply before filtering. Remaining route,
   address and DNS settings must form a valid configuration together.

These rules use the prefix semantics in the
[Community 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/)
and the route and DHCP exclusions in the
[Community 2.7 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/).
The library extends DNS suppression to indexed DNS for consistent resolver
policy. The application owns all host changes.

### DNS capabilities

Applications that apply authenticated DNS metadata may set
`client.Config.AdvertiseDNS` with `PushAccept`. Set it only when the
application can handle the authenticated DNS settings it requests.
Ordinary AEAD negotiation uses the following capability policy.

| Policy | DNS bits in `IV_PROTO` |
|---|---|
| Default, `PushIgnore`, `PushReject`, `RouteNoPull` or fixed AEAD | None |
| `AdvertiseDNS` and `PushAccept` without `RouteNoPull` | Bit 6 for 2.6 and bit 11 for 2.7 and OpenVPN 3 |

Individual prefix rules apply to received options and do not affect
capability advertisement.

Both reference Community versions document the same pushed
`dns search-domains` and indexed `dns server` fields. Their native
clients advertise different bits. A server hook can gate the push on
the corresponding bit. The pinned OpenVPN 3 Core 3.11.8 advertises bit
11. The Community 2.7 manual specifies applying only the lowest server
ID; the Go library retains all bounded groups as metadata and leaves
selection to the application. Opt in only when the application implements
the applicable selection and resolver policy. The client retains legacy
DHCP DNS fallback and returns typed
metadata. DNS routing, encrypted resolver transport and enforcement
belong to the adapter.
[2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) · [2.7 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/)

DNS groups are ordered by index and each group can supply multiple
IPv4/IPv6 endpoints, split domains, transport, DNSSEC mode and a TLS
server name. Indexed server addresses replace legacy DHCP DNS addresses.
Modern search domains replace the legacy search list when supplied.
Numeric ports are normalized to 53 for plain DNS, 853 for DoT and 443
for DoH when the peer omits them. Limits are 128 routes, 16 DNS groups,
8 addresses per group and 10 domains per domain list. DNSSEC,
DoT/DoH certificate policy, split-domain selection and query processing
belong to the application resolver.
[OpenVPN 2.6 push and DNS documentation](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/)

## Transactional reconnect

Call `Client.RunConfigured(ctx, device, configure)` after `Connect` when
the application needs to acknowledge settings. `configure` receives a
generation number, the authenticated endpoint and control information.
It runs serially for every initial or recovered connection and any
enabled live updates. Rekey keeps the generation unchanged. Apply the
interface and resolver state in the callback, then return the restore
function and a nil error to permit packet forwarding. Return the restore
function with an error if setup partially changes state and must be rolled
back.

On disconnect, cancellation or failure, the client cancels the
generation context, joins the packet workers and runs the restore
function exactly once before trying another connection. Configuration
rejection stops forwarding and returns a redacted tunnel error.
Callbacks should honor cancellation and release their changes promptly.
The application retains ownership of the packet device. A connected
control session can be observed before configuration is acknowledged.

The opt-in hostnet controller cannot enforce gateway exclusions, redirects
or outside-DNS blocking. It rejects any of these requests with ErrPolicy
before journaling or applying the plan, even when an enclosing route is allowed.

## Live route and DNS updates

Set `client.Config.PushUpdate` only with modern TLS exporter negotiation
and a non-nil `RunConfigured` callback. The default client omits
`IV_PROTO` bit 12 and rejects unsolicited `PUSH_UPDATE` commands. Enabling
updates leaves the separate `AdvertiseDNS` capability unchanged. A profile
cannot enable updates on its own.
[Wire draft §6.7](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html#section-6.7)
· [§8.4](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html#section-8.4)

After the initial authenticated push, each update replaces all prior
instances of each supplied option name. Omitted names survive. A bare
`-name` removes the group. For example, `PUSH_UPDATE,route 10.1.0.8,-dns`
replaces the IPv4 routes, preserves IPv6 routes and removes indexed DNS
and modern search domains. Any retained legacy DHCP DNS then applies.
The supported names are `route`, `route-ipv6`, `route-gateway`,
`route-ipv6-gateway`, `route-metric`, `dns` and the DNS/domain forms of
`dhcp-option`. Ordered filters see the option without the `-` and optional
`?` prefixes. Class rejection, `route-nopull` and ignore rules retain
their precedence. An entirely ignored group leaves its old values intact.

The client enforces the same allow-list even for optional operations.
Unknown or unsupported changes, including address, MTU, authentication,
cipher and compression changes, are terminal protocol errors. An update
must be a single command. Both the command and the resulting retained
option list are bounded to 16 KiB. Invalid settings, conflicting removals
or more than four pending snapshots terminate the session without
publishing the invalid change. The queue belongs to one connection. Its
current control reader transfers authority on a soft reset.

`TunnelGeneration.Reason` distinguishes `TunnelInitial`, `TunnelReconnect`
and `TunnelPushUpdate`. Use `Number` to scope adapter resources. It advances
for every replacement, even if the DNS endpoint is unchanged. `Connection`
matches the underlying connection reports. On a live change the client
stops and joins both forwarding workers, cancels the old callback context,
then runs its rollback before requesting the new complete snapshot.
`ControlInfo` retains the prior snapshot until setup succeeds. Failure
runs any partial rollback and stops the session. A callback that detects
uncertain cleanup must report it through `TunnelCleanupFailed() bool`.
The application must maintain its own host traffic and DNS restrictions
through the entire transition, including gaps between callbacks.

## Xray adapter

The Go embedding entry point `xray.NewConfigured` takes the same
transactional callback. Fixed IPv6 addresses require an MSS MTU of at
least 1280 when clamping is enabled. Supply `xray.BindDNSDevice(deviceName)` on Linux
as the DNS dialer to require socket binding to a caller-provisioned VPN
interface. A custom dialer must enforce the same route binding and
cancellation contract.

An application resolver calls `ActiveDNS()` to get the acknowledged
generation number and a snapshot of allowed DNS groups, selects a server
for the query domain and passes the number and numeric endpoint to
`DialDNS`. A stale generation, a pending configuration, an unauthorized
endpoint or failed binding returns an error. An authorized caller's
deadline or cancellation is returned directly, including when a dial
is interrupted during generation retirement. Use TCP for DoT and DoH
and apply the advertised resolver policy in the calling application.
The adapter closes generation-owned DNS sockets before restoring the old
configuration. It never consults the host resolver.
[Xray integration](../integrations/xray/README.md)
