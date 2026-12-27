# OpenVPN connection policies

## Server trust and client identity

`TLSConfig.ServerFingerprints` accepts one or more SHA-256 fingerprints
of the complete DER leaf certificate. Configure both certificates' pins
before rotating a certificate. The configured CA or explicitly enabled
system roots, endpoint identity, validity period and TLS server purpose
still apply. A matching pin cannot override any other trust check.

`TLSConfig.CRL` accepts a PEM bundle of complete X.509 CRLs. At least
one verified chain must have a current, correctly signed list for every
non-root certificate's issuer. Refresh the bundle before its earliest
applicable `nextUpdate`. Missing, stale, wrong-issuer and invalidly
signed lists fail closed. A listed serial invalidates that chain. One
list per issuer name is allowed. Delta, indirect and
distribution-point-scoped CRLs, directory mode and network fetching
are outside this policy. Provision an updated client configuration to
replace CRLs. [OpenVPN 2.6 TLS options](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) · [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280)

An application can set `TLSConfig.Signer` for a fixed hardware or
software key or `TLSConfig.KeyProvider` to unlock a key on demand. Set
`Certificate` to the matching PEM chain and omit `PrivateKey`. The same
choice is available through `profile.Options.Identity` with a `cert`
directive. The provider runs in the handshake context after server
verification and when the peer requests a client certificate. Return a
signer compatible with the peer's signature algorithms. Callbacks must
honor their context. A signer may additionally implement
`SignContext(context.Context, io.Reader, []byte, crypto.SignerOpts)`
returning `([]byte, error)` to propagate cancellation into a token or
hardware request. An implementation of the ordinary `Sign` method must
enforce its own I/O bounds. Key provider failures and signer failures
surface as redacted authentication errors.

| Container | Assessment |
|---|---|
| PKCS#12 | SSLMate go-pkcs12 is BSD-3-Clause and has a `DecodeChain` API. It can read legacy as well as modern containers, so a provider must require an approved cipher, KDF and integrity policy. The package has a published password verification advisory. Select a patched release and verify resource limits before integrating it. [Upstream](https://github.com/SSLMate/go-pkcs12) · [Advisory](https://github.com/advisories/GHSA-mpwr-8vm7-h73f) |
| Encrypted PKCS#8 PEM | youmark/pkcs8 is MIT and supports PBES2. A provider must enforce permitted KDFs, work factors, IV and ciphertext limits and compatible key types. Go's `x509.ParsePKCS8PrivateKey` accepts unencrypted DER. [Upstream](https://github.com/youmark/pkcs8) · [Go documentation](https://pkg.go.dev/crypto/x509#ParsePKCS8PrivateKey) |
| Traditional encrypted PEM | Go deprecates RFC 1423 PEM decryption because the format lacks authenticated encryption. Convert old keys in a trusted provisioning environment before use. [Go documentation](https://pkg.go.dev/crypto/x509#DecryptPEMBlock) |

Applications own decryption, passphrase input and key storage behind
the provider interface. The profile parser accepts unencrypted PEM keys
and leaves encrypted containers unsupported. The core adds no container
dependencies.

## Interactive authentication and federation

`client.Config.Authentication.Credentials` obtains fresh credentials
over a verified TLS connection when the session has no server token.
It is exclusive with static credentials. All authentication callbacks run
only after TLS server identity verification succeeds. Initial setup supports
documented `AUTH_PENDING` timeouts and `INFO_PRE,CR_TEXT` prompts. The
configured handshake deadline also bounds interaction by default. A nonzero
`Authentication.PendingTimeout` gives one verified `AUTH_PENDING`
message a separate budget capped by the server's request, the configured
duration and the connection caller's deadline. The cap is five minutes.
`Authentication.AllowPassivePending` permits waiting for the authenticated
server's decision without registering local UI callbacks. A challenge or
web handoff still requires its corresponding callback. The client accepts
bounded text prompts and sends bounded, base64-encoded `CR_RESPONSE`
replies. The application owns user interaction and must honor cancellation.
Treat prompt, challenge state and URL text as sensitive peer input.

`Authentication.StaticChallenge` (or profile directive
`static-challenge "Enter OTP" 0|1`) asks `Authentication.Challenge` for a
static response whenever fresh credentials are acquired without a valid
session token and sends `SCRV1:<base64-password>:<base64-response>` as the
password field. Prompt length/encoding, echo flag, duplicates and required
callbacks are validated before dialing; the final encoded field must fit the
bounded key-method password limit. A server-issued `auth-token` takes
precedence over credential and challenge callbacks on later rekeys, so a
valid token does not cause another OTP prompt. Dynamic
`AUTH_FAILED,CRV1:<flags>:<state>:<base64-username>:<challenge-text>` is
parsed with bounded UTF-8/base64/field checks and challenge text may contain
colons. A subsequent verified connection sends
`CRV1::<state>::<response>` with the decoded username, while retaining the
challenge state only for that authentication sequence and authenticated peer.
Challenges are single-use. A local five-minute maximum from receipt applies
across handoff, backoff, dial and callback completion. The client checks it
before accepting the challenge and returning an answer. A shorter caller or
handshake deadline still applies. This is a local limit, not a wire timeout.

`RetryPolicy.AuthRetry` controls peer `AUTH_FAILED` handling. The zero-value
`AuthRetryNone` remains terminal. `AuthRetryInteract` permits bounded retries
using fresh credentials or interactive callbacks; `AuthRetryNoInteract` reuses
credentials already acquired for that sequence and never starts new
credential, OTP or web prompts. An authentication sequence has independent
finite auth-retry and challenge-prompt budgets (up to four each, including
CR_TEXT and web handoffs across failed transports), even with
`UnlimitedAttempts` network retries. Documented temporary failures
`AUTH_FAILED,TEMP[backoff N,advance no|addr|remote]: ...` honor the server
minimum backoff without shortening it, reject hints exceeding the configured
`MaxBackoff`, and use the existing candidate/endpoint order for address or
remote advancement. A same-address retry uses only the last numeric peer.
When a custom dialer hides the destination and no explicit resolver supplied a
numeric candidate, the client declines that retry. A different address also
discards cached callback credentials and static OTP responses. This client
uses the current address by default for TEMP, advances within the current
remote for addr and advances to the next configured remote for remote.
SESSION clears cached credentials. Unattended mode stops if fresh interaction
would be required. See the [AUTH_FAILED wire draft](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html#name-auth_failed). TLS identity, certificate, cryptographic policy,
malformed negotiation, cancellation and transport failures are never classified
as retryable authentication failures. Attempt reports and events retain only
redacted codes and delays; peer reasons, prompts, credentials, tokens and
callback errors never appear in diagnostics or logs.

A server-issued `auth-token` and an optional token username are scoped
to the session. A username from the initial push or dynamic CRV1 username
change is held as token metadata until a token is installed. Live refreshes
must include a token, and the installed token takes precedence on rekey.
Expired tokens (`AUTH_FAILED,SESSION:`) are never resubmitted: without auth
retry the failure is terminal; with an explicit retry mode a new connection
reacquires permitted credentials. An explicit new connection reacquires
credentials according to the configured policy. Peer text and callback
errors are omitted from diagnostics, events and logs.
[Wire draft](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html#name-control-channel-messages) · [OpenVPN management protocol](https://github.com/OpenVPN/openvpn/blob/master/doc/management-notes.txt)

Set `Authentication.WebAuth` to opt into one HTTPS `WEB_AUTH` or standalone
`INFO_PRE,OPEN_URL` handoff during pending authentication. When enabled, the
client advertises `IV_SSO=...webauth,openurl...`; it is not advertised for
other configurations. Both message forms are validated with the shared HTTPS
URL policy (HTTPS only, no userinfo, bounded length, no controls/backslash/
fragment), and `integrations/webauth.New` supplies the configured login
origin, callback path and one-use state policy. The core waits for the
verified VPN server's result and never launches a browser, fetches a URL or
exchanges SAML assertions. A successful callback only completes the local
handoff; the session becomes active only after authenticated server
confirmation and successful negotiation. Open handoffs are bounded per
authentication sequence and by the configured pending deadline.

The integration is tested with a mock provider. Provider-specific
profiles, AWS's CRV1 SAML flow, deferred rekey prompts, proprietary
loopback endpoints, implicit token extraction and `WEB_AUTH` proxy or hidden
webview modes remain unsupported. Evaluate provider-specific protocols with
a mock IdP or an authorized lab.
[OpenVPN web authentication](https://github.com/OpenVPN/openvpn-rfc/blob/master/webauth.md) · [OpenVPN 3 Core](https://openvpn.github.io/openvpn3/)

## Resolution and shutdown

A verification failure while opening a TLS proxy connection is a
terminal certificate error reported at the dial stage. A retry budget,
including unlimited retry, does not authorize trying another VPN
endpoint through an untrusted proxy.

The default direct socket dialer delegates the initial hostname lookup to
Go's native dialer, preserving Happy Eyeballs and its shared dial
deadline. After a successful native TCP socket, the client records the
actual connected peer IP. If a later retry is eligible after a post-dial
network or timeout failure, it resolves a fresh bounded candidate list
and starts after that peer. The remaining dial deadline is shared across
those numeric candidates so one unreachable address cannot consume it
all. UDP first-dial behavior and custom/proxy delegated resolution are
unchanged. A custom `client.Resolver` supplies ordered addresses per
attempt as before. The client filters by `tcp4`/`udp4`, `tcp6`/`udp6` or
source address family and excludes unspecified, multicast and IPv4
limited broadcast destinations. Literal remotes use this same destination
policy. The client deduplicates and considers up to 16 addresses. TLS
server identity and SNI remain the configured values while numeric
candidates are dialed.
A resolver lookup never changes the configured TLS server name or the
reported endpoint. `ResolveRetry` bounds retries within the dial deadline
and `ResolveUntilDialDeadline` uses the whole deadline. Local address and
port binding use the built-in dialer. Supplying local bind settings with
a custom dialer is a configuration error. Native sockets use the actual
connected IP family in OpenVPN's option consistency record. A custom
transport can expose its VPN peer through `PeerIP() netip.Addr`.
Proxy streams leave the actual VPN address unspecified.

`Client.Close` sends a single TLS-protected `EXIT` when the UDP client
opts in and the authenticated push negotiates `cc-exit`. The reliable
acknowledgment wait is bounded to 250 ms. A dead peer or a concurrent
rekey still permits cleanup. Cancellation of `Connect` and `Run` retains
its existing immediate teardown path. [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) · [Control protocol flags](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html#name-protocol-flags)

## Runtime cryptographic policy

TLS-backed clients check the runtime availability of the protocol's
nonce-taking AEAD constructors before dialing. Explicit offers containing
an unavailable algorithm fail with `CodeConfig` (field `data ciphers`);
default offers retain supported algorithms in their original order and
fail if none remains. Go's `fips140=on` is not equivalent to
`fips140=only`. The current DATA_V2 implementation cannot operate in
strict FIPS-only mode with the tested Go toolchains: GCM with an
application-supplied nonce and ChaCha20-Poly1305 are refused.
This is not a FIPS certification claim; the implementation never bypasses
runtime policy or substitutes a different on-wire nonce format.

## Inner packet size and MSS

The effective inner ceiling is the smallest of the outer frame budget
minus the 24-byte DATA_V2 AEAD overhead (or the fragment reassembly
bound), an explicit local `TunnelMTU` when set, and an accepted
authenticated pushed `tun-mtu` when present. The standard 1500-byte value
applies only when neither a local nor a pushed MTU is present. A pushed
value can therefore raise the effective ceiling above 1500 when the frame
budget permits it, but it cannot override an explicit local cap or a
smaller frame. An explicit local value is never silently clamped to 1500.
Native UDP sockets cap the outer budget at 65,507 bytes for IPv4 or 65,527
for ordinary IPv6; TCP retains the 65,535-byte frame limit. These are
absolute ceilings, not path MTU guarantees. Custom packet transports
retain their configured limit unless they expose a smaller positive
`PacketSizeLimit() int`. The legacy UDP fragment path budgets each
encrypted fragment separately, including its four-byte fragment header.
The inner limit is bounded by the configured packet limit and 32 aligned
fragment payloads. Subtract one byte per whole packet from the available
wire capacity for `comp-lzo no` or `compress stub`, including when
fragmentation is disabled. Valid TUN packets incur no `stub-v2` overhead.
A configured IPv6 tunnel
requires a ceiling of at least 1280. `ControlInfo.Tunnel.MTU` and
`ControlInfo.MaxTunnelPacketSize` both report the same effective inner
ceiling. Packets above that ceiling are dropped by forwarding. Oversized
inbound ciphertext is still subject to the hard transport limit. The data
channel authenticates received packets before treating any packet as IP
traffic or considering it for liveness. Inbound packets over the inner
limit are discarded.

The initial key method advertises the explicit local cap, or 1500 when no
local MTU is configured, bounded by the frame budget. A soft-reset rekey
reuses that initial proposal and the previously accepted push; it does not
renegotiate a live MTU. The active effective ceiling therefore remains
stable across data generations.

The adapter host provisions its TUN MTU and handles path MTU
discovery, ICMP and fragmentation. For UDP over a path without outer
fragmentation, start with the path MTU minus 52 bytes for IPv4 or 72 bytes
for IPv6 (outer IP, UDP and DATA_V2 headers with no IP extensions).
For example, an outer MTU of 1500 yields an inner ceiling of 1448 or
1428 bytes. TCP transport adds a two-byte frame length and uses the
outer TCP stack's segmentation and PMTU handling.

Set `client.Endpoint.MSSFix` to a `tunnel.MSSFix` to lower existing TCP
MSS options on complete SYN and SYN-ACK packets in both directions for
any client tunnel adapter. The zero value and profiles without `mssfix`
preserve packet contents. [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/)

| Profile | Mode | Meaning of Max |
|---|---|---|
| `mssfix 0` | `MSSDisabled` | Zero disables this endpoint policy. |
| `mssfix N` | `MSSPayload` | UDP payload including the encrypted OpenVPN frame. |
| `mssfix N mtu` | `MSSMTU` | Full UDP datagram including the base IP header. Subtract 28 bytes on IPv4 and 48 on IPv6 before accounting for OpenVPN. |
| `mssfix N fixed` | `MSSFixed` | Inner IP size on UDP or TCP. |

A bare directive uses the configured `fragment` payload limit or
`1492 mtu`. UDP-derived modes subtract 24 bytes for DATA_V2 or 21 for
DATA_V1, one byte for uncompressed LZO or swap stub framing, and four
bytes for fragmentation. Plain TUN and stub-v2 use no marker byte. They also respect the aligned single
fragment limit. TCP transport rejects UDP-derived modes. A custom UDP
transport that conceals the peer family should specify `udp6` for IPv6.
Allow separately for proxy headers and IP extensions.

Limits above 65535 or leaving less than 68 bytes of inner budget are
invalid. Each connection caps its result at the effective inner MTU,
then subtracts 40 for inner IPv4 or 60 for inner IPv6. Optional headers
are excluded per RFC 6691. This policy never increases an MSS or adds
a missing option. It leaves IP fragments, authenticated TCP headers and
malformed option lists alone. Adjusting the MSS leaves the tunnel MTU
and non-TCP traffic unchanged.

`xray.Options.MSSMTU` or `ovpn-xray -mss-mtu` independently lowers existing
TCP MSS options on complete IPv4 and IPv6 SYN and SYN-ACK packets in
both directions. The adapter uses the lower of that ceiling and the
generation's known MTU and updates the TCP checksum. If both policies
apply, the lower ceiling wins. Fragments and TCP
authentication options are left intact. [RFC 1191](https://www.rfc-editor.org/rfc/rfc1191) · [RFC 8201](https://www.rfc-editor.org/rfc/rfc8201) · [RFC 6691](https://www.rfc-editor.org/rfc/rfc6691)

## Session expiry

Set `client.Config.SessionTimeout` for an absolute limit and
`InactiveTimeout` with optional `InactiveBytes` for an activity threshold.
Use whole seconds through 4294967295. Zero disables the corresponding
local timer. A positive byte threshold needs a positive interval.
The authenticated initial push can request the same limits via
`session-timeout` and `inactive`, subject to pull filters. Local and
peer inactivity windows are independent. The first expiry ends the session.

Timers begin when the data channel opens. Each window restarts when
combined successful outbound and accepted inbound tunnel bytes reach its
threshold. Excess bytes do not carry over. Control messages, keepalives,
rejected packets and key rotations do not count. The existing maintenance
tick checks expiry, so delivery of the terminal error can lag the deadline.
A late packet cannot restart an expired window. Soft resets preserve
the timers. A new connection gets new windows. `Run` returns
`client.CodeSessionExpired` without failover or an automatic retry.
