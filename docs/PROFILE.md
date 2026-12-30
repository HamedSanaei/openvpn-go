# OpenVPN profiles

Use `profile.Parse` to validate an OVPN profile and prepare a
`client.Config` for `client.New`. Both calls run before any network
connection. The embedding application owns the reader and any `os.Root`.
It can set a custom dialer or change an endpoint's expected TLS server
name before constructing the client.

~~~go
func loadProfile(path string) (*client.Client, error) {
    file, err := os.Open(path)
    if err != nil {
        return nil, err
    }
    defer file.Close()

    cfg, warnings, err := profile.Parse(file, profile.Options{})
    for _, warning := range warnings {
        log.Print(warning)
    }
    if err != nil {
        return nil, err
    }
    return client.New(cfg)
}
~~~

The inspection command prints a redacted summary and line-numbered warnings.
A dash reads the profile from standard input. An explicit root authorizes
file references.

~~~sh
go run ./cmd/ovpn-inspect client.ovpn
go run ./cmd/ovpn-inspect -root ./materials client.ovpn
go run ./cmd/ovpn-inspect -capabilities client.ovpn
~~~

`profile.Inspect`, `profile.InspectWithOptions`, and
`ovpn-inspect -capabilities` enumerate directive capabilities before parsing
material. The report uses stable `supported`, `ignored`, `rejected` and
`policy-disabled` values in deterministic ascending one-based line order,
bounded to 4,096 entries. Unknown names and all raw arguments stay out of the
report. A rejected inline block is skipped as material. When an inline block,
skipped section, or `<connection>` block is unterminated, `InspectWithOptions`
sets `Report.Incomplete = true`, records a `rejected` (`invalid_syntax`) entry
in `Report.Entries`, and returns `err == nil`. When the 4,096-entry limit is
exceeded, `InspectWithOptions` sets `Report.Incomplete = true` and returns a
redacted `limit_exceeded` `Diagnostic` as `err` alongside the 4,096 collected
entries (`ovpn-inspect -capabilities` writes that bounded JSON report to
`stdout`, prints the diagnostic to `stderr`, and exits `1`). The JSON command
also returns a failing exit status for rejected, disabled, or incomplete
reports.

Inspection shares the directive policy with `Parse`. With generic capability
or trust options, it also checks unauthorized references and endpoint policy
without opening files. `Parse` checks required material, credentials and
PEM/key contents. Embedders that want a
multi-diagnostic preflight should pass the same `profile.Options` to
`InspectWithOptions` (for line-ordered directive findings) and then call strict
`Parse` (for final validation and `client.Config` construction), displaying
only the redacted `Report` entries and `Diagnostic` values.

## Directive registry

Use one directive per line. The parser supports UTF-8, an optional BOM,
LF and CRLF, single or double quoted arguments and OpenVPN backslash
escaping outside single quotes. A leading `--` is optional. A `#` or
`;` at an argument boundary starts a comment. Inline block tags occupy
their own lines.

| Directive | Accepted arguments and behavior |
|---|---|
| `client` | Enables TLS client mode and authenticated push. |
| `tls-client`, `pull` | Together equivalent to `client`. |
| `pull-filter` | One of `accept`, `ignore` or `reject`, followed by a literal option prefix. Quote spaces, including trailing ones. Repeat up to 128 times at global scope. See [ordered filters](TUNNEL.md#ordered-pull-filters). |
| `route-nopull` | No arguments. Suppress route and DNS metadata across all remotes, preserving interface addresses and MTU. |
| `dev` | `tun` or a numbered TUN name such as `tun0`. The embedding application supplies the tunnel. |
| `dev-type` | Optional explicit `tun`. |
| `remote` | `host [port [proto]]`. Use a DNS name or an unbracketed IP address and a numeric port from 1 to 65535. |
| `<connection>` | Contains exactly one `remote` and optional connection settings. |
| `proto` | `udp`, `udp4`, `udp6`, `tcp`, `tcp4`, `tcp6`, or `tcp-client`, `tcp4-client`, `tcp6-client`. |
| `port`, `rport` | Numeric remote port from 1 to 65535. With `bind`, `port` also sets the default source port. |
| `remote-random` | Shuffle the complete list once at `client.New`. `profile.Parse` returns declared order. |
| `ca` | Relative PEM certificate bundle path or `<ca>` block. Required. |
| `cert` | Relative PEM client certificate chain path or `<cert>` block. Required with `key`, except when password-only authentication is explicitly authorized. |
| `key` | Relative PEM client private key path or `<key>` block. The unencrypted key must match the certificate. Omit it when the caller supplies `profile.Options.Identity`. |
| `auth-user-pass` | Relative path, `<auth-user-pass>` block, or bare directive with `profile.Options.Credentials` or `profile.Options.Authentication.Credentials`. Material contains exactly the username and password on separate lines. Their surrounding spaces are preserved. In the inline form a line matching `</auth-user-pass>` after trimming spaces or tabs closes the block. Other tag-like values are literal credentials. |
| `auth-nocache` | With `auth-user-pass`, requires bare `auth-user-pass` and a caller credential callback. The client retains no callback password between handshakes. |
| `static-challenge` | `prompt echo` (`echo` is `0` or `1`) in the form `static-challenge "Enter OTP" 0`. Requires `auth-user-pass`, a caller `profile.Options.Authentication.Challenge` callback, and a nonempty bounded prompt. Duplicate declarations conflict. The client sends `SCRV1:<base64-password>:<base64-response>` only for fresh credentials without a valid session token; the encoded field is bounded by key-method limits. |
| `auth-retry` | `none`, `interact` or `nointeract`; default `none` preserves terminal authentication failure. `interact` permits bounded fresh credential/challenge retries; `nointeract` permits bounded retries without new interactive prompts. Combining it with `auth-user-pass` and `auth-nocache` is a conflict. Duplicates conflict. Total local retry limits still apply. |
| `tls-auth` | Relative Static Key V1 path with optional direction `0` or `1`, or `<tls-auth>` block. |
| `tls-crypt` | Relative Static Key V1 path or `<tls-crypt>` block. |
| `tls-crypt-v2` | Relative wrapped client PEM key path or `<tls-crypt-v2>` block. |
| `key-direction` | `0` or `1` for `tls-auth`. Omission allows bidirectional mode. Explicit directions on `tls-auth` and `key-direction` must agree within the same scope. Either form in a connection block takes precedence over an explicit inherited direction. |
| `auth` | `SHA1`, `SHA256`, `SHA384` or `SHA512`, case-insensitive. Selects the OpenVPN auth digest, including the HMAC for `tls-auth`. The default is `SHA1`. |
| `data-ciphers` | Ordered, colon-separated subset of `AES-256-GCM`, `AES-192-GCM`, `AES-128-GCM` and `CHACHA20-POLY1305`, with each cipher listed at most once. Omission offers the existing default `AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305`; `AES-192-GCM` is available only when listed explicitly. Under `Options.ClassicKM2`, ChaCha20-Poly1305 is rejected, omission offers `AES-256-GCM:AES-128-GCM`, and a repeated `data-ciphers` or `ncp-ciphers` declaration conflicts. Outside classic mode, repeated modern `data-ciphers` declarations retain last-valid-assignment behavior. |
| `ncp-ciphers` | Legacy alias for `data-ciphers`, enabled only by `Options.ClassicKM2`. Same ordering, uniqueness and classic AEAD rules; within classic mode it cannot be repeated or combined with another cipher-list directive. |
| `data-ciphers-fallback` | Single `AES-256-GCM`, `AES-192-GCM` or `AES-128-GCM` cipher, enabled only by `Options.ClassicKM2`. It must be present in the effective classic offer and duplicates conflict. When configured, it is advertised as the classic key-method-2 cipher option hint without changing the ordered `IV_CIPHERS` offer. It is selected only when an authenticated classic peer pushes no cipher and the peer's key-method-2 option hint matches; a valid pushed cipher always wins and unsupported or duplicate pushed ciphers never fall back. |
| `cipher` | A single supported AEAD produces an `ignored_directive` warning. Configure the negotiated offer with `data-ciphers`. |
| `compat-fixed-aead` | Explicit fixed `AES-128-GCM` or `AES-256-GCM` for one remote. Selects the concise server key-method-2 reply, classic derivation and DATA_V2 for that endpoint. Requires a client certificate and plain outer control with verified TLS. Conflicts with `Options.ClassicKM2`. |
| `remote-cert-tls` | `server`. Requires the Digital Signature bit in leaf Key Usage and TLS server Extended Key Usage. |
| `remote-cert-ku` | Requires an explicit Digital Signature key usage. Optionally provide one to three distinct nonzero two-digit hex masks. All bits in at least one mask must be present. |
| `remote-cert-eku` | Requires explicit TLS server authentication and the specified leaf purpose. Accepts a canonical dotted OID up to 128 bytes except the wildcard `2.5.29.37.0`, or the server and client names below. |
| `tls-groups` | One of `secp256r1` (also `prime256v1` or `P-256`), `secp384r1` (`P-384`), `secp521r1` (`P-521`) or `X25519`. See [TLS restrictions](#tls-restrictions). |
| `tls-cipher` | Colon-separated allow-list for TLS 1.2 control suites. Conflicts with `tls-version-min 1.3`. |
| `tls-cert-profile` | Only `preferred`. Restricts signature hashes and public keys throughout the certificate chain. |
| `peer-fingerprint` | SHA-256 leaf fingerprint with 32 colon-separated hex octets, a relative file path, or an inline block with one fingerprint per line. Up to 32 distinct pins are accepted across all declarations. |
| `crl-verify` | Relative file path or inline block containing PEM X.509 CRLs in complete issuer list format. |
| `verify-x509-name` | `value [subject\|name\|name-prefix]`, with `subject` as the default. See identity policy below. |
| `tls-version-min` | `1.2` or `1.3`, optionally followed by `or-highest` on a recognized version. Defaults to TLS 1.2. |
| `tls-version-max` | `1.2` or `1.3`. Defaults to TLS 1.3. |
| `allow-compression` | `no`. |
| `nobind` | Requests the default ephemeral local socket. |
| `bind`, `local`, `lport` | Bind the built-in socket. `local` accepts an IP literal and `lport` a numeric source port. Explicit `bind` uses source port 1194 if neither `lport` nor `port` sets it. Binding conflicts with `nobind` in the same scope. |
| `disable-dco` | Requests the standard userspace data path. |
| `persist-key`, `persist-tun` | Accepted with an `ignored_directive` warning. The library owns session keys and the caller manages the tunnel. |
| `resolv-retry` | DNS retry budget of 0–120 seconds. Zero disables DNS retries. `infinite` and omission retry DNS until the dial deadline or cancellation. |
| `connect-timeout` | Alias for `server-poll-timeout`. The last assignment in a scope wins. |
| `server-poll-timeout` | Per-remote deadline in seconds, 1–300, covering dialing and the initial OpenVPN control response. The handshake and authentication use their existing deadlines after that response. |
| `connect-retry` | Initial and optional maximum retry delay ceilings in seconds, 1–300. Defaults to 1 and 300 seconds. An omitted maximum uses 300 seconds. Uses the client retry policy's jitter. |
| `connect-retry-max` | Number of visits per remote in rotating order. The total per sequence must be at most 1024. Omission allows retries until canceled or a terminal failure occurs. |
| `session-timeout` | End the established session after the given number of seconds, including time spent rekeying. |
| `inactive` | Seconds and optional minimum combined inbound and outbound tunnel bytes. A zero byte count means any user packet restarts the timer. |
| `ping-timer-rem` | The client already waits for a remote before starting its ping timers. No argument. |
| `hand-window` | Initial TLS/control deadline and rekey deadline in seconds, 1–300. |
| `reneg-sec` | Client timer-driven rekey interval in seconds, 1–86400. Zero disables the timer. The key usage limit and peer resets still trigger rekey. |
| `reneg-bytes` | Request an earlier rekey after this many bytes of data-channel plaintext in a key generation. |
| `reneg-pkts`, `reneg-packets` | Request an earlier rekey after this many encrypted or authenticated packets in a generation. `reneg-pkts` is the [OpenVPN 2.6 spelling](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/). `reneg-packets` is a local alias. |
| `explicit-exit-notify` | Optional count from 0–255, default 1. A positive value enables authenticated exit on a capable UDP peer when the application calls `Close`. The count applies to legacy OpenVPN data-channel retransmissions. This client uses the reliable control channel. Authorized legacy UDP fragmentation enables exit notification when omitted, with explicit zero honored in global and connection settings. |
| `tun-mtu` | Inner IP packet ceiling, 68–65535 bytes. See the packet size policy. |
| `mssfix [max [mtu\|fixed]]` | Optional [TCP MSS ceiling](CONNECTION_POLICIES.md#inner-packet-size-and-mss). Omission or zero disables it. A bare directive inherits `fragment` or uses `1492 mtu`. One declaration per scope. A connection can override the inherited policy. |
| `verb` | Levels 0 through 11. Reports `ignored_directive`. |

Configure each usage threshold once at global scope with a decimal unsigned
64-bit value. Omission or zero disables that trigger only. Both directions
count toward each total. The first threshold reached requests a rekey, even
with `reneg-sec 0`. The existing mandatory reserves and hard limits still
apply. See [key accounting](SECURITY_MODEL.md#bounds-and-cryptographic-policy).

Certificate-only imports without `auth-user-pass` leave both caller credential
sources unused. Applications that previously relied on the callback in such
profiles can add a bare `auth-user-pass` directive to authorize it.

Directives outside the registry and the opt-in capabilities below are fatal
errors. This includes server mode, static-key mode, compression, executable
hooks, includes, external verification mechanisms and options that alter
the security policy. `ncp-ciphers` and `data-ciphers-fallback` are also fatal
unless the caller explicitly enables `Options.ClassicKM2`. Known directive
names, such as `compress` and `data-ciphers-fallback`, appear in the
diagnostic. An unknown token is represented by its line and the
`unsupported_directive` code.

## TLS restrictions

These options follow the [Community 2.7 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/)
within the limits of [Go TLS](https://pkg.go.dev/crypto/tls@go1.26.11#Config).
The five additional directives above are global and each may appear once.
They add checks to the configured identity, trust roots, pins, revocation
policy and `remote-cert-tls server`. None can authorize a client-only
certificate as a server. For example, the following policy requires a
signing certificate with an explicit TLS server purpose.

~~~text
remote-cert-ku 80
remote-cert-eku "TLS Web Server Authentication"
tls-cert-profile preferred
~~~

The OpenVPN usage octet uses `80` for Digital Signature, `20` for Key
Encipherment and `08` for Key Agreement. For example, `a0 88` requires
signing and at least one of those two extra usages. Extended purposes
accept `serverAuth` and `clientAuth` as well as the quoted names
`TLS Web Server Authentication` and `TLS Web Client Authentication`.
A client purpose or private OID is an extra requirement alongside server
authentication. Provider modes that require `remote-cert-tls server`
still require that directive.

The `preferred` certificate rules accept SHA-256, SHA-384 and SHA-512
signatures with ECDSA or RSA, including RSA-PSS. RSA keys must be at
least 2048 bits. The checks cover the supplied client chain and one
complete verified server path including the trust anchor. The same
path must pass every applicable CRL check. Other certificate profiles,
including `suiteb`, `legacy` and `insecure`, are unsupported. This
policy uses the manual's certificate criteria without emulating OpenSSL
security levels.

An explicit group restricts the key exchange and ECDSA keys in both
chains. An X25519-only policy requires RSA certificates. Go chooses its
own group order, so ordered lists are unsupported. Selecting a single
group also excludes Go's default hybrid exchanges. Omit this setting
unless the deployment needs a specific group.

The supported TLS 1.2 suites use ECDHE with ECDSA or RSA and one of
AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305. Use OpenSSL names such
as `ECDHE-ECDSA-AES128-GCM-SHA256` or standard IANA names such as
`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (hyphens also accepted). Go
chooses the order within the allowed set. Duplicate suites, expressions,
static RSA exchange, CBC and TLS 1.3 `tls-ciphersuites` overrides fail
import. Go controls TLS 1.3 suites. Explicit X25519 and ChaCha20-Poly1305
controls are rejected when Go FIPS mode is enabled.

Direct callers can use `client.TLSConfig.Policy` with `client.TLSPolicy`.
Use `x509.KeyUsage` constants for masks, a numeric OID for the purpose
and `crypto/tls` constants for the group and cipher suites. The zero
policy retains existing trust checks and Go defaults.

## Import capabilities

Use the same `profile.Options` for profiles exported by different servers.
Choose capabilities according to the deployment. For example, the
following options accept compatibility hints and pin an exact common
name supplied by an administrator through a trusted channel.

~~~go
opts := profile.Options{
    AllowCompatHints: true,
    ServerTrustMode:   profile.ServerTrustCommonName,
    ServerName:        verifiedCommonName,
}
~~~

| Option | Effect |
|---|---|
| `ServerTrustAuto` (default) | Applies the profile's name and fingerprint policy. The remote DNS name or numeric IP supplies the default SAN identity. |
| `ServerTrustCommonName` | Pins the exact `ServerName` and rejects conflicting profile name directives. CA and any fingerprint checks still apply. |
| `ServerTrustRemoteIPSAN` | Requires numeric remotes without a zone or IPv4-mapped IPv6 and verifies each remote's IP SAN. Profile name overrides are rejected. |
| `AllowPasswordOnly` | Authorizes profiles with `auth-user-pass` that omit both client certificate and key. |
| `AllowCompatHints` | Ignores curated export hints and permits `ns-cert-type server` and uncompressed `comp-lzo no` framing. Accepts `reneg-sec` up to 2592000 seconds and caps values above 604800 seconds (7 days) with an `ignored_directive` warning. |
| `AllowCNPrefixFallback` | For `verify-x509-name ... name-prefix`, checks the leaf common-name prefix with a custom CA and required server certificate usage. |
| `AllowLegacyUDPFragmentation` | Permits global `fragment 256..65507` for UDP remotes, with or without `comp-lzo no`. Ordinary TLS identity and credential checks still apply. |
| `AllowStubFraming` | Permits exactly one of `compress stub`, `compress stub-v2` and `comp-lzo no` on UDP or TCP. Never authorizes compression. |
| `ClassicKM2` | Explicitly authorizes classic key-method-2 AES-GCM endpoints for every imported remote, the legacy `ncp-ciphers` alias and `data-ciphers-fallback`. Profile text cannot enable it. It conflicts with provider modes, fixed-AEAD directives and legacy framing, and is rejected in FIPS mode when the client is constructed. |

### UDP fragmentation and uncompressed framing

Both capabilities default to off and require an explicit profile directive.
For example, a profile containing `fragment 1200` and `compress stub-v2`
requires both options above. Configure both peers consistently. The size
limits the OpenVPN UDP payload, excluding IP and UDP headers. The optional
`mtu` suffix, mixed TCP/UDP endpoints with `fragment`, bare `compress`,
`migrate`, active compression and fixed-AEAD or classic KM2 combinations
are rejected. A push may repeat the exact configured uncompressed mode
once. It cannot enable or change framing.

Direct callers set `client.Endpoint.FragmentSize` and independently choose
`StubFraming` (`client.StubFramingV1` or `client.StubFramingV2`) or
`UncompressedLZO`. The deprecated ExpressVPN import retains its separate
certificate, authentication and framing requirements.
[Bounds and wire formats](adr/0010-expressvpn-udp-framing.md#generic-client-framing)

### Classic key-method-2 imports

`Options.ClassicKM2` is a caller-owned security decision for trusted legacy
peers. It preserves the strict default: without it, `ncp-ciphers` and
`data-ciphers-fallback` remain policy-disabled. It cannot be combined with
Proton, ExpressVPN, Access Server or Pritunl import modes, `compat-fixed-aead`
or `compat-fixed-aead-v1`, `fragment`, `comp-lzo`, `compress`, or the ExpressVPN framing
policy. `InspectWithOptions` uses the same policy as `Parse` and reports
invalid cipher lists, duplicate declarations, excluded fallbacks and conflicts
at their directive lines.

The effective classic offer defaults to `AES-256-GCM:AES-128-GCM`, accepts an
explicit `AES-192-GCM` entry, and rejects ChaCha20-Poly1305, CBC and duplicate
entries. A `data-ciphers-fallback` value must be present in that offer. When
configured, the client advertises it as the classic key-method-2 cipher option
hint alongside the unchanged ordered `IV_CIPHERS` offer. After authentication,
it selects that fallback only when the peer pushes no cipher and the peer's
bounded key-method-2 `cipher` option matches; a valid pushed cipher always wins
and unsupported or duplicate pushed ciphers never fall back. Repeated
`data-ciphers` or `ncp-ciphers` declarations conflict only under explicit
classic mode; modern `data-ciphers` profiles remain unchanged, keep the prior
last-valid-assignment behavior, and may list `AES-192-GCM` explicitly.

Compatibility hints include `fast-io`, `mute`, `push-peer-info`,
`sndbuf`, `rcvbuf`, `route-delay`, `route-method exe`,
`block-outside-dns`, `ping`, `ping-restart`, `setenv CLIENT_CERT 0`,
printable `setenv UV_ID` and `setenv UV_NAME`, and
`ignore-unknown-option` for `data-ciphers` or `block-outside-dns`.
The exact Linux DNS-hook triplet (`script-security 2`, `up /etc/openvpn/update-resolv-conf`,
`down /etc/openvpn/update-resolv-conf`) is recorded as ignored only
when all three directives are present. The parser rejects partial or
modified triplets. The library never runs the hooks.

`cipher AES-128-CBC` and `cipher AES-256-CBC` are advisory with
`AllowCompatHints`. The same CBC entries are skipped with a warning
in a `data-ciphers` offer that retains a valid AEAD cipher. The data
channel uses AEAD, active compression remains prohibited, and the
[B03 assessment](B03_AES_CBC_ASSESSMENT.md) records the current
**NO-GO** decision for implementing authenticated AES-CBC.

The vendor-specific `Options` fields are deprecated. Existing callers can
keep using them with their original restrictions. For new imports, use
the capability options above. Supply at most one legacy mode and do not
combine legacy vendor fields with generic capability or trust options
(`ValidateImportPolicy`, `InspectWithOptions` and `Parse` all fail closed
with `conflicting_directive`).

| Deprecated vendor option | Vendor-neutral capability replacement |
|---|---|
| `ProtonVPNServerName: cn` | `AllowCompatHints: true`, `ServerTrustMode: ServerTrustCommonName`, `ServerName: cn` (plus `AllowPasswordOnly: true` for password-only exports) |
| `ProtonVPNVerifyIP: true` | `AllowCompatHints: true`, `ServerTrustMode: ServerTrustRemoteIPSAN` (plus `AllowPasswordOnly: true` for password-only exports) |
| `ExpressVPNManual: true` | `AllowCompatHints: true`, `AllowLegacyUDPFragmentation: true`, `AllowCNPrefixFallback: true` (populates `Endpoint.FragmentSize` and `UncompressedLZO` instead of legacy `ExpressVPNFragmentSize`) |
| `AccessServerName: cn` | `AllowCompatHints: true`, `ServerTrustMode: ServerTrustCommonName`, `ServerName: cn` (plus `AllowPasswordOnly: true` for server-locked v2 exports) |
| `PritunlServerName: cn` | `AllowCompatHints: true`, `ServerTrustMode: ServerTrustCommonName`, `ServerName: cn` |

`static-challenge` is a caller-authorized interactive authentication setting:
profile text alone cannot enable interaction, and the callback must be supplied
through `profile.Options.Authentication.Challenge`. It conflicts with
`compat-fixed-aead-v1` and other non-interactive policies. Server
`AUTH_FAILED,CRV1` and temporary `AUTH_FAILED,TEMP` messages are runtime
control messages, not profile directives, and are handled under the configured
`auth-retry` policy.
Static and dynamic challenge responses, credentials and tokens are never
included in diagnostics, Inspector reports or logs. See
[Connection policies](CONNECTION_POLICIES.md#interactive-authentication-and-federation).

## Representative exports

| Profile | Directive inventory and security impact |
|---|---|
| OpenVPN Community 2.6 client example | Remote selection, `resolv-retry` and `nobind` affect connectivity. `persist-key`, `persist-tun` and `verb` are lifecycle and logging hints. CA, client identity, `remote-cert-tls` and optional `tls-auth` affect trust. Commented proxy, privilege and legacy cipher examples are outside the profile policy. [Community example](https://github.com/OpenVPN/openvpn/blob/v2.6.23/sample/sample-config-files/client.conf) |
| Access Server 3.2.4 auto-login and user-locked exports | The lab exports use inline CA, client identity and `tls-crypt-v2`, with TLS 1.3. User-locked includes `auth-user-pass`. These alter credential and control protection policy. The strict parser rejects the legacy `cipher AES-256-CBC` declaration; the opt-in Access Server importer treats it as a warning only, never as an enabled cipher. See [Access Server qualification](ACCESS_SERVER.md). [OpenVPN export types](https://openvpn.net/as-docs/v3/using-the-client-web-ui/) · [Lab observations](EXTERNAL_INTEROP.md#provider-and-access-server-profiles) |
| OpenVPN connection-block examples | Ports, protocol, bind, timeout and retry control endpoint selection. `tun-mtu` and `explicit-exit-notify` control packet sizing and teardown. Control-key directives and key direction remain security-sensitive and are validated for each endpoint. `connect-retry` and `connect-retry-max` configure the client-wide policy in this parser. [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) |

## Access Server import

Set `profile.Options.AccessServerName` to the exact VPN server certificate
common name confirmed independently by the administrator. The CLI equivalent
is `-access-server-name`. This mode requires the server certificate role
and normal CA validation, rejects conflicting name policies, and cannot be
combined with Proton or ExpressVPN import. Supply credentials only for a
profile requiring them, through the existing credential APIs. A server
certificate name must not be learned from an unverified network response.

The opt-in mode recognizes the legacy AES-256-CBC hint without offering
CBC, accepts `push-peer-info` as an advisory warning (only implemented
capabilities are advertised), and permits `reneg-sec` up to 604800 seconds.
Explicit non-AEAD data ciphers and cipher fallback remain rejected.
The default profile timer ceiling stays at 86400 seconds; the direct
client API accepts up to seven days. Peer resets and key-use limits
continue to trigger rekey independently of the timer.

Modern server-locked v2 exports can carry `setenv CLIENT_CERT 0`.
The marker is accepted only with explicit `AllowPasswordOnly` (CLI
`-allow-password-only`), an auth-user-pass directive and no client
identity; other environment directives remain unsupported.

See [live evidence and unsupported modes](ACCESS_SERVER.md).

## Pritunl import

Use the original administrator-provisioned export with
`profile.Options.PritunlServerName` or the CLI flag
`-pritunl-server-name` (both inspection and Xray). Provide the exact
VPN server certificate CN confirmed independently by the administrator;
do not learn it from an unverified connection.

~~~sh
ovpn-inspect -pritunl-server-name "$VERIFIED_CN" "$VPN_PROFILE"
~~~

The mode requires the CA, client identity, server certificate role and
explicit AEAD data offer. The known matching AES-GCM/CBC pairs retain only
GCM, with warnings; CBC-only and conflicting offers remain rejected.
Only `ignore-unknown-option data-ciphers` is accepted as an advisory
hint; arbitrary ignore lists are rejected. UV_ID/UV_NAME, push-peer-info,
mute, bounded local ping and socket buffer hints are ignored with warnings.
Authenticated pushed liveness policy governs the session. Export timers
above seven days and up to 30 days are capped at seven days with a warning.
This mode cannot be combined with the other provider imports, password-only
or fixed AEAD modes. See [real server results](SERVER_INTEROP.md#pritunl-134482259-2026-11-27).

## Remote precedence

With top-level `remote` entries, final `proto`, `port` and `rport` values
set defaults. Explicit `remote` arguments override them. With connection
blocks, each block inherits the defaults at its opening, including control
protection. Inside the block, process `remote`, `proto`, `port` and `rport`
in order. Later settings override earlier settings for the same field.
The supported block directives are `remote`, `proto`, `port`, `rport`,
`bind`, `nobind`, `local`, `lport`, `connect-timeout`, `server-poll-timeout`, `tun-mtu`, `mssfix`,
`explicit-exit-notify`, `key-direction`, `tls-auth`, `tls-crypt` and
`tls-crypt-v2`. A `compat-fixed-aead` entry may be declared once inside
each applicable connection block. At top level it requires exactly one
top-level remote and no connection blocks. An explicit `data-ciphers`
offer must contain just the matching cipher. The legacy `cipher`
directive remains advisory. [Fixed AEAD policy](adr/0009-fixed-aead-compatibility.md)
A block's protection replaces its inherited protection. Conflicting modes
within the same scope are errors. Empty or nested connection blocks and
profiles combining block and top-level remotes are errors. Defaults are
UDP and port 1194. Address-family constraints also apply to IP literals.

This importer gives a block-local standalone `key-direction` precedence
over the direction on an inherited `tls-auth` file. In the pinned
Community 2.6.23 and 2.7.9 configuration traces, that form kept the
file's direction. Both clients recognize the direction supplied with a
block-local `tls-auth` file. Set complementary directions on the two
authenticated peers when migrating profiles that mix these forms.

`client.New` keeps all candidates, with their verification policies and
control keys attached when `remote-random` reorders them. `Connect`
starts at the first candidate and advances on recoverable failure.
Applications configure the retry budget through `client.Config.Retry`.
[Failover and reconnect](LIFECYCLE.md) · [Resolution and packet size policy](CONNECTION_POLICIES.md)

## Identity and material

Trust comes from the profile's `ca` bundle. The default server identity
comes from the configured remote's DNS or IP SAN. A caller can override
that value using `Endpoint.ServerName`. An exact `name` matches one
unambiguous subject common name. An exact `subject` matches the complete
certificate DN in certificate order, for example
`verify-x509-name 'C=US, O=Example VPN, CN=vpn.example.test' subject`.
Use one string attribute per RDN. Common OpenSSL attribute names and
decimal OIDs are accepted. Escape literal commas, plus signs, equal signs
and backslashes with a backslash inside single quotes. A `name-prefix`
checks both the common-name prefix and the normal DNS or IP SAN. All
policies require a valid chain and server TLS purpose.
[Pinning, CRLs and external authentication](CONNECTION_POLICIES.md)

Set `profile.Options.AllowPasswordOnly` together with an
`auth-user-pass` directive to authorize a profile that omits both
`cert` and `key`. The peer must allow password authentication without a
client certificate. `ovpn-inspect` and `ovpn-xray` expose the
`-allow-password-only` switch. Direct Go clients can set
`client.TLSConfig.AllowPasswordOnly` with valid `client.Credentials`.
A single identity field is invalid in either mode. The verified
server CA and identity checks still apply.
[OpenVPN password authentication](https://openvpn.net/community-docs/using-alternative-authentication-methods/)

Use inline material for a standalone profile. For references, supply
`profile.Options.Root` with an `os.OpenRoot` handle to an authorized
material directory, or `profile.Options.Resolver` to open preauthorized
files under equivalent confinement. References use relative paths.
The parser rejects traversal, absolute, drive, UNC and device references,
symlink escapes and non-regular files. Use a root dedicated to profile
material and under the caller's control. The caller owns confinement and
prompt reads when providing a custom resolver.

Profiles and aggregate referenced material are each limited to 1 MiB.
The maximum line length is 64 KiB and the maximum remote count is 64.
Credentials allow up to 4,095 bytes per field. `profile.Diagnostic`
reports a stable code and a one-based line number, or line zero for a
profile-wide error. Fatal failures return a zero configuration. Errors and
warnings omit raw tokens, paths, credentials and key material.

[OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) · [Security requirements](SECURITY_MODEL.md) · [Parser tests](../profile/parse_test.go)

## Proton VPN manual exports

Pass the original export to the application's profile parser with
`Options.AllowPasswordOnly` set and choose one identity policy.
`Options.ProtonVPNVerifyIP` verifies each numeric remote against the
server certificate's IP subject alternative name (IP SAN). It preserves
remote order and `remote-random`, and it rejects profile name overrides.
Use it for Country and Secure Core exports whose certificates cover
their numeric remotes.

`Options.ProtonVPNServerName` remains available for an independently
provisioned exact certificate common name. Both policies require the
exported CA, the server certificate purpose and a bare `auth-user-pass`
line. Supply the separate OpenVPN credentials through
`Options.Credentials` or the application credential callback.

~~~sh
ovpn-inspect -protonvpn-verify-ip \
  -allow-password-only -auth-file "$VPN_AUTH_FILE" "$VPN_PROFILE"
~~~

For a service with a provisioned tunnel address, pass the same three
options to `ovpn-xray` alongside the profile and its ordinary TUN
arguments. Applications that configure a fresh TUN address per session
can use the authenticated generation's tunnel configuration.
Keep the credentials file outside version control. The file has a
username on the first line and a password on the second.

| Option in the export | Proton VPN import policy |
|---|---|
| `setenv CLIENT_CERT 0` | Records an ignored hint. The application must still enable password-only authentication explicitly. |
| `mssfix 0` | Leaves MSS adjustment disabled. The legacy Proton preset still rejects nonzero values. |
| `tun-mtu` | Uses the existing validated per-endpoint MTU policy. |
| `reneg-sec 0` | Uses the existing policy for explicitly disabling timer-driven client rekeys. Peer rekeys and key-usage limits stay active. |
| `block-outside-dns` | Records an ignored Windows-specific hint. The application owns DNS routing and leak prevention. |
| `script-security 2` and the exact `up` and `down` invocations of `/etc/openvpn/update-resolv-conf` | Records the complete three-line group as ignored hints. Other scripts, arguments, paths or incomplete groups are rejected. Use the authenticated VPN DNS settings with a tunnel-bound resolver. |
| `cipher AES-256-GCM` | Remains an advisory directive. The peer negotiates an allowed AEAD cipher with TLS exporter derivation. Fixed AEAD compatibility is unavailable in this import mode. |

Use `ovpn-inspect -capabilities -protonvpn-verify-ip` to see
classifications for numeric-remote import. Use `-protonvpn-server-name`
instead when provisioning an exact certificate common name. The default inspector and
parser retain their strict policy for these options.
[Live results](EXTERNAL_INTEROP.md#proton-vpn) · [Proton manual OpenVPN setup](https://protonvpn.com/support/linux-openvpn)

## ExpressVPN manual exports

Use `Options.ExpressVPNManual` or pass `-expressvpn` to `ovpn-inspect`
or `ovpn-xray` when importing an original trusted Manual Configuration
export. Use the separate two-line OpenVPN credential file through
`-auth-file`, supply `Options.Credentials`, or use the application's
credential callback. `Options.ExpressVPNManual` cannot be combined with
`Options.AllowPasswordOnly` or any other provider import mode
(`ValidateImportPolicy` returns `conflicting_directive`).

~~~sh
ovpn-inspect -expressvpn -auth-file "$VPN_AUTH_FILE" "$VPN_PROFILE"
~~~

~~~go
opts := profile.Options{
    ExpressVPNManual: true,
    Credentials:      &client.Credentials{Username: user, Password: pass},
}
report, inspectErr := profile.InspectWithOptions(bytes.NewReader(ovpn), opts)
// Display rejected/policy-disabled entries from report.Entries, report.Incomplete,
// and any inspectErr (such as limit_exceeded or policy conflict).
if inspectErr != nil {
    return nil, inspectErr
}
cfg, warnings, err := profile.Parse(bytes.NewReader(ovpn), opts)
if err != nil {
    return nil, err
}
return client.New(cfg)
~~~

| ExpressVPN directive | Policy under `Options.ExpressVPNManual` | Policy under generic `Options{}` |
|---|---|---|
| `comp-lzo no` | **Implemented**: required; enables uncompressed LZO stub framing only (never compression). Duplicate is `conflicting_directive`. | **Rejected** (`unsupported_directive`) |
| `fragment <256..65507>` | **Implemented**: required; bounds outer UDP payload and enables authenticated AEAD fragmentation. Duplicate is `conflicting_directive`. | **Rejected** (`unsupported_directive`) |
| `ns-cert-type server` | **Implemented**: maps to TLS server key usage / EKU verification (`RequireServerUsage`). | **Rejected** (`unsupported_directive`) |
| `verify-x509-name <prefix> name-prefix` | **Implemented**: required; checks certificate chain against export CA and CN prefix (`X509CommonNamePrefix`) without requiring a SAN. | **Implemented** (requires matching SAN alongside `name-prefix`) |
| `auth-user-pass` (bare), `<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `key-direction`, `auth`, `tls-client`, `pull`, `dev tun`, `remote` (UDP) | **Implemented**: required (`auth-user-pass` must be bare with external credentials; TCP remotes and file/inline credentials are rejected). | **Implemented** (strict generic rules apply) |
| `mssfix <n>` | Applies the UDP payload ceiling including fragment and uncompressed framing. | Supported on UDP. |
| `fast-io`, `route-method exe`, `route-delay <n>`, `sndbuf <n>`, `rcvbuf <n>`, `cipher <AEAD>`, `persist-key`, `persist-tun`, `verb <0..11>` | **Advisory ignored** (`ignored_directive` warning). The application owns routes and socket buffers. | `fast-io`, `route-method`, `route-delay`, `sndbuf`, `rcvbuf` **Rejected** (`unsupported_directive`) |
| `comp-lzo yes/adaptive`, `compress`, CBC ciphers, `compat-fixed-aead`, `ignore-unknown-option`, `script-security`, `up`/`down`/`route-up`, `plugin`, file/inline `auth-user-pass` | **Rejected** | **Rejected** |

The tested export shape uses UDP, a client certificate and key,
`tls-auth`, `fragment`, and `comp-lzo no`. The client sends and
reassembles OpenVPN fragments inside the authenticated AEAD data channel.
It accepts only uncompressed LZO framing in this import mode. The
numeric fragment limit is the maximum OpenVPN UDP payload in bytes.
Explicit-exit-notify defaults to enabled when omitted, with explicit zero
honored in global and connection settings.
[Live results](EXTERNAL_INTEROP.md#expressvpn)
