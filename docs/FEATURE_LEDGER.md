# Protocol feature and provenance ledger

Observations are scoped to the pinned references and named tests.
Community 2.6.23 remains the primary server baseline. OpenVPN 3 Core
3.11.8 is an independent executable in the differential and performance
labs. The project implements protocol behavior from public specifications
and independently authored fixtures. [Provenance ledger](PROVENANCE.md) · [Review boundaries](CLEAN_ROOM.md)

| Feature | Public reference and version | Observed behavior | Local status and test |
|---|---|---|---|
| TLS 1.2 and 1.3, key method 2, exporter, DATA_V2 | [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) · [Wire draft](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html) | 2.6.22 and 2.6.23 validate the classic AEAD path over TCP and UDP. Core 3.11.8 matches the generated differential cases. | Supported. `TestControlOpenVPN26`, `TestDataOpenVPN26`, `TestOpenVPN3Differential`. |
| tls-auth, tls-crypt and tls-crypt-v2 cookies | [Community 2.6.23 release](https://github.com/OpenVPN/openvpn/releases/tag/v2.6.23) · [Wire draft](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html) | Pinned Community fixture accepts the documented protection modes and forced cookies. | Supported in the two transports. `TestControlOpenVPN26`, `TestDataOpenVPN26`. |
| Certificate pins, CRLs, external signing | [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) · [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) | A 2.6.23 peer with synthetic credentials verifies after pin rotation. A revoked or wrongly named peer is rejected. | Additive trust policy, verified issuer CRLs, caller-owned signer. `TestServerTrustAndExternalIdentity`, `TestCRLChecksVerifiedChain`. |
| Pending auth and token refresh | [OpenVPN management notes](https://github.com/OpenVPN/openvpn/blob/v2.6.23/doc/management-notes.txt) · [Web authentication draft](https://github.com/OpenVPN/openvpn-rfc/blob/master/webauth.md) | Community 2.6.23 exchanges text challenges, rejects expired tokens and accepts a new login. Web handoff uses mock callbacks. | CR_TEXT, verified token updates and opt-in HTTPS handoff. `TestDeferredTextAuthentication`, `TestExpiredTokenAndReauthentication`, `TestBrowserCallback`. |
| UDP notification, MTU and repeated rekey | [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) · [Wire draft](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html) | 2.6.23 observes EXIT followed by server cleanup. Large IP datagrams obey the active effective MTU. | Supported modern negotiated variants. `TestNegotiatedUDPExit`, `TestTunnelPacketMTU`, `TestLossySessionSoak`. |
| TCP proxies | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html#name-connect) · [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928) · [RFC 1929](https://www.rfc-editor.org/rfc/rfc1929) | Local controlled proxies verify CONNECT and SOCKS5 framing, credentials, and refusal handling. | Opt-in adapter. `TestProxyTCPAdapters`, `TestProxyFailureAndCancellationAreRedacted`. |
| Community 2.7 epoch negotiation | [Community 2.7.9](https://github.com/OpenVPN/openvpn/releases/tag/v2.7.9) · [Wire draft](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html) | Community negotiates epoch between compatible peers. Its classic path is independently exercised against Go. | Classic path supported. Unadvertised epoch is rejected. `TestCommunity27EpochPolicy`. |
| Historical 2.4.12 and 2.5.11 peers | [Community release support](https://community.openvpn.net/Pages/Supported%20versions) · [2.6 transition notes](https://github.com/OpenVPN/openvpn/blob/v2.6.23/Changes.rst) | The tested older peers omit the exporter and may omit cipher negotiation. | Deliberately fail closed. `TestLegacyCommunityAEADPolicy`. |
| RouterOS CHR 7.25.2 x86_64 fixed AEAD | [RouterOS OpenVPN documentation](https://help.mikrotik.com/docs/spaces/ROS/pages/2031655/OpenVPN) · [Fixed-AEAD ADR](adr/0009-fixed-aead-compatibility.md) | TCP and UDP with AES-128-GCM and AES-256-GCM verify TLS 1.2 identity, packet traffic, reconnect and rekey. | Explicit endpoint policy, classic key method 2 and `DATA_V2`. Physical validation is pending. [CHR matrix](EXTERNAL_INTEROP.md#mikrotik-routeros). |
| Proton VPN manual profiles | [Proton manual OpenVPN setup](https://protonvpn.com/support/linux-openvpn) · [Community 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) | Twelve private TCP/UDP exports passed gateway traffic and reconnect using verified TLS 1.3, AES-256-GCM and exporter derivation. | Explicit provider import with independently provisioned exact identity and caller-enabled password authentication. `TestProtonManualImport`, `TestOptionalClientIdentityOpenVPN26`. [Live evidence](EXTERNAL_INTEROP.md#proton-vpn). |
| Proton VPN Country and Secure Core | [Proton export types](https://protonvpn.com/support/vpn-config-download) · [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) | 25 exports verified numeric IP SAN, gateway traffic and reconnect. Representative TCP and UDP profiles in each group passed tunnel-bound DNS and HTTPS. | Explicit IP-SAN import and per-remote initial poll deadline. `TestProtonVPNNumericRemoteImport`, `TestServerPollTimeoutIncludesDialAndFailsOver`, `TestProtonVPNIPIdentityOpenVPN26`. [Live evidence](EXTERNAL_INTEROP.md#country-and-secure-core-exports). |
| Access Server 3.2.4 and other provider profiles | [Access Server client profiles](https://openvpn.net/as-docs/v3/using-the-client-web-ui/) | Tested Access Server exports request a policy-disabled cipher. Windscribe and ExpressVPN qualification remain pending. | No compatibility claim. [External profile results](EXTERNAL_INTEROP.md#provider-and-access-server-profiles). |
| Linux offload | [Linux ovpn netlink ABI](https://docs.kernel.org/netlink/specs/ovpn.html) · [Community 2.7.9 DCO](https://github.com/OpenVPN/openvpn/blob/v2.7.9/README.dco.md) | The comparison uses userspace exclusively and records no kernel measurements. | Evaluated in [ADR 0008](adr/0008-linux-data-offload.md). `TestComparativeBenchmark` tags userspace in its output. |
| Client and server role boundaries (A01) | [Wire draft](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html) · [ADR 0011](adr/0011-server-boundaries.md) | Independent TLS 1.2/1.3 vectors in both directions, with client parity against Community 2.6.23 and 2.7.9. | Configuration contract and dependency guard. `TestProductionImports`, `TestIndependentExporterAndDataVectors`, `TestPeerKeyOwnership`. |
| Experimental single-session server (A02) | [Wire draft](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html) · [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) · [ADR 0011](adr/0011-server-boundaries.md) | Official Community 2.6.23 and 2.7.9 clients passed all 12 combinations each (TCP/UDP, TLS 1.2/1.3, three AEAD ciphers) with bidirectional IPv4 payloads; 2.6.23 untrusted-client rejection passed on TCP/UDP. Go client to Go server tests cover the same matrix. | Experimental bounded slice only. Plain outer control, certificate-only, fixed IPv4/MTU/timers, no rekey or multi-client policy. `TestNativeServerOpenVPN`, `TestNativeServerOpenVPNRejectsUntrustedClient`, `TestBasicTCPAndUDPForwarding`, `TestServerRejectsUnauthorizedTLSAndAcceptsNextCandidate`, `TestServerUDPReacksDeliveredControlAndPreservesOrder`, `TestStalledWriteTimesOutAndDeadPeerExpiresUnderBackpressure`. |

Production or multi-client server operation, TAP, insecure data ciphers,
compression, native platform packaging and implicit downgrade remain outside
the supported core; the A02 server package remains an experimental
single-session slice.
Use the separate compatibility
matrix for mode and platform detail. [Compatibility matrix](COMPATIBILITY_MATRIX.md)

## Review cadence

Review the upstream releases and security advisories monthly and before
each release. The monthly workflow saves public release and advisory
metadata as a review artifact. The maintainer compares it against the
exact references in this ledger and the release inventory, records any
impact and resulting tests, and keeps past observations tied to their
original versions. Update a pin only after reviewing the release
integrity and license terms and rerunning relevant independent
tests. Handle public security updates through the existing disclosure
and release process. [Upstream review workflow](../.github/workflows/upstream-review.yml) · [OpenVPN security advisories](https://openvpn.net/security-advisories/) · [Release approval policy](RELEASE.md)
