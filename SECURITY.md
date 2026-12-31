# Security Policy

## Project status

Automated hardening and CI checks cover the TLS client, experimental server,
data channel, profile loader, reconnect, standalone CLI/host adapters,
fuzzing, race detection, and dependency vulnerability/license checks
([Hardening evidence](docs/HARDENING.md)).

No independent third-party security audit is claimed. Passing automated CI or
hardening checks does not constitute a formal security audit or production
certification. Private vulnerability reporting remains available below.

## Reporting a vulnerability

Use the repository's private GitHub Security Advisory path when it is
available: <https://github.com/HamedSanaei/openvpn-go/security/advisories/new>.
Include the affected revision, platform, impact, reproduction outline and the
smallest sanitized evidence needed to investigate. Do not publish exploitable
details in a public issue before maintainers have had a reasonable opportunity
to investigate and coordinate a fix.

Never send credentials, private keys, unredacted VPN profiles or real customer
traffic. If private reporting is unavailable, open a minimal public issue asking
for a private contact channel without disclosing the vulnerability details.

## Supported versions

Security fixes are developed against the current `main` branch and the latest
published release. Older commits, unreleased branches, optional adapters and
historical lab evidence may not receive backports. A green unit-test or CI
run does not create a formal security audit or security certification.

## Scope

Useful reports include authentication or certificate-verification bypasses,
replay or rekey state confusion, packet injection, unsafe profile material
handling, credential disclosure, unbounded resource use reachable from
untrusted input, and transport or cancellation bugs with security impact.
Configuration mistakes in an embedding application, operating-system routing
and firewall policy, third-party VPN providers, and optional adapters are in
scope only where this repository's code contributes to the issue.

## Security priorities

- Authenticate the server certificate chain and server identity by default.
- Never make insecure TLS verification the implicit fallback.
- Treat profile files and network packets as untrusted input.
- Bound packet sizes, queues, retries, parsing depth and memory use.
- Enforce replay protection on control and data channels.
- Avoid logging credentials, private keys, session keys or raw authentication payloads.
- Reject unsupported security-sensitive directives rather than silently ignoring them.
- Keep cryptographic operations in reviewed standard libraries or established cryptographic packages.
- Run race detection, fuzzing, static analysis and dependency vulnerability checks before releases.

## Disclosure

A release is not considered security-reviewed merely because its tests pass. Each release candidate must complete the security checklist in docs/SECURITY_MODEL.md and docs/TEST_STRATEGY.md.
