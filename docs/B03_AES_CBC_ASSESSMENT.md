# B03 — AES-CBC legacy compatibility assessment

Status: **NO-GO for implementation; AES-CBC remains unsupported.**
Issue: [#244](https://github.com/HamedSanaei/openvpn-go/issues/244) (assessment only, not implemented or closed by this change).
Parent roadmap: [#229](https://github.com/HamedSanaei/openvpn-go/issues/229).

## Decision

Do not add authenticated AES-128/192/256-CBC packet processing now. Retain the
strict AEAD-only data channel, explicit AES-GCM negotiation, and existing
rejection of CBC-only offers. Revisit only if a named authorized deployment
produces a concrete, independently reviewed CBC-only requirement and explicit
independent security approval, in a separate PR. This assessment did not
change cipher registries, packet framing, cryptographic defaults, profile
acceptance rules, or any provider policy.

## Verified demand

The repository and pinned interoperability evidence contain no verified
CBC-only peer requirement:

- The pinned official peers (Community 2.4.12, 2.5.11, 2.6.23 and 2.7.9)
  negotiate AES-256-GCM, AES-128-GCM and, where explicitly authorized,
  AES-192-GCM. B01/B02 qualification demonstrated TLS 1.2/1.3 and classic
  key-method-2 traffic, rekey and fallback without CBC.
- Existing provider compatibility work treats legacy `cipher`/`data-ciphers`
  CBC entries as advisory hints only. Proton, Pritunl, Access Server and
  ExpressVPN imports retain AEAD-only offers; RouterOS CHR qualification uses
  fixed AES-128/256-GCM. Providers do not currently supply an authenticated
  CBC-only peer that fails under the supported AEAD/classic modes.
- Issue #244 contains no concrete peer/configuration evidence, traffic trace,
  business requirement, or independent security approval. A survey of the
  repository's public documentation and existing external-profile records did
  not identify a CBC-only peer that cannot use the supported AES-GCM or
  ClassicKM2 paths.

Without a specific peer requirement, adding CBC would be a speculative
protocol expansion (`YAGNI`) with a large security and maintenance surface.

## Security implications

AES-CBC in OpenVPN's legacy data channel is a separate authenticated-encryption
construction, not a drop-in cipher-registry entry:

- **Authenticated packet processing**: every packet requires HMAC verification,
  explicit IV handling, padding validation and replay-window accounting in the
  correct order. Any mistake can produce plaintext release or oracle behavior.
- **Padding oracle and timing risk**: CBC padding/decryption failures must be
  indistinguishable from HMAC/replay failures and must not expose timing or
  error detail. Returning distinct errors, retrying, logging peer data or
  accepting a packet before authentication would create an oracle. Constant-time
  comparison and strict verify-before-decrypt ordering would have to be proven
  and independently reviewed.
- **IV and replay handling**: IV generation/uniqueness, implicit/explicit IV
  parsing, replay windows, key-ID rollover and rekey transitions must be
  designed and fuzzed independently from DATA_V2 AEAD. The existing DATA_V2
  nonce/AAD/replay code cannot simply be reused for CBC.
- **Downgrade and policy boundaries**: CBC must never be advertised by default,
  inferred from a profile hint, selected after a failed AEAD negotiation, or
  enabled without explicit per-endpoint authorization. Legacy CBC HMAC/SHA1
  combinations would conflict with the strict cryptographic defaults.
- **FIPS/runtime policy**: FIPS availability differs by runtime and does not
  make an unaudited CBC framing safe. The runtime cipher checks, FIPS
  off/on/only behavior and classic opt-outs would need explicit review.
- **Error classification**: malformed padding, MAC, IV and key material must
  map to redacted protocol/authentication failures without exposing whether
  padding was valid or creating retry amplification.

## Compatibility and maintenance cost

- CBC support would touch `internal/crypt`, `internal/data`, session framing,
  rekey/key derivation, packet accounting, profile policy, provider policy,
  FIPS/runtime probing, documentation and the interoperability matrix.
- It would require new independent vectors, malformed/tampered packet negatives,
  replay/rollover tests, constant-time review, benchmarks and real CBC-only
  peer qualification. Existing tests currently assert that CBC offers and
  `ncp-disable` are rejected; those guarantees would have to remain true by
  default with a separate explicit opt-in.
- Performance cannot be inherited from the AEAD data path: CBC adds HMAC,
  padding and separate IV processing per packet, increasing allocation and CPU
  review burden. The project has no measured CBC-only workload justifying it.

## Policy interaction with #226

[Issue #226](https://github.com/HamedSanaei/openvpn-go/issues/226)
explicitly lists “Never negotiate non-AEAD data ciphers” as a strict security
invariant and requires legacy `cipher`/`data-ciphers` CBC entries to remain
advisory hints that never add CBC to `DataCiphers`. Implementing B03 would
require an explicit caller capability outside provider hint files, preserving
that invariant for all existing profiles. B03 does not justify weakening #226.

## Recommendation

**NO-GO.** Retain CBC as unsupported and fail closed. AES-GCM (including
explicit AES-192-GCM), ClassicKM2, verified TLS identity and explicit
fallback already satisfy the documented legacy demand. If a future
requirement is submitted, require:

1. A concrete CBC-only peer model, configuration, traffic evidence and
   authorized use case.
2. Independent security approval of the CBC/HMAC/IV/padding/replay design and
   error indistinguishability analysis.
3. A separate PR with independent vectors, malformed/tampered/replay tests,
   FIPS/provider/strict-default regression evidence, real-peer qualification
   and benchmark results. Do not close #244 as implemented without that work.

## Provenance

Public OpenVPN manuals, management/protocol notes, the OpenVPN wire draft,
and issues #226, #229 and #244 were used for this assessment. No GPL-licensed
implementation, tests or fixtures were copied or mechanically translated.
