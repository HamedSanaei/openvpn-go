# Release Policy and Pipeline

Releases distribute the Go module source (via Git tags on the canonical path
`github.com/hamedsanaei/openvpn-go`) together with reproducible standalone
binaries, installers, service templates, license notices, an SPDX SBOM,
`SHA256SUMS` and GitHub build provenance attestations.

## Release artifact matrix

Every validated release tag following the project's SemVer 2.0.0 subset
(`vMAJOR.MINOR.PATCH` or `vMAJOR.MINOR.PATCH-prerelease`, with leading `v`,
no leading zeros in numeric prerelease identifiers, and no `+build` metadata)
builds and verifies one authoritative asset set defined in
[tools/check_release_files.py](../tools/check_release_files.py):

| Asset | Contents & platform scope |
|---|---|
| `openvpn-go-<VER>-linux-amd64.tar.gz` | `openvpn-go`, `ovpn-inspect`, `ovpn-xray`, `install.sh`, `systemd/` unit templates, `examples/`, `docs/{CLI,INSTALL,QUICKSTART}.md`, `README.md`, `CHANGELOG.md`, `VERSION`, `BUILD_METADATA.json`, `LICENSE`, `licenses/*`, `sbom.spdx.json` |
| `openvpn-go-<VER>-linux-arm64.tar.gz` | Same layout for Linux `arm64` |
| `openvpn-go-<VER>-windows-amd64.zip` | Deterministic ZIP containing `openvpn-go.exe`, `ovpn-inspect.exe`, `install.ps1`, `windows/service.ps1`, `examples/`, `docs/{CLI,INSTALL,QUICKSTART}.md`, `README.md`, `CHANGELOG.md`, `VERSION`, `BUILD_METADATA.json`, `LICENSE`, `licenses/*`, `sbom.spdx.json`. Does **not** bundle proprietary Wintun binaries (`install.ps1 -InstallWintun` verifies and installs official Wintun 0.14.1 separately). |
| `openvpn-go-<VER>-darwin-arm64.tar.gz` | Tooling archive (`openvpn-go` inspect/validate/init, `ovpn-inspect`, docs, notices, SBOM). Native macOS TUN runtime is unsupported (`ErrUnsupported`). |
| `install.sh` | Standalone Linux installer (SLSA provenance attested) |
| `install.ps1` | Standalone Windows PowerShell installer (SLSA provenance attested) |
| `sbom.spdx.json` | Standalone SPDX 2.3 runtime dependency inventory |
| `SHA256SUMS` | Exact sorted canonical SHA-256 manifest covering the seven assets above |

Windows `arm64` is cross-build tested and has a pinned Wintun 0.14.1 DLL
digest in `integrations/tun`, but is not yet included in the release matrix
pending dedicated Windows `arm64` hardware runtime verification.

> **Historical releases:** `v0.1.0-beta` shipped `ovpn-inspect` and Linux
> `ovpn-xray` (historically under a one-time maintainer exception to the
> former `#3` manual approval experiment, which was later closed as not
> planned under `#304`). `v0.1.1` and `v0.2.0` were Go-module tags without
> uploaded binary assets. Historical tags are not retroactively rewritten or
> overwritten.

## Candidate build and reproducibility

Build any target locally with Go pinned to `go.mod` (`1.26.11`), Python 3.11+
and GNU tar:

```sh
bash tools/build-release.sh v0.3.0 linux amd64 dist
bash tools/build-release.sh v0.3.0 windows amd64 dist
```

`tools/build-release.sh` validates strict SemVer syntax, runs
`python3 tools/release_audit.py --check docs/sbom.spdx.json`, builds with
`CGO_ENABLED=0`, `-mod=readonly`, `-trimpath`, `-buildvcs=false` and
reproducible `-ldflags` (`version`, `commit`, `buildDate`), and packages
deterministic `.tar.gz` (Linux/Darwin) and `.zip` (Windows) archives using
`SOURCE_DATE_EPOCH`.

In [`.github/workflows/release.yml`](../.github/workflows/release.yml):

1. **`prepare`** validates SemVer syntax, verifies tag/input alignment,
   confirms `refs/tags/<VERSION>` resolves to exact `GITHUB_SHA` via
   [`tools/verify_release_tag.py`](../tools/verify_release_tag.py) whenever
   running on a tag ref or publishing, rejects overwriting an existing GitHub
   release, and (when publishing) verifies `CHANGELOG.md` contains an exact
   `## <VERSION>` section.
2. **`verify`** runs the full [`hardening.yml`](../.github/workflows/hardening.yml)
   suite (real-peer interop, differential Core, Xray, fuzzing, vulnerability
   scan, SBOM audit and benchmark budgets).
3. **`build`** and **`installers`** build every target twice under umasks
   `022` and `077`, verify byte-for-byte equality (`cmp`), and attest SLSA
   build provenance and SPDX SBOM.
4. **`candidate`** downloads all artifacts, independently verifies every
   checksum and attestation against the exact commit and workflow, validates
   all seven assets and internal archive contents (binaries, `VERSION`,
   `BUILD_METADATA.json`, `sbom.spdx.json`, zero symlinks/traversal) via
   `python3 tools/check_release_files.py --version <VERSION> dist`, prints
   verified install commands with exact installer SHA-256 digests to the run
   summary, and uploads `verified-release-candidate`. Pushing a `v*` tag builds
   and verifies the candidate automatically but **never** publishes a GitHub
   Release — publication always requires an explicit maintainer
   `workflow_dispatch` with `publish=true` on `refs/tags/<VERSION>`.

## Publication workflow and tag integrity

Release publication relies on automated candidate verification plus explicit
maintainer dispatch (the former manual two-reviewer `beta-release` approval
gate tracked in `#3` was removed under `#304` and `#3` remains closed as not
planned):

1. Maintainer creates and pushes a valid SemVer release tag (`vMAJOR.MINOR.PATCH`
   or `vMAJOR.MINOR.PATCH-prerelease`).
2. Pushing the tag triggers `.github/workflows/release.yml` to build, attest
   and verify the release candidate (without publishing).
3. Maintainer inspects the verified candidate summary (`GITHUB_SHA`,
   `SHA256SUMS`, installer digests and attestations) and explicitly dispatches
   `release.yml` on `refs/tags/<VERSION>` with `version=<VERSION>` and
   `publish=true`.
4. The `publish` job (serialized via concurrency group
   `openvpn-go-release-publication` with `cancel-in-progress: false` and
   least-privilege `contents: write`) refuses to overwrite any existing GitHub
   Release, re-verifies exact tag-to-`GITHUB_SHA` binding via
   `tools/verify_release_tag.py`, re-verifies `SHA256SUMS` and internal archive
   contents via `tools/check_release_files.py --version <VERSION> dist`,
   extracts version-specific notes from `CHANGELOG.md`, and re-verifies
   tag-to-`GITHUB_SHA` binding one final time immediately before
   `gh release create --verify-tag`.
5. The workflow publishes the exact canonical asset set plus `SHA256SUMS`.

Removing the manual reviewer approval gate does **not** constitute an
independent external security audit, formal clean-room certification or
production capacity qualification; those engineering activities remain
separately tracked and unverified unless explicitly documented.

### Tag-to-commit binding and immutability

Git tags are mutable references, and `gh release create --verify-tag` checks
only tag existence rather than the target commit. To prevent a tag from being
moved between candidate build and publication:

- **Runtime tag verification ([`tools/verify_release_tag.py`](../tools/verify_release_tag.py)):**
  Resolves `repos/<owner>/<repo>/git/ref/tags/<VERSION>` via the GitHub REST
  API in `prepare`, again in `publish` before candidate re-verification,
  and again in `publish` immediately before `gh release create`. Lightweight
  tags are verified directly; annotated tags (including nested annotated tags)
  are dereferenced in a bounded, cycle-safe loop until reaching the final
  `commit` object. Missing refs, malformed JSON, non-commit targets
  (`tree`/`blob`), tag-object SHAs treated as commits, cycles, excessive
  nesting and any commit mismatch against `GITHUB_SHA` fail closed.
- **Recommended owner-side tag ruleset (defense in depth):** As a
  complementary control to runtime verification, repository owners are
  encouraged to configure a GitHub **tag ruleset** covering release tags (`v*`)
  that blocks unauthorized tag updates, deletion and replacement. This ruleset
  is an owner-side setting and is **not** automatically created or verified as
  active by automation.

## SDK candidate evidence (#265)

Before claiming production readiness for a release candidate, attach to the candidate record:

- Exact commit SHA, pinned Go toolchain (`1.26.11`), CI, race, fuzz and
  pinned real-peer interoperability results ([`tests/interop/README.md`](../tests/interop/README.md)).
- Server load qualification ([`#263`](https://github.com/HamedSanaei/openvpn-go/issues/263))
  on representative independent hardware, distinguishing short local tests
  from sustained capacity gates.
- Dependency, license and SBOM verification ([`PROVENANCE.md`](PROVENANCE.md)),
  verified archive/installer attestations, and `SHA256SUMS` digest.
- Any remaining platform or compatibility limitations
  ([`COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md)).

[Independent audit plan](INDEPENDENT_AUDIT_PLAN.md) · [Hardening evidence](HARDENING.md) · [Migration guide](MIGRATION.md) · [Changelog](../CHANGELOG.md)
