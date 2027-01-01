# Contributing

This project is being developed as an independent implementation from public protocol material.

## Before contributing

1. Read docs/CLEAN_ROOM.md and docs/SECURITY_MODEL.md.
2. Open or update a requirement/task before implementing a protocol feature.
3. Record the public specification or standard that supports protocol behavior.
4. Check dependency licenses and add new dependencies only with a documented reason.
5. Never submit credentials, private VPN profiles, private keys or real user traffic captures.

## Clean-room and provenance rules

- Do not copy, translate, mechanically port or adapt source code, tests, comments, documentation or fixtures from the legacy go-openvpn repository.
- Implement against public protocol documentation and independently authored requirements.
- Record the origin of every third-party dependency and test fixture.
- If a contribution is based on another implementation, disclose it before submission; do not silently incorporate its code.
- Do not claim formal legal clean-room status until the project has completed the separation and provenance review described in docs/CLEAN_ROOM.md.

## Local setup

Use the Go toolchain pinned in `go.mod` (currently Go 1.26.11). Keep
`GOTOOLCHAIN=local` for reproducible local checks unless a maintainer asks for
a toolchain experiment. A C compiler is needed only for `go test -race`; normal
builds and tests run with `CGO_ENABLED=0`.

```sh
git clone https://github.com/HamedSanaei/openvpn-go.git
cd openvpn-go
go env GOOS GOARCH GOVERSION
```

Linux interoperability and load fixtures are optional and must stay inside an
isolated lab. They are not required to build the module or run ordinary unit
tests, and they must never be pointed at production peers.

## Checks before opening a pull request

Run the deterministic checks relevant to the change from the repository root:

```sh
gofmt -l .
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go test ./...
go test -race ./...
go vet ./...
make fuzz-smoke
python3 -m unittest discover -s tools -p 'test_*.py'
git diff --check
```

Examples under `examples/` are compiled by `go build ./...` and `go test ./...`.
Do not require live credentials, root privileges, host routing changes or an
external VPN server for normal CI. Report actual execution separately from
cross-compilation, skipped tests, unavailable lab checks and CI-only checks.

## Change process

- Keep changes focused and explain protocol/security implications.
- Add unit tests for parsing, framing, state transitions and error paths.
- Add fuzz targets for untrusted packet and profile input.
- Add interoperability tests for changes that affect the wire protocol.
- Run the commands above and report their actual results.
- Update docs/REQUIREMENTS.md and docs/TASKS.md when behavior or scope changes.
- For dependency changes, update the reviewed inventory and run the audit
  before requesting review. [Supply-chain checks](docs/HARDENING.md#supply-chain-and-review)

## Pull request expectations

- Prefer small, logically separated commits with DCO sign-off.
- Explain the user-visible behavior, compatibility impact and security impact.
- Link the requirement, issue or evidence document; use `Closes` only when the
  complete acceptance criteria are actually met.
- Preserve existing gates and tests. Do not weaken or skip checks to obtain a
  passing status.
- State unverified long-running, capacity, interoperability or release criteria
  explicitly. Unit tests are not a production qualification.
- Keep credentials, private keys, unredacted profiles, customer traffic and
  private infrastructure details out of commits, logs, fixtures and issues.

Security reports follow the private disclosure path in [SECURITY.md](SECURITY.md).
Community behavior is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Contribution certification

External contributors must sign off each commit with `git commit --signoff` under the project's MIT contribution policy. Maintainers verify the sign-off and the provenance disclosure during review. The sign-off represents the contributor's certification that they have the right to submit the contribution. [Developer Certificate of Origin 1.1](https://developercertificate.org/)

Release candidates are built and verified through the automated release
workflow (exact tag-to-commit binding, reproducible archives, `SHA256SUMS`,
SPDX SBOM and SLSA provenance attestations). [Release policy](docs/RELEASE.md)
