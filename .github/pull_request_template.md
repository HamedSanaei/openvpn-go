## Summary

Describe the problem and the smallest change that solves it.

- **Related issue:** `Refs #...` (use `Closes #...` only when all acceptance criteria are met)
- **User-visible behavior:** What changes for CLI users, SDK consumers or operators?

## Impact

- **Compatibility impact:** Does this affect OpenVPN peer interoperability, wire framing or profile parsing?
- **Security implications:** Describe any threat model, validation, TLS/auth, privilege or failure-mode changes.
- **Public API changes:** None / list exported symbol or behavior changes.
- **Platform impact:** Linux / Windows / macOS / cross-platform.
- **Documentation changes:** List updated docs (or state why none are needed).

## Tests performed

List exact commands executed and their results; mark unavailable local checks explicitly.

- [ ] `gofmt -l .`
- [ ] `CGO_ENABLED=0 go build ./...`
- [ ] `go test -count=1 ./...`
- [ ] `go test -race ./...`
- [ ] `go vet ./...`
- [ ] `python3 -m unittest discover -s tools -p 'test_*.py'` (when tools or workflows changed)
- [ ] `git diff --check`

## Safety and governance checklist

- [ ] **No secrets:** Never include VPN credentials, private keys, unredacted VPN profiles, customer traffic or private infrastructure details.
- [ ] No new dependency, background daemon or database was added without documented justification.
- [ ] Existing tests, security checks and release verification gates were not weakened.
- [ ] Commits include DCO sign-off (`git commit --signoff`).

## Remaining limitations

State any unverified live-platform, capacity or external checks explicitly. Passing unit tests or CI does not constitute a formal security audit or production certification.
