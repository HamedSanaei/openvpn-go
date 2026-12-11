## Summary

Describe the problem and the smallest behavior change that fixes it. Link the
requirement, issue or evidence record.

## Tests

List the exact commands executed and their results. Mark checks that were not
available locally and explain who/where they will run.

- [ ] `gofmt -l .`
- [ ] `CGO_ENABLED=0 go build ./...`
- [ ] `CGO_ENABLED=0 go test ./...`
- [ ] `go test -race ./...`
- [ ] `go vet ./...`
- [ ] `make fuzz-smoke`
- [ ] Native/external/peer evidence validator tests (when touched)
- [ ] Examples compile and tests pass
- [ ] `git diff --check`

## Compatibility and security

- [ ] TLS, certificate identity, authentication, replay and rekey behavior are unchanged or explicitly justified.
- [ ] TCP/UDP, reconnect, managed/unmanaged and public API behavior are unchanged or explicitly justified.
- [ ] No new dependency, production service, database or background worker was added.
- [ ] The change preserves CGO-disabled and Linux/Windows/macOS builds.
- [ ] No credentials, private keys, unredacted profiles or customer traffic are included.
- [ ] Security-sensitive changes describe their threat and failure behavior.

## Documentation and scope

- [ ] User-facing behavior, examples and limitations are documented.
- [ ] The change is focused and does not include unrelated refactoring.
- [ ] Existing tests and qualification gates were not weakened.
- [ ] Commits include the required DCO sign-off (`git commit --signoff`).

## Remaining limitations

State unverified acceptance criteria, unavailable CI/lab checks and follow-up
issues explicitly. Do not claim production capacity, release qualification or
security review from unit tests alone.
