# Repository metadata proposal

Status: **proposal only; live GitHub settings were not modified by automation.**
Repository About text, homepage, topics and Discussions are GitHub
repository-level settings (not tracked by Git) and require explicit maintainer
execution with repository admin authorization.

## Current live GitHub settings (verified 2026-12-31)

Observed via read-only `gh repo view HamedSanaei/openvpn-go`:

- **Description:** `Independent, modular OpenVPN client implementation in Go`
- **Homepage:** *(empty)*
- **Topics:** *(none)*
- **Discussions:** **disabled** (`hasDiscussionsEnabled: false`)
- **Latest GitHub Release:** `v0.2.0` (published `2026-12-17`; Go module release
  without standalone CLI binary assets)

## Recommended About description

> Pure-Go OpenVPN client, experimental multi-client server and standalone
> Linux/Windows CLI; zero CGO/OpenSSL with documented interoperability evidence.

## Recommended topics

`openvpn`, `openvpn-client`, `openvpn-server`, `golang`, `go`, `pure-go`,
`vpn`, `vpn-client`, `networking`, `tunnel`, `tls`

Avoid provider names, overly broad categories and unverified certification terms.

## Homepage and Go module discovery (`proxy.golang.org` & `pkg.go.dev`)

Verified live on 2026-12-31 with `go1.26.11`, `GOPROXY=https://proxy.golang.org`,
`GOSUMDB=sum.golang.org` and `CGO_ENABLED=0`:

- `https://proxy.golang.org/github.com/hamedsanaei/openvpn-go/@v/list` and
  `go list -m -versions github.com/hamedsanaei/openvpn-go` returned:
  `v0.1.0-beta`, `v0.1.1`, `v0.2.0` (`@latest` resolves to `v0.2.0`).
- `https://pkg.go.dev/github.com/hamedsanaei/openvpn-go` and
  `https://pkg.go.dev/github.com/hamedsanaei/openvpn-go/client` returned
  `HTTP 200`, indexed at tagged release `v0.2.0`.
- `https://pkg.go.dev/github.com/hamedsanaei/openvpn-go/server` returned
  `HTTP 200`, currently indexed **only at a pseudo-version**
  (`v0.2.1-0.20261230065730-1cfbe88438dd`);
  `https://pkg.go.dev/github.com/hamedsanaei/openvpn-go@v0.2.0/server` returns
  `HTTP 404` because `server/` was added after `v0.2.0` and requires the next
  public SemVer module tag (for example `v0.3.0`) to be indexed under a tagged
  release.
- Clean disposable consumer modules outside the repository verified `go get`,
  `go list -m`, `go list github.com/hamedsanaei/openvpn-go/...` (28 packages in
  both `v0.2.0` and `v0.1.0-beta`; neither includes `server/` or
  `cmd/openvpn-go`), `go doc github.com/hamedsanaei/openvpn-go/client` and
  `CGO_ENABLED=0 go build ./...` against both `v0.2.0` and `v0.1.0-beta`.
- Nested `github.com/hamedsanaei/openvpn-go/integrations/netstack` has its own
  `integrations/netstack/go.mod` and is intentionally untagged (empty
  `proxy.golang.org/.../integrations/netstack/@v/list`; `HTTP 404` on
  `pkg.go.dev`).

Recommended homepage URL:

`https://pkg.go.dev/github.com/hamedsanaei/openvpn-go`

## Maintainer apply command (run post-merge with repository admin authorization)

```sh
gh repo edit HamedSanaei/openvpn-go \
  --description "Pure-Go OpenVPN client, experimental multi-client server and standalone Linux/Windows CLI; zero CGO/OpenSSL with documented interoperability evidence." \
  --homepage "https://pkg.go.dev/github.com/hamedsanaei/openvpn-go" \
  --add-topic openvpn --add-topic openvpn-client --add-topic openvpn-server \
  --add-topic golang --add-topic go --add-topic pure-go --add-topic vpn \
  --add-topic vpn-client --add-topic networking --add-topic tunnel --add-topic tls
```

## Discussions decision

**Decision: keep GitHub Discussions disabled for now.**

The repository already provides structured GitHub Issue forms
(`.github/ISSUE_TEMPLATE/`), a pull request template
(`.github/pull_request_template.md`), `CONTRIBUTING.md` and private vulnerability
reporting (`SECURITY.md`). While the project is in early public adoption with
limited maintenance capacity, enabling a separate forum adds moderation and
response obligations without demonstrated demand. Reconsider enabling
Discussions (with categories such as Announcements, Q&A, Ideas and Show and
tell) once community activity justifies it.

## Remaining maintainer actions

- [ ] Apply the recommended About description, homepage URL and topics using
      `gh repo edit` above, then verify live GitHub repository settings (`#203`).
- [ ] Publish the next SemVer release tag through `.github/workflows/release.yml`
      and verify tagged `pkg.go.dev` indexing for `server/` and standalone CLI
      release assets (`#201`).
- [ ] Optionally configure a GitHub repository **tag ruleset** protecting `v*`
      release tags against unauthorized updates, deletion and replacement
      ([Release policy](RELEASE.md)).
