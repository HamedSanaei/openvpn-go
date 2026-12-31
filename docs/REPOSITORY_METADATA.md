# Repository metadata proposal

Status: **proposal only; live GitHub settings were not modified by automation.**
Repository About text, topics, homepage and Discussions require repository-level
maintainer authorization and should be applied explicitly using the commands
below.

## About

> Pure-Go OpenVPN client, experimental multi-client server and standalone
> Linux/Windows CLI — zero CGO or OpenSSL, strict TLS verification and
> reproducible interoperability evidence.

## Topics

Recommended focused set:

`openvpn`, `openvpn-client`, `openvpn-server`, `golang`, `go`, `pure-go`,
`vpn`, `vpn-client`, `networking`, `tunnel`, `tls`

Avoid provider names, broad unrelated categories and unverified certification
terms.

## Homepage (`pkg.go.dev` verified)

Verified on 2026-12-30:

- `https://proxy.golang.org/github.com/hamedsanaei/openvpn-go/@v/list` returned
  `HTTP 200` with `v0.1.0-beta`, `v0.1.1`, `v0.2.0`.
- `https://pkg.go.dev/github.com/hamedsanaei/openvpn-go` and
  `https://pkg.go.dev/github.com/hamedsanaei/openvpn-go/client` returned
  `HTTP 200`.
- Clean consumer `CGO_ENABLED=0 go build` verified against both `v0.1.0-beta`
  and `v0.2.0`.
- Nested `github.com/hamedsanaei/openvpn-go/integrations/netstack` is
  intentionally untagged on the Go module proxy (empty `@v/list`).
- `https://pkg.go.dev/github.com/hamedsanaei/openvpn-go/server` currently
  returns `HTTP 404` because `server/` was added after `v0.2.0` and awaits the
  next approved release tag.

Recommended homepage URL:

`https://pkg.go.dev/github.com/hamedsanaei/openvpn-go`

## Maintainer apply commands (run with repository admin authorization)

```sh
gh repo edit HamedSanaei/openvpn-go \
  --description "Pure-Go OpenVPN client, experimental multi-client server and standalone Linux/Windows CLI with strict TLS and reproducible interop evidence" \
  --homepage "https://pkg.go.dev/github.com/hamedsanaei/openvpn-go" \
  --add-topic openvpn --add-topic openvpn-client --add-topic openvpn-server \
  --add-topic golang --add-topic go --add-topic pure-go --add-topic vpn \
  --add-topic vpn-client --add-topic networking --add-topic tunnel --add-topic tls
```

## Discussions

Recommended categories if Discussions are enabled:

- Announcements
- Q&A
- Ideas
- Show and tell
- General

Enable via `gh repo edit HamedSanaei/openvpn-go --enable-discussions` only after
maintainer authorization, or keep Discussions disabled if the project prefers
issue-only tracking and record that decision here.

## Remaining maintainer actions

- [ ] Apply the About text, topics and verified `pkg.go.dev` homepage URL.
- [ ] Decide whether to enable GitHub Discussions and configure categories.
- [ ] Configure the protected `beta-release` deployment environment with two
      independent human reviewers (`#3`) before publishing future releases.
