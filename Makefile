.PHONY: fmt test race vet lint fuzz-smoke fuzz bench bench-transport bench-evidence audit interop

fmt:
	go fmt ./...

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

lint:
	golangci-lint run

fuzz-smoke:
	sh tests/fuzz/run.sh

fuzz:
	FUZZ_TIME=1m sh tests/fuzz/run.sh

bench:
	go test ./client ./internal/data ./integrations/sessions -run '^$$' -bench 'Benchmark(IdleClient|Reconnect|DataRoundTrip|DiscardUnauthenticated|ManagerStartStop)$$' -benchmem -benchtime 500ms -count 3

bench-transport:
	go test ./transport -run '^$$' -bench 'Benchmark(SocketEcho|TCPFrameWrites|LinuxUDPBatch)$$' -benchmem -count 1

bench-evidence:
	go test ./tests/interop -run '^$$' -bench 'Benchmark(LoadReplyAccounting|DropSnapshot)$$' -benchmem -count 1

audit:
	python3 tools/release_audit.py --check docs/sbom.spdx.json
	go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

interop:
	@test -n "$$OPENVPN_INTEROP_BIN" || { echo "Set OPENVPN_INTEROP_BIN to a pinned OpenVPN 2.6 test binary."; exit 1; }
	go test -v -count=1 ./tests/interop
