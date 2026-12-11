#!/usr/bin/env bash
set -euo pipefail
umask 077

# Run from the root of a Linux checkout. The output directory must be new.
if [ "$#" -ne 1 ] || [ ! -f go.mod ]; then
    echo 'Usage from checkout root: external-load.sh new-private-directory' >&2
    exit 2
fi
out=$(realpath -m -- "$1")
case "$out/" in "$(pwd -P)/"*) echo 'Use an output directory outside the checkout' >&2; exit 2 ;; esac
if [ -e "$out" ]; then
    echo 'Output directory must not already exist' >&2
    exit 2
fi
if [ -z "${OVPN_EXTERNAL_PROFILE:-}" ] || [ ! -r "$OVPN_EXTERNAL_PROFILE" ]; then
    echo 'Set OVPN_EXTERNAL_PROFILE to a readable private profile' >&2
    exit 2
fi
if [ -z "${OPENVPN_LOAD_ECHO_ADDR:-}" ]; then
    echo 'Set OPENVPN_LOAD_ECHO_ADDR to the private lab echo endpoint' >&2
    exit 2
fi

read_int() {
    local name=$1 default=$2 value
    value=${!name:-$default}
    case "$value" in
        ''|*[!0-9]*) echo "Invalid $name" >&2; exit 2 ;;
    esac
    printf '%s\n' "$value"
}

sessions=$(read_int OPENVPN_LOAD_SESSIONS 1)
windows=$(read_int OPENVPN_LOAD_WINDOWS 3)
seconds=$(read_int OPENVPN_LOAD_SECONDS 3)
warmup=$(read_int OPENVPN_LOAD_WARMUP 1)
default_startup=$((sessions * 2))
if (( default_startup > 900 )); then default_startup=900; fi
startup=$(read_int OPENVPN_LOAD_STARTUP_SECONDS "$default_startup")
cleanup=$(read_int OPENVPN_LOAD_CLEANUP_SECONDS 60)
if (( startup < 60 )); then startup=60; fi
if (( startup > 900 )); then
    echo 'OPENVPN_LOAD_STARTUP_SECONDS must not exceed 900' >&2
    exit 2
fi
if (( windows < 1 || seconds < 1 || warmup > 600 || cleanup > 600 )); then
    echo 'Invalid external load time budget' >&2
    exit 2
fi
timeout=$((startup + warmup + windows * seconds + cleanup))

mkdir -- "$out"
export CGO_ENABLED=0 GOTOOLCHAIN=local LC_ALL=C
export OPENVPN_EXTERNAL_LOAD=1
export OPENVPN_LOAD_JSON=$out/metrics.jsonl
export OPENVPN_LOAD_RUN_ID=${OPENVPN_LOAD_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}
export OPENVPN_LOAD_SOURCE_COMMIT
OPENVPN_LOAD_SOURCE_COMMIT=$(git rev-parse HEAD)
export OPENVPN_LOAD_SOURCE_DIRTY=false
if [ -n "$(git status --porcelain)" ]; then
    export OPENVPN_LOAD_SOURCE_DIRTY=true
fi
export OPENVPN_LOAD_NATIVE_HASH
OPENVPN_LOAD_NATIVE_HASH=$(sha256sum -- tests/interop/native_load_test.go | cut -d' ' -f1)
export OPENVPN_LOAD_EXTERNAL_HASH
OPENVPN_LOAD_EXTERNAL_HASH=$(sha256sum -- tests/interop/external_load_test.go | cut -d' ' -f1)
export OPENVPN_LOAD_PROFILE_HASH
OPENVPN_LOAD_PROFILE_HASH=$(sha256sum -- "$OVPN_EXTERNAL_PROFILE" | cut -d' ' -f1)

started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
set +e
go test -timeout="${timeout}s" -run '^TestExternalNativeLoad$' -v ./tests/interop > "$out/test.log" 2>&1
test_status=$?
set -e
finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)

python3 - "$out/run.json" "$OPENVPN_LOAD_RUN_ID" "$test_status" "$started" "$finished" \
    "$OPENVPN_LOAD_SOURCE_COMMIT" "$OPENVPN_LOAD_SOURCE_DIRTY" "$OPENVPN_LOAD_NATIVE_HASH" \
    "$OPENVPN_LOAD_EXTERNAL_HASH" "$OPENVPN_LOAD_PROFILE_HASH" <<'PY'
import json
import sys

path, run_id, status, started, finished, commit, dirty, native, external, profile = sys.argv[1:]
manifest = {
    "schema": 1,
    "run_id": run_id,
    "test_exit": int(status),
    "started_at": started,
    "finished_at": finished,
    "source": {
        "commit": commit,
        "dirty": dirty == "true",
        "native_load_test_sha256": native,
        "external_load_test_sha256": external,
        "profile_sha256": profile,
    },
}
with open(path, "x", encoding="utf-8") as stream:
    json.dump(manifest, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
chmod -- 600 "$out/run.json"

cat >&2 <<EOF
External load test exit status: $test_status
Evidence directory: $out
Copy the peer monitor JSONL to $out/peer-monitor.jsonl, then run:
  python3 tools/check_external_load.py "$out" --max-loss-ppm ${OPENVPN_LOAD_MAX_LOSS_PPM:-10000}
EOF
exit "$test_status"
