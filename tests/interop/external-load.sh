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
    local name=$1 default=$2 minimum=$3 maximum=$4 value
    value=${!name:-$default}
    case "$value" in
        ''|*[!0-9]*) echo "Invalid $name" >&2; exit 2 ;;
    esac
    if [ "${#value}" -gt 10 ]; then
        echo "$name is too large" >&2
        exit 2
    fi
    value=$((10#$value))
    if (( value < minimum || value > maximum )); then
        echo "$name must be between $minimum and $maximum" >&2
        exit 2
    fi
    printf '%s\n' "$value"
}

network=${OPENVPN_LOAD_NETWORK:-udp}
if [ "$network" != udp ]; then
    echo 'This evidence gate currently qualifies UDP only' >&2
    exit 2
fi
sessions=$(read_int OPENVPN_LOAD_SESSIONS 1 1 1000)
windows=$(read_int OPENVPN_LOAD_WINDOWS 3 1 2000)
seconds=$(read_int OPENVPN_LOAD_SECONDS 3 1 3600)
warmup=$(read_int OPENVPN_LOAD_WARMUP 1 0 600)
rekey=$(read_int OPENVPN_LOAD_REKEY 0 0 3600)
batch=$(read_int OPENVPN_LOAD_BATCH 4 1 8)
pause=$(read_int OPENVPN_LOAD_PAUSE_US 0 0 1000000)
measurement=$((windows * seconds))
if (( measurement > 72 * 3600 )); then
    echo 'Measurement must not exceed 72 hours' >&2
    exit 2
fi
if (( measurement > 3600 )) && [ "${OPENVPN_LOAD_ALLOW_LONG:-0}" != 1 ]; then
    echo 'Measurement exceeds one hour; set OPENVPN_LOAD_ALLOW_LONG=1 only for an authorized run' >&2
    exit 2
fi
default_wall=$((measurement + warmup + 120))
if (( default_wall < 180 )); then default_wall=180; fi
if (( default_wall > 270000 )); then default_wall=270000; fi
wall=$(read_int OPENVPN_LOAD_WALL_SECONDS "$default_wall" 60 270000)
minimum_wall=$((measurement + warmup))
if (( wall < minimum_wall )); then
    echo 'OPENVPN_LOAD_WALL_SECONDS must cover measurement plus warmup' >&2
    exit 2
fi

mkdir -m 700 -- "$out"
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

write_manifest() {
    python3 - "$out/run.json" "$OPENVPN_LOAD_RUN_ID" "$1" "$started" "$finished" \
        "$OPENVPN_LOAD_SOURCE_COMMIT" "$OPENVPN_LOAD_SOURCE_DIRTY" "$OPENVPN_LOAD_NATIVE_HASH" \
        "$OPENVPN_LOAD_EXTERNAL_HASH" "$OPENVPN_LOAD_PROFILE_HASH" <<'PY'
import datetime as dt
import json
import os
import sys
import tempfile

path, run_id, state, started, finished, commit, dirty, native, external, profile = sys.argv[1:]
manifest = {
    "schema": 1,
    "run_id": run_id,
    "state": state,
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
if state != "running":
    manifest["test_exit"] = int(state)
    start = dt.datetime.fromisoformat(started.replace("Z", "+00:00"))
    end = dt.datetime.fromisoformat(finished.replace("Z", "+00:00"))
    manifest["wall_seconds"] = (end - start).total_seconds()
descriptor, temporary = tempfile.mkstemp(prefix="run.json.", dir=os.path.dirname(path))
try:
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
except BaseException:
    try:
        os.unlink(temporary)
    except OSError:
        pass
    raise
PY
}

started=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
finished=$started
write_manifest running
set +e
timeout --signal=TERM --kill-after=10 "${wall}s" \
    go test -count=1 -timeout="${wall}s" -run '^TestExternalNativeLoad$' -v ./tests/interop > "$out/test.log" 2>&1
test_status=$?
set -e
finished=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
write_manifest "$test_status"

cat >&2 <<EOF
External load test exit status: $test_status (outer wall limit ${wall}s)
Evidence directory: $out
For Community, copy the peer monitor JSONL to $out/peer-monitor.jsonl and run:
  python3 tools/check_external_load.py "$out" --max-loss-ppm ${OPENVPN_LOAD_MAX_LOSS_PPM:-10000}
For the Go server, after successful server shutdown run:
  python3 tools/check_external_load.py "$out" --server-telemetry /path/to/server.jsonl
EOF
exit "$test_status"
