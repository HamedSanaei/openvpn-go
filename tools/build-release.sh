#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 4 ]; then
    echo "Usage: build-release.sh <vMAJOR.MINOR.PATCH[-prerelease]> <GOOS> <GOARCH> <output-directory>" >&2
    exit 2
fi
version=$1
system=$2
arch=$3
output=$4

# Release tags follow SemVer 2.0.0 with a leading 'v' and without '+build'
# metadata (numeric prerelease identifiers must not have leading zeros).
if ! [[ "$version" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$ ]]; then
    echo "Invalid SemVer release version: $version" >&2
    exit 2
fi
case "$system/$arch" in
    linux/amd64|linux/arm64|windows/amd64|darwin/arm64) ;;
    *) echo "Unsupported release target: $system/$arch" >&2; exit 2 ;;
esac

export GOWORK=off
export GOFLAGS=
epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
[[ "$epoch" =~ ^[0-9]+$ ]]
commit_sha=${RELEASE_COMMIT:-$(git rev-parse HEAD)}
[[ "$commit_sha" =~ ^[0-9a-f]{40}$ ]]
build_date=$(python3 -c "import datetime,sys; print(datetime.datetime.fromtimestamp(int(sys.argv[1]), datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))" "$epoch")

python3 tools/release_audit.py --check docs/sbom.spdx.json >&2

umask 022
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

name="openvpn-go-$version-$system-$arch"
stage="$work/$name"
mkdir -p "$output" "$stage/licenses" "$stage/docs" "$stage/examples"

suffix=
if [ "$system" = windows ]; then suffix=.exe; fi

ldflags="-buildid= -X main.version=$version -X main.commit=$commit_sha -X main.buildDate=$build_date"
build() {
    CGO_ENABLED=0 GOOS="$system" GOARCH="$arch" go build -mod=readonly -trimpath \
        -buildvcs=false -ldflags="$ldflags" -o "$stage/$1$suffix" "./cmd/$1"
}

build openvpn-go
build ovpn-inspect
if [ "$system" = linux ]; then
    build ovpn-xray
fi

copy_text() { sed 's/\r$//' "$1" > "$2"; }

copy_text LICENSE "$stage/LICENSE"
copy_text CHANGELOG.md "$stage/CHANGELOG.md"
copy_text README.md "$stage/README.md"
copy_text docs/sbom.spdx.json "$stage/sbom.spdx.json"
for doc in CLI.md INSTALL.md QUICKSTART.md; do
    if [ -f "docs/$doc" ]; then
        copy_text "docs/$doc" "$stage/docs/$doc"
    fi
done
copy_text packaging/examples/server.json "$stage/examples/server.json"
copy_text packaging/examples/client.ovpn.example "$stage/examples/client.ovpn.example"

if [ "$system" = linux ]; then
    mkdir -p "$stage/systemd"
    copy_text scripts/install.sh "$stage/install.sh"
    copy_text packaging/systemd/openvpn-go-client@.service "$stage/systemd/openvpn-go-client@.service"
    copy_text packaging/systemd/openvpn-go-server@.service "$stage/systemd/openvpn-go-server@.service"
elif [ "$system" = windows ]; then
    mkdir -p "$stage/windows"
    copy_text scripts/install.ps1 "$stage/install.ps1"
    copy_text packaging/windows/service.ps1 "$stage/windows/service.ps1"
fi

goroot=$(go env GOROOT)
copy_text "$goroot/LICENSE" "$stage/licenses/Go.LICENSE"
copy_text "$goroot/PATENTS" "$stage/licenses/Go.PATENTS"
for namepart in crypto sys; do
    moddir=$(go list -m -f '{{.Dir}}' "golang.org/x/$namepart")
    copy_text "$moddir/LICENSE" "$stage/licenses/x-$namepart.LICENSE"
    if [ -f "$moddir/PATENTS" ]; then
        copy_text "$moddir/PATENTS" "$stage/licenses/x-$namepart.PATENTS"
    fi
done

printf '%s\n' "$version" > "$stage/VERSION"
goversion=$(go env GOVERSION)
python3 - "$stage/BUILD_METADATA.json" "$version" "$commit_sha" "$system/$arch" "$goversion" "$build_date" <<'PY'
import json, sys
out, version, commit, target, goversion, build_date = sys.argv[1:]
meta = {
    "version": version,
    "commit": commit,
    "target": target,
    "go_version": goversion,
    "build_date": build_date,
    "cgo_enabled": False,
}
with open(out, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(meta, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY

find "$stage" -type d -exec chmod 0755 {} +
find "$stage" -type f -exec chmod 0644 {} +
chmod 0755 "$stage/openvpn-go$suffix" "$stage/ovpn-inspect$suffix"
if [ "$system" = linux ]; then
    chmod 0755 "$stage/ovpn-xray" "$stage/install.sh"
fi

if [ "$system" = windows ]; then
    archive="$name.zip"
    python3 - "$work" "$name" "$work/$archive" "$epoch" <<'PY'
import datetime, os, stat, sys, zipfile

work_dir, root_name, dest_zip, epoch = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
dt = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
zip_time = (max(dt.year, 1980), dt.month, dt.day, dt.hour, dt.minute, dt.second)

entries = []
root_path = os.path.join(work_dir, root_name)
for current, dirs, files in os.walk(root_path):
    dirs.sort()
    files.sort()
    rel_dir = os.path.relpath(current, work_dir).replace(os.sep, "/")
    entries.append((rel_dir + "/", current, True))
    for fn in files:
        full = os.path.join(current, fn)
        rel = os.path.relpath(full, work_dir).replace(os.sep, "/")
        entries.append((rel, full, False))

with zipfile.ZipFile(dest_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for arcname, full, is_dir in entries:
        info = zipfile.ZipInfo(arcname, date_time=zip_time)
        info.create_system = 3
        if is_dir:
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = (stat.S_IFDIR | 0o755) << 16 | 0x10
            zf.writestr(info, b"")
        else:
            mode = 0o755 if arcname.endswith(".exe") else 0o644
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | mode) << 16
            with open(full, "rb") as fh:
                zf.writestr(info, fh.read())
PY
    mv -- "$work/$archive" "$output/$archive"
    printf '%s/%s\n' "$output" "$archive"
else
    archive="$name.tar.gz"
    tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -C "$work" -cf - "$name" \
        | gzip -n > "$work/$archive"
    mv -- "$work/$archive" "$output/$archive"
    printf '%s/%s\n' "$output" "$archive"
fi
