#!/usr/bin/env bash
set -euo pipefail

REPO="${OPENVPN_GO_REPO:-HamedSanaei/openvpn-go}"
API_BASE="${OPENVPN_GO_API_BASE:-https://api.github.com/repos/$REPO}"
DOWNLOAD_BASE="${OPENVPN_GO_DOWNLOAD_BASE:-https://github.com/$REPO/releases/download}"

VERSION=""
PRERELEASE=0
PREFIX=""
CONFIG_DIR=""
ARCHIVE_PATH=""
CHECKSUMS_PATH=""
VERIFY_ATTESTATION=0
INSTALL_SYSTEMD=0
UNINSTALL=0

usage() {
    cat <<'EOF'
Usage: install.sh [options]

Options:
  --version vX.Y.Z        Install exact SemVer release (default: latest stable)
  --prerelease            Allow selecting latest prerelease when --version is omitted
  --prefix DIR            Install prefix (default: /usr/local if root, ~/.local otherwise)
  --config-dir DIR        Config directory (default: /etc/openvpn-go if root, ~/.config/openvpn-go otherwise)
  --archive PATH          Offline/local release .tar.gz archive path (requires --checksums)
  --checksums PATH        Offline/local SHA256SUMS manifest path
  --verify-attestation    Verify GitHub build provenance attestation via gh CLI
  --install-systemd       Install systemd unit templates (root only; does not enable or start VPN)
  --uninstall             Remove installed binaries and unit templates (preserves user configs)
  -h, --help              Show this help
EOF
}

die() {
    printf 'openvpn-go install error: %s\n' "$*" >&2
    exit 1
}

valid_semver() {
    [[ "$1" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$ ]]
}

detect_platform() {
    local os arch
    os=$(uname -s)
    [ "$os" = "Linux" ] || die "unsupported operating system '$os' (this installer supports Linux only)"
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64) printf 'linux-amd64\n' ;;
        aarch64|arm64) printf 'linux-arm64\n' ;;
        *) die "unsupported Linux architecture '$arch' (supported: amd64, arm64)" ;;
    esac
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "required command '$1' not found"
}

fetch_https() {
    local url=$1
    local out=$2
    [[ "$url" == https://* ]] || die "refusing non-HTTPS URL '$url'"
    require_cmd curl
    curl -fsSL --proto '=https' --tlsv1.2 --retry 2 --connect-timeout 15 -o "$out" "$url" \
        || die "failed to download '$url'"
}

resolve_latest_version() {
    local tmp_json=$1
    if [ "$PRERELEASE" -eq 1 ]; then
        fetch_https "$API_BASE/releases?per_page=20" "$tmp_json"
    else
        fetch_https "$API_BASE/releases/latest" "$tmp_json"
    fi
    local resolved
    if command -v python3 >/dev/null 2>&1; then
        resolved=$(python3 - "$tmp_json" "$PRERELEASE" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
allow_pre = sys.argv[2] == "1"
if isinstance(data, dict):
    tag = data.get("tag_name", "")
    if tag and not data.get("draft", False) and (allow_pre or not data.get("prerelease", False)):
        print(tag)
elif isinstance(data, list):
    for item in data:
        if item.get("draft", False):
            continue
        if not allow_pre and item.get("prerelease", False):
            continue
        tag = item.get("tag_name", "")
        if tag:
            print(tag)
            break
PY
)
    else
        resolved=$(grep -m1 '"tag_name"' "$tmp_json" | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' || true)
    fi
    valid_semver "$resolved" || die "could not resolve a valid SemVer release tag"
    printf '%s\n' "$resolved"
}

verify_sha256() {
    local archive=$1
    local manifest=$2
    local name=$3
    local expected actual
    expected=$(awk -v target="$name" '$2 == target { print $1 }' "$manifest")
    [ -n "$expected" ] || die "archive '$name' not listed in SHA256SUMS"
    [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || die "invalid SHA-256 digest in manifest for '$name'"
    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$archive" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
        actual=$(shasum -a 256 "$archive" | awk '{print $1}')
    else
        die "neither sha256sum nor shasum is available"
    fi
    [ "$actual" = "$expected" ] || die "SHA-256 verification failed for '$name' (got $actual, want $expected)"
}

validate_tar_entries() {
    local archive=$1
    local expected_root=$2
    local listing line type path
    listing=$(tar -tvzf "$archive") || die "failed to inspect tar archive"
    [ -n "$listing" ] || die "release archive is empty"
    while IFS= read -r line; do
        type=${line:0:1}
        case "$type" in
            -|d) ;;
            *) die "archive contains disallowed non-regular entry type '$type': $line" ;;
        esac
    done <<< "$listing"
    while IFS= read -r path; do
        case "$path" in
            /*|*/../*|*/..|../*|..) die "archive contains unsafe path '$path'" ;;
        esac
        case "$path" in
            "$expected_root"|"$expected_root"/*) ;;
            *) die "archive entry '$path' escapes expected root '$expected_root'" ;;
        esac
    done < <(tar -tzf "$archive")
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || die "--version requires an argument"
            VERSION=$2; shift 2 ;;
        --prerelease)
            PRERELEASE=1; shift ;;
        --prefix)
            [ "$#" -ge 2 ] || die "--prefix requires an argument"
            PREFIX=$2; shift 2 ;;
        --config-dir)
            [ "$#" -ge 2 ] || die "--config-dir requires an argument"
            CONFIG_DIR=$2; shift 2 ;;
        --archive)
            [ "$#" -ge 2 ] || die "--archive requires an argument"
            ARCHIVE_PATH=$2; shift 2 ;;
        --checksums)
            [ "$#" -ge 2 ] || die "--checksums requires an argument"
            CHECKSUMS_PATH=$2; shift 2 ;;
        --verify-attestation)
            VERIFY_ATTESTATION=1; shift ;;
        --install-systemd)
            INSTALL_SYSTEMD=1; shift ;;
        --uninstall)
            UNINSTALL=1; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            die "unknown argument '$1'" ;;
    esac
done

if [ -z "$PREFIX" ]; then
    if [ "$(id -u)" -eq 0 ]; then
        PREFIX="/usr/local"
    else
        PREFIX="${HOME}/.local"
    fi
fi
if [ -z "$CONFIG_DIR" ]; then
    if [ "$(id -u)" -eq 0 ]; then
        CONFIG_DIR="/etc/openvpn-go"
    else
        CONFIG_DIR="${HOME}/.config/openvpn-go"
    fi
fi
BIN_DIR="$PREFIX/bin"

if [ "$UNINSTALL" -eq 1 ]; then
    for bin in openvpn-go ovpn-inspect ovpn-xray; do
        if [ -f "$BIN_DIR/$bin" ]; then
            rm -f -- "$BIN_DIR/$bin"
            printf 'Removed %s\n' "$BIN_DIR/$bin"
        fi
    done
    if [ "$(id -u)" -eq 0 ]; then
        for unit in openvpn-go-client@.service openvpn-go-server@.service; do
            if [ -f "/etc/systemd/system/$unit" ]; then
                rm -f -- "/etc/systemd/system/$unit"
                printf 'Removed /etc/systemd/system/%s\n' "$unit"
            fi
        done
    fi
    printf 'Uninstall complete. User configuration directory preserved at %s\n' "$CONFIG_DIR"
    exit 0
fi

TARGET=$(detect_platform)
WORK=$(mktemp -d)
BACKUP_DIR="$WORK/backup"
EXTRACT_DIR="$WORK/extract"
mkdir -p "$BACKUP_DIR" "$EXTRACT_DIR"
cleanup() {
    rm -rf -- "$WORK"
}
trap cleanup EXIT

if [ -n "$ARCHIVE_PATH" ] || [ -n "$CHECKSUMS_PATH" ]; then
    [ -n "$ARCHIVE_PATH" ] && [ -n "$CHECKSUMS_PATH" ] || die "--archive and --checksums must be provided together"
    [ -f "$ARCHIVE_PATH" ] || die "archive not found: $ARCHIVE_PATH"
    [ -f "$CHECKSUMS_PATH" ] || die "checksums manifest not found: $CHECKSUMS_PATH"
    ARCHIVE_NAME=$(basename "$ARCHIVE_PATH")
    if [ -z "$VERSION" ]; then
        VERSION=$(printf '%s' "$ARCHIVE_NAME" | sed -E "s/^openvpn-go-(v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)-${TARGET}\.tar\.gz$/\1/")
    fi
    valid_semver "$VERSION" || die "could not determine valid SemVer version (pass --version)"
    EXPECTED_ARCHIVE="openvpn-go-${VERSION}-${TARGET}.tar.gz"
    [ "$ARCHIVE_NAME" = "$EXPECTED_ARCHIVE" ] || die "archive name '$ARCHIVE_NAME' does not match expected '$EXPECTED_ARCHIVE'"
    cp -- "$ARCHIVE_PATH" "$WORK/$EXPECTED_ARCHIVE"
    cp -- "$CHECKSUMS_PATH" "$WORK/SHA256SUMS"
else
    if [ -z "$VERSION" ]; then
        VERSION=$(resolve_latest_version "$WORK/release.json")
    else
        valid_semver "$VERSION" || die "invalid SemVer version '$VERSION'"
    fi
    EXPECTED_ARCHIVE="openvpn-go-${VERSION}-${TARGET}.tar.gz"
    fetch_https "$DOWNLOAD_BASE/$VERSION/$EXPECTED_ARCHIVE" "$WORK/$EXPECTED_ARCHIVE"
    fetch_https "$DOWNLOAD_BASE/$VERSION/SHA256SUMS" "$WORK/SHA256SUMS"
fi

verify_sha256 "$WORK/$EXPECTED_ARCHIVE" "$WORK/SHA256SUMS" "$EXPECTED_ARCHIVE"

if [ "$VERIFY_ATTESTATION" -eq 1 ]; then
    require_cmd gh
    gh attestation verify "$WORK/$EXPECTED_ARCHIVE" \
        --repo "$REPO" \
        --signer-workflow "$REPO/.github/workflows/release.yml" \
        --deny-self-hosted-runners \
        --predicate-type 'https://slsa.dev/provenance/v1' \
        || die "GitHub build provenance attestation verification failed"
fi

ROOT_NAME="openvpn-go-${VERSION}-${TARGET}"
validate_tar_entries "$WORK/$EXPECTED_ARCHIVE" "$ROOT_NAME"
tar -xzf "$WORK/$EXPECTED_ARCHIVE" -C "$EXTRACT_DIR"

STAGE="$EXTRACT_DIR/$ROOT_NAME"
[ -f "$STAGE/VERSION" ] || die "release archive missing VERSION file"
EMBEDDED_VERSION=$(tr -d '\r\n' < "$STAGE/VERSION")
[ "$EMBEDDED_VERSION" = "$VERSION" ] || die "archive VERSION '$EMBEDDED_VERSION' does not match requested '$VERSION'"
for bin in openvpn-go ovpn-inspect ovpn-xray; do
    [ -f "$STAGE/$bin" ] || die "release archive missing binary '$bin'"
done
if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
    [ "$(id -u)" -eq 0 ] || die "--install-systemd requires root privileges"
    for unit in openvpn-go-client@.service openvpn-go-server@.service; do
        [ -f "$STAGE/systemd/$unit" ] || die "archive missing systemd template '$unit'"
    done
fi

mkdir -p "$BIN_DIR" "$CONFIG_DIR"

SYSTEMD_BACKUP_DIR="$WORK/systemd-backup"
mkdir -p "$SYSTEMD_BACKUP_DIR"
CREATED_EXAMPLES=()

rollback_install() {
    for bin in openvpn-go ovpn-inspect ovpn-xray; do
        if [ -f "$BACKUP_DIR/$bin" ]; then
            mv -f -- "$BACKUP_DIR/$bin" "$BIN_DIR/$bin" || true
        else
            rm -f -- "$BIN_DIR/$bin" || true
        fi
    done
    if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
        for unit in openvpn-go-client@.service openvpn-go-server@.service; do
            if [ -f "$SYSTEMD_BACKUP_DIR/$unit" ]; then
                mv -f -- "$SYSTEMD_BACKUP_DIR/$unit" "/etc/systemd/system/$unit" || true
            else
                rm -f -- "/etc/systemd/system/$unit" || true
            fi
        done
    fi
    for ex in "${CREATED_EXAMPLES[@]}"; do
        rm -f -- "$ex" || true
    done
}

for bin in openvpn-go ovpn-inspect ovpn-xray; do
    if [ -f "$BIN_DIR/$bin" ]; then
        cp -p -- "$BIN_DIR/$bin" "$BACKUP_DIR/$bin"
    fi
done
if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
    for unit in openvpn-go-client@.service openvpn-go-server@.service; do
        if [ -f "/etc/systemd/system/$unit" ]; then
            cp -p -- "/etc/systemd/system/$unit" "$SYSTEMD_BACKUP_DIR/$unit"
        fi
    done
fi

install_ok=1
for bin in openvpn-go ovpn-inspect ovpn-xray; do
    tmp_dst="$BIN_DIR/.${bin}.new.$$"
    if ! install -m 0755 "$STAGE/$bin" "$tmp_dst" || ! mv -f -- "$tmp_dst" "$BIN_DIR/$bin"; then
        rm -f -- "$tmp_dst" || true
        install_ok=0
        break
    fi
done

if [ "$install_ok" -eq 1 ]; then
    if ! "$BIN_DIR/openvpn-go" --version >/dev/null 2>&1; then
        install_ok=0
    fi
fi

# Copy example files into config dir only when absent (never overwrite user configs).
if [ "$install_ok" -eq 1 ] && [ -d "$STAGE/examples" ]; then
    if ! mkdir -p "$CONFIG_DIR/examples"; then
        install_ok=0
    else
        for f in "$STAGE"/examples/*; do
            [ -f "$f" ] || continue
            base=$(basename "$f")
            if [ ! -e "$CONFIG_DIR/examples/$base" ]; then
                if install -m 0644 "$f" "$CONFIG_DIR/examples/$base"; then
                    CREATED_EXAMPLES+=("$CONFIG_DIR/examples/$base")
                else
                    install_ok=0
                    break
                fi
            fi
        done
    fi
fi

if [ "$install_ok" -eq 1 ] && [ "$INSTALL_SYSTEMD" -eq 1 ]; then
    for unit in openvpn-go-client@.service openvpn-go-server@.service; do
        if ! install -m 0644 "$STAGE/systemd/$unit" "/etc/systemd/system/$unit"; then
            install_ok=0
            break
        fi
    done
fi

if [ "$install_ok" -ne 1 ]; then
    rollback_install
    die "installation failed; previous installation restored"
fi

if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
    printf 'Installed systemd templates into /etc/systemd/system (not enabled or started).\n'
fi

printf 'Installed openvpn-go %s (%s) into %s\n' "$VERSION" "$TARGET" "$BIN_DIR"
printf 'Config directory: %s (existing configs preserved)\n' "$CONFIG_DIR"
printf 'Next steps: run "%s/openvpn-go doctor" before starting a tunnel.\n' "$BIN_DIR"
