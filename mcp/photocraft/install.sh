#!/usr/bin/env bash
set -euo pipefail

# Verified prebuilt installer for storytold/photocraft (`photocraft-cli` only).
# Downloads the pinned Linux release tarball (with .deb fallback if needed),
# verifies the pinned PGP signing key + SHA256SUMS signature + archive SHA-256,
# extracts ONLY `photocraft-cli`, and immediately cleans temporary files.

PHOTOCRAFT_VERSION="${PHOTOCRAFT_VERSION:-0.24.1}"
PHOTOCRAFT_REPO="${PHOTOCRAFT_REPO:-storytold/photocraft}"
PHOTOCRAFT_SIGNING_FPR="${PHOTOCRAFT_SIGNING_FPR:-2B76741B414AAD6CD33E631213A005C0B9D7C3ED}"
INSTALL_DIR="${INSTALL_DIR:-${HOME}/.local/bin}"
MIN_FREE_MB="${MIN_FREE_MB:-768}"
ASSET_FORMAT="${ASSET_FORMAT:-tar.gz}" # tar.gz or deb

DRY_RUN=0
CHECK_ONLY=0
SKIP_GPG=0

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Install the verified `photocraft-cli` prebuilt binary for headless MCP usage.

Options:
  --version <ver>       Release version without leading 'v' (default: 0.24.1)
  --install-dir <dir>   Target bin directory (default: $HOME/.local/bin)
  --format <tar.gz|deb> Archive format (default: tar.gz)
  --dry-run             Print planned download URLs and paths without downloading
  --check               Verify existing installation and exit 0 if ready
  --skip-gpg            Skip GPG verification (still verifies SHA256SUMS.txt)
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || { echo "Error: --version requires an argument" >&2; exit 2; }
      PHOTOCRAFT_VERSION="$2"
      shift 2
      ;;
    --install-dir)
      [[ $# -ge 2 ]] || { echo "Error: --install-dir requires an argument" >&2; exit 2; }
      INSTALL_DIR="$2"
      shift 2
      ;;
    --format)
      [[ $# -ge 2 ]] || { echo "Error: --format requires an argument" >&2; exit 2; }
      ASSET_FORMAT="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --check)
      CHECK_ONLY=1
      shift
      ;;
    --skip-gpg)
      SKIP_GPG=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ! "$PHOTOCRAFT_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)*$ ]]; then
  echo "Error: invalid PHOTOCRAFT_VERSION: ${PHOTOCRAFT_VERSION}" >&2
  exit 2
fi

if [[ "$ASSET_FORMAT" != "tar.gz" && "$ASSET_FORMAT" != "deb" ]]; then
  echo "Error: --format must be 'tar.gz' or 'deb' (got: ${ASSET_FORMAT})" >&2
  exit 2
fi

detect_arch() {
  local raw
  raw="${PHOTOCRAFT_ARCH:-$(uname -m)}"
  case "$raw" in
    x86_64|amd64) echo "x86_64" ;;
    aarch64|arm64) echo "aarch64" ;;
    *)
      echo "Error: unsupported Linux architecture: ${raw}" >&2
      exit 1
      ;;
  esac
}

ARCH="$(detect_arch)"
ASSET_NAME="photocraft-${PHOTOCRAFT_VERSION}-linux-${ARCH}.${ASSET_FORMAT}"
BASE_URL="https://github.com/${PHOTOCRAFT_REPO}/releases/download/v${PHOTOCRAFT_VERSION}"
ASSET_URL="${BASE_URL}/${ASSET_NAME}"
TARGET_BIN="${INSTALL_DIR}/photocraft-cli"

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  if [[ -x "$TARGET_BIN" ]]; then
    "$TARGET_BIN" --version
    exit 0
  fi
  echo "photocraft-cli not found or not executable at ${TARGET_BIN}" >&2
  exit 1
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  cat <<EOF
version=${PHOTOCRAFT_VERSION}
arch=${ARCH}
asset=${ASSET_NAME}
asset_url=${ASSET_URL}
sums_url=${BASE_URL}/SHA256SUMS.txt
sig_url=${BASE_URL}/SHA256SUMS.txt.asc
key_url=${BASE_URL}/release-signing-key.asc
signing_fpr=${PHOTOCRAFT_SIGNING_FPR}
target_bin=${TARGET_BIN}
EOF
  exit 0
fi

# Verify required host commands
for cmd in curl sha256sum tar awk; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "Error: required command not found: ${cmd}" >&2; exit 1; }
done
if [[ "$SKIP_GPG" -eq 0 ]]; then
  command -v gpg >/dev/null 2>&1 || { echo "Error: gpg not found (install gnupg or pass --skip-gpg)" >&2; exit 1; }
fi
if [[ "$ASSET_FORMAT" == "deb" ]]; then
  command -v dpkg-deb >/dev/null 2>&1 || { echo "Error: dpkg-deb not found for --format deb" >&2; exit 1; }
fi

# Pre-flight disk space check on /tmp and target install dir
check_free_mb() {
  local dir="$1"
  local probe="$dir"
  while [[ ! -d "$probe" && "$probe" != "/" ]]; do
    probe="$(dirname "$probe")"
  done
  local avail_kb
  avail_kb="$(df -Pk "$probe" | awk 'NR==2 {print $4}')"
  local avail_mb=$(( avail_kb / 1024 ))
  if (( avail_mb < MIN_FREE_MB )); then
    echo "Error: insufficient disk space on ${probe}: ${avail_mb} MB free (< ${MIN_FREE_MB} MB required)" >&2
    exit 1
  fi
}

check_free_mb "${TMPDIR:-/tmp}"
check_free_mb "$INSTALL_DIR"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/photocraft-install.XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

echo "[1/4] Downloading checksums & signature for v${PHOTOCRAFT_VERSION}..." >&2
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${WORK_DIR}/SHA256SUMS.txt"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt.asc" -o "${WORK_DIR}/SHA256SUMS.txt.asc"

if [[ "$SKIP_GPG" -eq 0 ]]; then
  curl -fsSL "${BASE_URL}/release-signing-key.asc" -o "${WORK_DIR}/release-signing-key.asc"
  mkdir -p "${WORK_DIR}/gnupg"
  chmod 700 "${WORK_DIR}/gnupg"
  gpg --homedir "${WORK_DIR}/gnupg" --batch --quiet --import "${WORK_DIR}/release-signing-key.asc"
  GPG_STATUS_FILE="${WORK_DIR}/gpg-status.txt"
  gpg --homedir "${WORK_DIR}/gnupg" --batch --status-fd 3 \
    --verify "${WORK_DIR}/SHA256SUMS.txt.asc" "${WORK_DIR}/SHA256SUMS.txt" \
    3>"${GPG_STATUS_FILE}" >&2
  # Bind VALIDSIG directly to the pinned primary key fingerprint (CWE-347).
  # VALIDSIG format: [GNUPG:] VALIDSIG <sig_fpr> <date> <ts> <exp> <ver> <res> <pk_algo> <hash_algo> <class> [primary_fpr]
  VALIDSIG_PRIMARY="$(awk '$1=="[GNUPG:]" && $2=="VALIDSIG" { print (NF >= 12 && $12 != "" ? $12 : $3); exit }' "${GPG_STATUS_FILE}")"
  if [[ "$VALIDSIG_PRIMARY" != "${PHOTOCRAFT_SIGNING_FPR}" ]]; then
    echo "Error: SHA256SUMS.txt.asc was not signed by pinned primary key ${PHOTOCRAFT_SIGNING_FPR} (got: ${VALIDSIG_PRIMARY:-none})" >&2
    exit 1
  fi
  echo "[1/4] GPG VALIDSIG verified against pinned primary key ${PHOTOCRAFT_SIGNING_FPR}." >&2
fi

EXPECTED_SHA="$(awk -v name="$ASSET_NAME" '$2 == name {print $1}' "${WORK_DIR}/SHA256SUMS.txt")"
if [[ -z "$EXPECTED_SHA" ]]; then
  echo "Error: ${ASSET_NAME} not listed in SHA256SUMS.txt" >&2
  exit 1
fi

echo "[2/4] Downloading ${ASSET_NAME}..." >&2
curl -fL --progress-bar "$ASSET_URL" -o "${WORK_DIR}/${ASSET_NAME}"

echo "[3/4] Verifying SHA-256 checksum..." >&2
printf '%s  %s\n' "$EXPECTED_SHA" "${WORK_DIR}/${ASSET_NAME}" | sha256sum -c - >&2

echo "[4/4] Extracting only photocraft-cli into ${TARGET_BIN}..." >&2
EXTRACT_DIR="${WORK_DIR}/extract"
mkdir -p "$EXTRACT_DIR" "$INSTALL_DIR"

extract_cli_from_tar_stream() {
  local archive="$1"
  local member=""
  if [[ "$ASSET_FORMAT" == "tar.gz" ]]; then
    member="$(tar -tzf "$archive" | awk '/(^|\/)photocraft-cli$/ {print; exit}')"
    if [[ -n "$member" ]]; then
      tar -xzf "$archive" -C "$EXTRACT_DIR" "$member"
      printf '%s\n' "${EXTRACT_DIR}/${member}"
      return 0
    fi
  else
    member="$(dpkg-deb --fsys-tarfile "$archive" | tar -tf - | awk '/(^|\/)photocraft-cli$/ {print; exit}')"
    if [[ -n "$member" ]]; then
      dpkg-deb --fsys-tarfile "$archive" | tar -xf - -C "$EXTRACT_DIR" "$member"
      printf '%s\n' "${EXTRACT_DIR}/${member}"
      return 0
    fi
  fi
  return 1
}

FOUND_BIN="$(extract_cli_from_tar_stream "${WORK_DIR}/${ASSET_NAME}" || true)"
if [[ -z "$FOUND_BIN" || ! -f "$FOUND_BIN" ]]; then
  echo "Error: photocraft-cli binary not found inside ${ASSET_NAME}" >&2
  exit 1
fi

TMP_TARGET="${TARGET_BIN}.tmp.$$"
install -m 0755 "$FOUND_BIN" "$TMP_TARGET"
mv -f "$TMP_TARGET" "$TARGET_BIN"

echo "Installed: ${TARGET_BIN}" >&2
"$TARGET_BIN" --version
