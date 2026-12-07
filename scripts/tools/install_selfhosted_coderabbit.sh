#!/usr/bin/env bash
set -euo pipefail

# Bootstrap installer for the Self-Hosted, Docker-Free CodeRabbit-Grade Review Stack (Linux x86_64/arm64).
# Installs: ast-grep (Rust), actionlint (Go), shellcheck, gitleaks, and coderabbitai/ast-grep-essentials.

RULES_DIR="${CODERABBIT_RULES_DIR:-${HOME}/agy-stack/tools/coderabbit-rules/ast-grep-essentials}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)  AG_ARCH="x86_64"; AL_ARCH="amd64" ;;
  aarch64) AG_ARCH="aarch64"; AL_ARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

echo "[1/4] Installing ast-grep (Rust)..."
gh release download --repo ast-grep/ast-grep -p "app-${AG_ARCH}-unknown-linux-gnu.zip" -D "$TMP_DIR" --clobber
python3 -m zipfile -e "${TMP_DIR}/app-${AG_ARCH}-unknown-linux-gnu.zip" "${TMP_DIR}/ag"
install -m 0755 "${TMP_DIR}/ag/ast-grep" /usr/local/bin/ast-grep
/usr/local/bin/ast-grep --version

echo "[2/4] Installing actionlint..."
gh release download --repo rhysd/actionlint -p "*_linux_${AL_ARCH}.tar.gz" -D "$TMP_DIR" --clobber
tar -xzf "${TMP_DIR}"/*_linux_"${AL_ARCH}".tar.gz -C "$TMP_DIR" actionlint
install -m 0755 "${TMP_DIR}/actionlint" /usr/local/bin/actionlint
/usr/local/bin/actionlint --version

echo "[3/4] Checking shellcheck..."
if ! command -v shellcheck >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq && apt-get install -y -qq shellcheck
  apt-get clean -y
fi
shellcheck --version | head -n 2

echo "[4/4] Syncing coderabbitai/ast-grep-essentials ruleset -> ${RULES_DIR}..."
mkdir -p "$(dirname "$RULES_DIR")"
if [ -d "${RULES_DIR}/.git" ]; then
  git -C "$RULES_DIR" pull --ff-only
else
  git clone --depth 1 https://github.com/coderabbitai/ast-grep-essentials.git "$RULES_DIR"
fi

echo "Self-hosted CodeRabbit stack ready."
