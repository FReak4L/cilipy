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

# Normalize legacy upstream rules for ast-grep >=0.50 strict schema:
# 1) Strip unknown top-level `ast-grep-essentials:` metadata key
# 2) Quarantine rules whose legacy util IDs contain characters disallowed by newer ast-grep
find "${RULES_DIR}/rules" -type f \( -name '*.yml' -o -name '*.yaml' \) -exec sed -i '/^ast-grep-essentials:/d' {} +
python3 - "$RULES_DIR" << 'PY'
import pathlib, re, subprocess, sys
root = pathlib.Path(sys.argv[1])
quarantine = root / "_incompatible_rules"
quarantine.mkdir(exist_ok=True)
for _ in range(200):
    r = subprocess.run(["ast-grep", "scan", "-c", str(root / "sgconfig.yml"), "/dev/null"], capture_output=True, text=True)
    if r.returncode == 0 or "Cannot parse rule" not in r.stderr:
        break
    m = re.search(r"Cannot parse rule (\S+)", r.stderr)
    if not m:
        break
    bad = pathlib.Path(m.group(1))
    rel = bad.relative_to(root / "rules")
    dest = quarantine / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    bad.rename(dest)
print(f"Active CodeRabbit ast-grep rules: {sum(1 for _ in (root / 'rules').rglob('*.y*ml'))}")
PY

echo "Self-hosted CodeRabbit stack ready."
