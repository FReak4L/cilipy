#!/usr/bin/env bash
set -euo pipefail

# Hardened stdio MCP launcher for storytold/photocraft (`photocraft-cli`).
# Enforces headless CPU-safe execution (--headless --no-gpu), strict directory
# sandboxing, and zero stdout pollution so JSON-RPC framing stays intact.

PHOTOCRAFT_BIN="${PHOTOCRAFT_BIN:-${HOME}/.local/bin/photocraft-cli}"
DEFAULT_ROOT="${PHOTOCRAFT_DEFAULT_ROOT:-/root/agy-stack/data/workspace}"
READ_ROOT_RAW="${PHOTOCRAFT_READ_ROOT:-${DEFAULT_ROOT}}"
WRITE_ROOT_RAW="${PHOTOCRAFT_WRITE_ROOT:-${DEFAULT_ROOT}}"
EXTRA_READ_ROOTS_RAW="${PHOTOCRAFT_EXTRA_READ_ROOTS:-}"

if [[ ! -x "$PHOTOCRAFT_BIN" ]]; then
  echo "photocraft-mcp-launcher: binary not found or not executable: ${PHOTOCRAFT_BIN}" >&2
  exit 127
fi

resolve_existing_dir() {
  local raw="$1"
  local label="$2"
  if [[ -z "$raw" ]]; then
    echo "photocraft-mcp-launcher: ${label} must not be empty" >&2
    exit 2
  fi
  if [[ ! -d "$raw" ]]; then
    echo "photocraft-mcp-launcher: ${label} does not exist or is not a directory: ${raw}" >&2
    exit 2
  fi
  realpath -e "$raw"
}

validate_safe_root() {
  local resolved="$1"
  local label="$2"

  # Reject system roots, stack secret/config roots, account dirs, and credential folders.
  case "$resolved" in
    /|/root|/etc|/etc/*|/var|/var/lib|/var/lib/agy-telegram|/var/lib/agy-telegram/*|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/boot|/boot/*|/home|/opt|/usr|/usr/*)
      echo "photocraft-mcp-launcher: refusing unsafe ${label}: ${resolved}" >&2
      exit 2
      ;;
    /root/agy-stack|/root/agy-stack/config|/root/agy-stack/config/*|/root/agy-stack/scripts|/root/agy-stack/scripts/*|/root/agy-stack/src|/root/agy-stack/src/*|/root/agy-stack/systemd|/root/agy-stack/systemd/*|/root/agy-stack/data|/root/agy-stack/data/backups|/root/agy-stack/data/backups/*)
      echo "photocraft-mcp-launcher: refusing protected stack path for ${label}: ${resolved}" >&2
      exit 2
      ;;
  esac

  case "$resolved" in
    */.ssh|*/.ssh/*|*/.gemini|*/.gemini/*|*/.config/gh|*/.config/gh/*|*/.gnupg|*/.gnupg/*)
      echo "photocraft-mcp-launcher: refusing credential directory for ${label}: ${resolved}" >&2
      exit 2
      ;;
  esac
}

READ_ROOT="$(resolve_existing_dir "$READ_ROOT_RAW" "PHOTOCRAFT_READ_ROOT")"
WRITE_ROOT="$(resolve_existing_dir "$WRITE_ROOT_RAW" "PHOTOCRAFT_WRITE_ROOT")"

validate_safe_root "$READ_ROOT" "PHOTOCRAFT_READ_ROOT"
validate_safe_root "$WRITE_ROOT" "PHOTOCRAFT_WRITE_ROOT"

ARGS=(
  mcp
  --headless
  --no-gpu
  --automation-read-root "$READ_ROOT"
  --automation-write-root "$WRITE_ROOT"
)

# Optional colon-separated extra read roots (note: write-root is strictly single per upstream docs).
if [[ -n "$EXTRA_READ_ROOTS_RAW" ]]; then
  IFS=':' read -r -a EXTRA_ARR <<< "$EXTRA_READ_ROOTS_RAW"
  for extra in "${EXTRA_ARR[@]}"; do
    [[ -n "$extra" ]] || continue
    resolved_extra="$(resolve_existing_dir "$extra" "PHOTOCRAFT_EXTRA_READ_ROOTS")"
    validate_safe_root "$resolved_extra" "PHOTOCRAFT_EXTRA_READ_ROOTS"
    if [[ "$resolved_extra" != "$READ_ROOT" ]]; then
      ARGS+=(--automation-read-root "$resolved_extra")
    fi
  done
fi

exec "$PHOTOCRAFT_BIN" "${ARGS[@]}"
