# Photocraft Headless MCP Integration (`cilipy`)

Integrates [`storytold/photocraft`](https://github.com/storytold/photocraft)'s native Rust stdio MCP server (`photocraft-cli mcp --headless --no-gpu`) into `cilipy` with cryptographic binary verification and strict directory sandboxing.

## Components

- `install.sh`: Downloads a pinned official `storytold/photocraft` Linux release (`v0.24.1`), verifies the pinned GPG signing key fingerprint (`2B76741B414AAD6CD33E631213A005C0B9D7C3ED`) + `SHA256SUMS.txt.asc` + archive SHA-256, extracts **only** `photocraft-cli`, and removes all temporary downloads immediately.
- `photocraft-mcp-launcher.sh`: Hardened stdio wrapper enforcing `--headless --no-gpu`, a denylist against system/secret directories, and zero stdout noise before `exec`.
- `sync_mcp_config.py`: Idempotent, atomic, permission-preserving (`0600`) updater for `mcp_config.json` with `--remove` rollback.
- `tests/test_photocraft_mcp.py`: Deterministic stdlib `unittest` suite (runs in CI without downloading large binaries).
- `tests/smoke_live_mcp.py`: Live end-to-end JSON-RPC stdio + PNG export + sandbox path-escape verification script.

## Quick Start

```bash
# 1. Install verified prebuilt binary (no Rust build needed)
./install.sh

# 2. Register MCP server across configs
python3 ./sync_mcp_config.py --backup-dir /tmp/photocraft-mcp-backups

# 3. Verify unit + live MCP tests
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 tests/smoke_live_mcp.py
```

## Security Boundary

- `PHOTOCRAFT_READ_ROOT` and `PHOTOCRAFT_WRITE_ROOT` MUST point to an isolated workspace directory.
- `photocraft-mcp-launcher.sh` refuses `/`, `/root`, `/etc`, `/var/lib/agy-telegram`, protected stack directories, and credential folders (`.ssh`, `.gemini`, `.config/gh`, `.gnupg`).
- **Multi-account isolation:** Registering the same read/write root across multiple accounts grants those accounts shared access to that directory. For per-account isolation, pass `--no-accounts` or explicit `--config <path>` with distinct `--read-root` and `--write-root` directories per account.
- Never commit downloaded `photocraft-cli` binaries or `.tar.gz`/`.deb` archives into Git.

## Rollback

```bash
# Remove the photocraft server key from synced configs:
python3 ./sync_mcp_config.py --remove
# To restore a previously customized photocraft entry verbatim, copy back
# the timestamped .bak file from your --backup-dir instead of --remove.

rm -f "${HOME}/.local/bin/photocraft-cli"
```
