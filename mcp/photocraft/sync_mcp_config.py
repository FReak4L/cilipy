#!/usr/bin/env python3
"""Idempotent MCP config updater for registering/removing the Photocraft server.

Updates one or more Gemini/Antigravity `mcp_config.json` files atomically while:
- Preserving all existing `mcpServers` entries untouched.
- Preserving restrictive file permissions (0600 or existing mode) on targets and backups.
- Never printing or logging secret values from config files.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SERVER_KEY = "photocraft"
DEFAULT_LAUNCHER = "/root/agy-stack/mcp/photocraft/photocraft-mcp-launcher.sh"
DEFAULT_BIN = "/root/.local/bin/photocraft-cli"
DEFAULT_ROOT = "/root/agy-stack/data/workspace"
DEFAULT_TARGETS = (
    "/root/agy-stack/config/gemini/mcp_config.json",
    "/root/.gemini/config/mcp_config.json",
)
DEFAULT_ACCOUNT_GLOB = "/var/lib/agy-telegram/accounts/*/home/.gemini/config/mcp_config.json"


def build_server_entry(
    launcher: str = DEFAULT_LAUNCHER,
    binary: str = DEFAULT_BIN,
    read_root: str = DEFAULT_ROOT,
    write_root: str = DEFAULT_ROOT,
) -> dict[str, Any]:
    return {
        "command": launcher,
        "env": {
            "PHOTOCRAFT_BIN": binary,
            "PHOTOCRAFT_READ_ROOT": read_root,
            "PHOTOCRAFT_WRITE_ROOT": write_root,
        },
    }


def _atomic_write_json(
    path: Path,
    payload: dict[str, Any],
    mode: int,
    uid: int | None = None,
    gid: int | None = None,
) -> None:
    encoded = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".mcp_config.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        if uid is not None and gid is not None:
            try:
                os.fchown(fd, uid, gid)
            except PermissionError:
                if os.geteuid() == 0:
                    raise
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _load_and_validate_config(path: Path) -> tuple[Path, dict[str, Any]]:
    resolved = path.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError(f"{path}: resolved target {resolved} is not a regular file")
    raw = resolved.read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: root JSON must be an object")
    servers = data.get("mcpServers")
    if servers is None:
        servers = {}
        data["mcpServers"] = servers
    if not isinstance(servers, dict):
        raise ValueError(f"{path}: 'mcpServers' must be a JSON object")
    return resolved, data


def update_config_file(
    path: Path,
    entry: dict[str, Any] | None,
    *,
    remove: bool = False,
    backup_dir: Path | None = None,
    dry_run: bool = False,
) -> str:
    if not path.exists():
        return "missing"

    resolved, data = _load_and_validate_config(path)
    servers = data["mcpServers"]

    if remove:
        if SERVER_KEY not in servers:
            return "unchanged"
        del servers[SERVER_KEY]
        action = "removed"
    else:
        assert entry is not None
        if servers.get(SERVER_KEY) == entry:
            return "unchanged"
        servers[SERVER_KEY] = entry
        action = "updated"

    if dry_run:
        return f"dry-run:{action}"

    st = resolved.stat()
    file_mode = stat.S_IMODE(st.st_mode) or 0o600

    if backup_dir is not None:
        backup_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(backup_dir, 0o700)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        safe_name = str(resolved).lstrip("/").replace("/", "__")
        dst = backup_dir / f"{safe_name}.{ts}.bak"
        shutil.copy2(resolved, dst)
        os.chmod(dst, 0o600)

    _atomic_write_json(resolved, data, file_mode, uid=st.st_uid, gid=st.st_gid)
    return action


def discover_targets(explicit: list[str], include_accounts: bool) -> list[Path]:
    if explicit:
        seen: set[Path] = set()
        targets: list[Path] = []
        for raw in explicit:
            p = Path(raw)
            key = p.resolve() if p.exists() else p
            if key in seen:
                continue
            seen.add(key)
            targets.append(p)
        return targets

    seen = set()
    targets = []
    candidates = list(DEFAULT_TARGETS)
    if include_accounts:
        candidates.extend(sorted(glob.glob(DEFAULT_ACCOUNT_GLOB)))

    for raw in candidates:
        p = Path(raw)
        if not p.exists():
            continue
        resolved = p.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        targets.append(p)
    return targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Register or remove Photocraft MCP in mcp_config.json files.")
    parser.add_argument("--config", action="append", default=[], help="Explicit config file path (repeatable).")
    parser.add_argument("--no-accounts", action="store_true", help="Skip /var/lib/agy-telegram/accounts/* configs.")
    parser.add_argument("--launcher", default=DEFAULT_LAUNCHER, help="Path to photocraft-mcp-launcher.sh.")
    parser.add_argument("--binary", default=DEFAULT_BIN, help="Path to photocraft-cli binary.")
    parser.add_argument("--read-root", default=DEFAULT_ROOT, help="Allowed --automation-read-root directory.")
    parser.add_argument("--write-root", default=DEFAULT_ROOT, help="Allowed --automation-write-root directory.")
    parser.add_argument("--backup-dir", default="", help="Optional directory to write 0600 backups before editing.")
    parser.add_argument("--remove", action="store_true", help="Remove the photocraft entry instead of adding it.")
    parser.add_argument("--dry-run", action="store_true", help="Report planned changes without modifying files.")
    args = parser.parse_args(argv)

    targets = discover_targets(args.config, include_accounts=not args.no_accounts)
    if not targets:
        print("No target mcp_config.json files found.", file=sys.stderr)
        return 1

    # Two-phase validation: verify every existing target parses cleanly before writing any file.
    for target in targets:
        if target.exists():
            _load_and_validate_config(target)

    entry = None if args.remove else build_server_entry(
        launcher=args.launcher,
        binary=args.binary,
        read_root=args.read_root,
        write_root=args.write_root,
    )
    backup_dir = Path(args.backup_dir) if args.backup_dir else None

    for target in targets:
        status = update_config_file(
            target,
            entry,
            remove=args.remove,
            backup_dir=backup_dir,
            dry_run=args.dry_run,
        )
        print(f"{status}: {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
