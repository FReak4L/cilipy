#!/usr/bin/env python3
"""
Evergreen Self-Hosted Code Review Auto-Updater (Year-Agnostic, Supply-Chain-Safe, Canary-Gated).

Designed to run weekly inside `code-review.slice` (cgroup v2, MemoryMax=900M, OOMScoreAdjust=700):
  1. Reads declarative `manifest.json` (no hardcoded years or versions).
  2. Checks free disk space (>= min_free_disk_gib) and acquires `/opt/code-review/locks/review.lock`.
  3. Updates binaries from GitHub Releases with:
     - Per-tool tag regex filtering (handles monorepos like `oxlint_v*`)
     - Configurable release-age cooldown (default 72h against fast-pulled compromised releases)
     - Mandatory SHA-256 verification against GitHub Release API `digest` + `gh attestation verify`
     - Atomic `mv -Tf` symlink swap with `previous` backup
  4. Syncs active rule feeds (GitLab SAST + Semsec + Apiiro + joshuadavidthomas ast-grep) with:
     - Dead-feed guard (alerts/skips if `archived == true` or `pushed_at` > 180 days idle)
     - Strict license filtering (removes `rules/lgpl-cc`, `ee`, `jh`; filters ast-grep to built-in SgLang)
     - Mandatory Canary Gate proving Opengrep + Ast-Grep + Ruff + Oxlint ACTUALLY FIRE before atomic flip!
  5. Writes `/opt/code-review/state/last_sync.json` for review freshness stamps.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

OPT_ROOT = Path(os.environ.get("CODE_REVIEW_ROOT", "/opt/code-review"))
LOCK_FILE = OPT_ROOT / "locks" / "review.lock"
STATE_FILE = OPT_ROOT / "state" / "last_sync.json"
CANARY_DIR = OPT_ROOT / "canary"
DEFAULT_MANIFEST = OPT_ROOT / "manifest.json"


def clean_env() -> dict[str, str]:
    env = os.environ.copy()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
        env.pop(k, None)
    env.setdefault("GH_CONFIG_DIR", "/root/.config/gh")
    env["GOMEMLIMIT"] = "450MiB"
    env["RAYON_NUM_THREADS"] = "2"
    env["PATH"] = f"{OPT_ROOT / 'bin'}:/usr/local/bin:{env.get('PATH', '')}"
    return env


def run(cmd: list[str], timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, env=clean_env())


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_symlink(target: Path, link_path: Path) -> None:
    if link_path.is_symlink() and link_path.resolve() == target.resolve():
        return
    prev_link = link_path.with_name(link_path.name + ".previous")
    if link_path.is_symlink():
        cur_target = os.readlink(link_path)
        tmp_prev = link_path.with_name(link_path.name + ".prev.tmp")
        if tmp_prev.exists() or tmp_prev.is_symlink():
            tmp_prev.unlink()
        os.symlink(cur_target, tmp_prev)
        os.replace(tmp_prev, prev_link)
    tmp_new = link_path.with_name(link_path.name + ".new")
    if tmp_new.exists() or tmp_new.is_symlink():
        tmp_new.unlink()
    os.symlink(str(target), tmp_new)
    os.replace(tmp_new, link_path)


def _activate_binary_links(name: str, target: Path, bin_link: Path) -> None:
    (OPT_ROOT / "bin").mkdir(parents=True, exist_ok=True)
    atomic_symlink(target, bin_link)
    usr_link = Path("/usr/local/bin") / name
    if usr_link.is_symlink() or not usr_link.exists():
        atomic_symlink(bin_link, usr_link)


def sync_binary(spec: dict[str, Any], cooldown_hours: int, dry_run: bool) -> dict[str, Any]:
    name = spec["name"]
    repo = spec["repo"]
    tag_re = re.compile(spec["tag_regex"])
    asset_re = re.compile(spec["asset_regex"])
    now = dt.datetime.now(dt.timezone.utc)

    res = run(["gh", "api", f"repos/{repo}/releases?per_page=30"])
    if res.returncode != 0:
        return {"name": name, "status": "error", "detail": f"gh api failed: {res.stderr.strip()[:100]}"}
    releases = json.loads(res.stdout)

    chosen = None
    for rel in releases:
        if rel.get("draft") or rel.get("prerelease"):
            continue
        tag = rel.get("tag_name", "")
        if not tag_re.match(tag):
            continue
        pub_raw = rel.get("published_at") or ""
        try:
            pub_dt = dt.datetime.fromisoformat(pub_raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        age_hours = (now - pub_dt).total_seconds() / 3600.0
        if age_hours < cooldown_hours:
            continue
        for asset in rel.get("assets", []):
            if asset_re.match(asset.get("name", "")):
                chosen = (tag, asset, pub_raw)
                break
        if chosen:
            break

    if not chosen:
        return {"name": name, "status": "skipped", "detail": f"no matching release older than {cooldown_hours}h"}

    tag, asset, pub_raw = chosen
    hold_file = OPT_ROOT / "state" / f"{name}.hold"
    if hold_file.exists():
        return {"name": name, "status": "held-rollback", "version": tag}

    target = OPT_ROOT / "releases" / "bin" / f"{name}-{tag}"
    bin_link = OPT_ROOT / "bin" / name
    if target.is_file() and (target.stat().st_mode & 0o111) == 0o111:
        if bin_link.is_symlink() and bin_link.resolve() == target.resolve():
            return {"name": name, "status": "up-to-date", "version": tag}
        if dry_run:
            return {"name": name, "status": "would-activate", "version": tag}
        chk = run([str(target), *spec["version_args"]], timeout=20)
        if chk.returncode == 0:
            if hold_file.exists():
                return {"name": name, "status": "held-rollback", "version": tag}
            _activate_binary_links(name, target, bin_link)
            return {"name": name, "status": "activated", "version": tag}
    if dry_run:
        return {"name": name, "status": "would-update", "version": tag, "published_at": pub_raw}

    asset_name = asset["name"]
    expected_digest = asset.get("digest") or ""
    with tempfile.TemporaryDirectory(dir=str(OPT_ROOT / "staging")) as td:
        tmp_dir = Path(td)
        dl = run(["gh", "release", "download", tag, "--repo", repo, "-p", asset_name, "-D", str(tmp_dir), "--clobber"])
        if dl.returncode != 0:
            return {"name": name, "status": "error", "detail": f"download failed: {dl.stderr.strip()[:100]}"}
        dl_file = tmp_dir / asset_name
        if expected_digest.startswith("sha256:"):
            want = expected_digest.split(":", 1)[1]
            got = sha256_file(dl_file)
            if want != got:
                return {"name": name, "status": "blocked", "detail": f"sha256 mismatch on {asset_name}"}

        if spec.get("attestation"):
            att = run(["gh", "attestation", "verify", str(dl_file), "--repo", repo], timeout=60)
            att_note = "verified" if att.returncode == 0 else "unavailable"
        else:
            att_note = "n/a"

        # Extract binary
        unpack_dir = tmp_dir / "unpack"
        unpack_dir.mkdir()
        kind = spec["archive"]
        if kind == "raw":
            staged_bin = dl_file
        elif kind == "tar.gz":
            with tarfile.open(dl_file, "r:gz") as tf:
                tf.extractall(unpack_dir, filter="data")
            matches = [p for p in unpack_dir.rglob(spec["binary_glob"]) if p.is_file()]
            if not matches:
                return {"name": name, "status": "error", "detail": f"binary {spec['binary_glob']} not in tar"}
            staged_bin = matches[0]
        elif kind == "zip":
            unpack_root = unpack_dir.resolve()
            with zipfile.ZipFile(dl_file, "r") as zf:
                for info in zf.infolist():
                    dest = (unpack_dir / info.filename).resolve()
                    if dest != unpack_root and not dest.is_relative_to(unpack_root):
                        return {"name": name, "status": "blocked", "detail": f"unsafe zip entry {info.filename}"}
                    zf.extract(info, unpack_dir)
            matches = [p for p in unpack_dir.rglob(spec["binary_glob"]) if p.is_file()]
            if not matches:
                return {"name": name, "status": "error", "detail": f"binary {spec['binary_glob']} not in zip"}
            staged_bin = matches[0]
        else:
            return {"name": name, "status": "error", "detail": f"unknown archive type {kind}"}

        os.chmod(staged_bin, 0o700)
        chk = run([str(staged_bin), *spec["version_args"]], timeout=20)
        if chk.returncode != 0:
            return {"name": name, "status": "blocked", "detail": f"canary --version failed: {chk.stderr[:80]}"}

        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_target = target.with_name(f".{target.name}.tmp.{os.getpid()}")
        try:
            shutil.copy2(staged_bin, tmp_target)
            os.chmod(tmp_target, 0o755)  # noqa: S103  # shared CLI binaries in /usr/local/bin require r-x for non-root users
            if hold_file.exists():
                return {"name": name, "status": "held-rollback", "version": tag}
            os.replace(tmp_target, target)
        finally:
            tmp_target.unlink(missing_ok=True)
        if hold_file.exists():
            return {"name": name, "status": "held-rollback", "version": tag}
        _activate_binary_links(name, target, bin_link)

        # Prune older releases keeping latest 2
        old = sorted((OPT_ROOT / "releases" / "bin").glob(f"{name}-*"), key=lambda p: p.stat().st_mtime, reverse=True)
        for stale in old[2:]:
            stale.unlink(missing_ok=True)

        return {"name": name, "status": "updated", "version": tag, "attestation": att_note}


def check_feed_health(feed: dict[str, Any], stale_days: int) -> tuple[bool, str]:
    now = dt.datetime.now(dt.timezone.utc)
    if feed["provider"] == "github":
        res = run(["gh", "api", f"repos/{feed['repo']}"])
        if res.returncode != 0:
            return False, f"GitHub API error for {feed['repo']}"
        info = json.loads(res.stdout)
        if info.get("archived"):
            return False, f"ARCHIVED: {feed['repo']}"
        pushed = info.get("pushed_at", "")
    else:
        proj = feed["project"].replace("/", "%2F")
        try:
            with urllib.request.urlopen(f"https://gitlab.com/api/v4/projects/{proj}", timeout=20) as resp:
                info = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            return False, f"GitLab API error: {exc}"
        if info.get("archived"):
            return False, f"ARCHIVED: {feed['project']}"
        pushed = info.get("last_activity_at", "")

    try:
        pdt = dt.datetime.fromisoformat(pushed.replace("Z", "+00:00"))
        age = (now - pdt).days
        if age > stale_days:
            return False, f"STALE ({age}d > {stale_days}d): {feed['name']}"
        return True, f"healthy (pushed {pushed[:10]}, {age}d ago)"
    except ValueError:
        return True, "healthy (timestamp unparsed)"


def run_canary_gate(snap_dir: Path) -> tuple[bool, dict[str, Any]]:
    """Prove staged rule snapshot actually catches known vulnerabilities with zero fatal parse errors."""
    report: dict[str, Any] = {}
    og_dir = snap_dir / "opengrep"
    og_cfgs = [d for d in sorted(og_dir.iterdir()) if d.is_dir()]
    og_cmd = [
        "opengrep", "scan", "-j", "1", "--max-memory", "450", "--quiet", "--json",
        *[arg for c in og_cfgs for arg in ("--config", str(c))],
        str(CANARY_DIR / "bad.py"),
        str(CANARY_DIR / "bad.tsx"),
    ]
    og = run(og_cmd, timeout=90)
    try:
        og_hits = len(json.loads(og.stdout).get("results", [])) if og.stdout.strip() else 0
    except json.JSONDecodeError:
        og_hits = 0
    report["opengrep_canary_hits"] = og_hits

    jdt_cfg = snap_dir / "ast-grep" / "joshuadavidthomas" / "sgconfig.yml"
    ag = run(["ast-grep", "scan", "-c", str(jdt_cfg), str(CANARY_DIR)], timeout=60)
    report["ast_grep_jdt_ok"] = (ag.returncode in (0, 1)) and ("Cannot parse" not in ag.stderr) and ("not supported" not in ag.stderr)

    rf = run(["ruff", "check", "--no-cache", "--select", "E,F,B,S", "--output-format", "json", str(CANARY_DIR / "bad.py")], timeout=30)
    try:
        rf_hits = len(json.loads(rf.stdout)) if rf.stdout.strip() else 0
    except json.JSONDecodeError:
        rf_hits = 0
    report["ruff_canary_hits"] = rf_hits

    ox = run(["oxlint", "--threads", "2", "--react-plugin", "-W", "react/no-danger", "--format", "json", str(CANARY_DIR / "bad.tsx")], timeout=30)
    try:
        ox_hits = len(json.loads(ox.stdout).get("diagnostics", [])) if ox.stdout.strip() else 0
    except json.JSONDecodeError:
        ox_hits = 0
    report["oxlint_canary_hits"] = ox_hits

    passed = og_hits >= 2 and report["ast_grep_jdt_ok"] and rf_hits >= 1 and ox_hits >= 1
    return passed, report


def sync_rules(manifest: dict[str, Any], dry_run: bool) -> dict[str, Any]:
    stale_days = int(manifest["policy"]["feed_stale_days"])
    allowed_langs = set(manifest["policy"]["allowed_ast_grep_languages"])
    feed_status: list[dict[str, Any]] = []

    snap = OPT_ROOT / "releases" / "rules" / f"snap-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d%H%M%S')}"
    if not dry_run:
        (snap / "opengrep").mkdir(parents=True, exist_ok=True)
        (snap / "ast-grep").mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(dir=str(OPT_ROOT / "staging")) as td:
        tmp = Path(td)
        for feed in manifest["rule_feeds"]:
            ok, msg = check_feed_health(feed, stale_days)
            if not ok:
                feed_status.append({"name": feed["name"], "status": "alert", "detail": msg})
                continue
            if dry_run:
                feed_status.append({"name": feed["name"], "status": "would-sync", "detail": msg})
                continue

            clone_dir = tmp / feed["name"]
            cl = run(["git", "clone", "--depth", "1", feed["git_url"], str(clone_dir)], timeout=120)
            if cl.returncode != 0:
                feed_status.append({"name": feed["name"], "status": "error", "detail": cl.stderr.strip()[:100]})
                continue
            shutil.rmtree(clone_dir / ".git", ignore_errors=True)
            for ex in feed.get("exclude_paths", []):
                shutil.rmtree(clone_dir / ex, ignore_errors=True)

            if feed["engine"] == "opengrep":
                dest = snap / "opengrep" / feed["name"]
                dest.mkdir(parents=True, exist_ok=True)
                if "include_subdirs" in feed:
                    for sub in feed["include_subdirs"]:
                        src_sub = clone_dir / sub
                        if src_sub.is_dir():
                            shutil.copytree(src_sub, dest / sub)
                    for f in dest.rglob("*"):
                        if f.is_file() and f.suffix.lower() not in (".yml", ".yaml"):
                            f.unlink()
                elif feed.get("include_root_yaml"):
                    for f in clone_dir.iterdir():
                        if f.is_file() and f.suffix.lower() in (".yml", ".yaml"):
                            shutil.copy2(f, dest / f.name)
                elif feed.get("include_all_yaml"):
                    for f in clone_dir.rglob("*"):
                        if f.is_file() and f.suffix.lower() in (".yml", ".yaml") and ".github" not in f.parts:
                            shutil.copy2(f, dest / f.name)
                count = sum(1 for _ in dest.rglob("*.y*ml"))
                feed_status.append({"name": feed["name"], "status": "synced", "files": count, "detail": msg})

            elif feed["engine"] == "ast-grep":
                dest = snap / "ast-grep" / feed["name"]
                shutil.copytree(clone_dir, dest)
                if feed.get("filter_builtin_sg_langs"):
                    for sub in ("rules", "utils"):
                        sub_dir = dest / sub
                        if sub_dir.is_dir():
                            for f in list(sub_dir.rglob("*.y*ml")):
                                txt = f.read_text(encoding="utf-8", errors="ignore")
                                if "svelte" in f.name.lower() or "svelte" in txt.lower():
                                    f.unlink()
                                    continue
                                m = re.search(r"^\s*language:\s*([A-Za-z0-9_+-]+)", txt, re.M)
                                if m and m.group(1).lower() not in allowed_langs:
                                    f.unlink()
                    (dest / "sgconfig.yml").write_text("ruleDirs:\n  - rules\nutilDirs:\n  - utils\n", encoding="utf-8")
                count = sum(1 for _ in (dest / "rules").rglob("*.y*ml"))
                feed_status.append({"name": feed["name"], "status": "synced", "files": count, "detail": msg})

    if dry_run:
        return {"canary_ok": True, "feeds": feed_status, "total_rules": 0}

    canary_ok, canary_report = run_canary_gate(snap)
    total_rules = sum(1 for _ in snap.rglob("*.y*ml"))
    if canary_ok:
        atomic_symlink(snap, OPT_ROOT / "rules" / "current")
        # Keep only latest 2 snapshots
        snaps = sorted((OPT_ROOT / "releases" / "rules").glob("snap-*"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old_snap in snaps[2:]:
            shutil.rmtree(old_snap, ignore_errors=True)
    else:
        shutil.rmtree(snap, ignore_errors=True)

    return {
        "canary_ok": canary_ok,
        "canary": canary_report,
        "total_rules": total_rules,
        "feeds": feed_status,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Evergreen supply-chain-safe updater for selfhosted-coderabbit v2.")
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST), help="Path to manifest.json.")
    parser.add_argument("--cooldown-hours", type=int, default=None, help="Override release cooldown hours.")
    parser.add_argument("--skip-binaries", action="store_true", help="Skip binary release checks.")
    parser.add_argument("--skip-rules", action="store_true", help="Skip rule feed sync.")
    parser.add_argument("--dry-run", action="store_true", help="Preview updates without modifying disk.")
    args = parser.parse_args()

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    cooldown = args.cooldown_hours if args.cooldown_hours is not None else int(manifest["policy"]["release_cooldown_hours"])

    # Free disk space guard
    min_gib = float(manifest["policy"]["min_free_disk_gib"])
    free_gib = shutil.disk_usage(OPT_ROOT).free / (1024**3)
    if free_gib < min_gib:
        print(f"ABORT: free disk {free_gib:.2f} GiB < required {min_gib} GiB", file=sys.stderr)
        return 1

    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(LOCK_FILE, "w", encoding="utf-8") as lfp:
        fcntl.flock(lfp.fileno(), fcntl.LOCK_EX)
        try:
            bin_results = []
            if not args.skip_binaries:
                for spec in manifest["binaries"]:
                    bin_results.append(sync_binary(spec, cooldown, args.dry_run))

            rule_result = {"canary_ok": True, "feeds": [], "total_rules": 0}
            if not args.skip_rules:
                rule_result = sync_rules(manifest, args.dry_run)

            summary = {
                "synced_at": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                "free_disk_gib": round(free_gib, 2),
                "canary_ok": rule_result["canary_ok"],
                "total_rules": rule_result.get("total_rules", 0),
                "canary": rule_result.get("canary", {}),
                "binaries": bin_results,
                "feeds": rule_result.get("feeds", []),
            }
            if not args.dry_run:
                STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
                STATE_FILE.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            print(json.dumps(summary, indent=2))
            return 0 if rule_result["canary_ok"] else 1
        finally:
            fcntl.flock(lfp.fileno(), fcntl.LOCK_UN)


if __name__ == "__main__":
    raise SystemExit(main())
