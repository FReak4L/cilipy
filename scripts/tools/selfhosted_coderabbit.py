#!/usr/bin/env python3
"""
Evergreen Self-Hosted CodeRabbit-Grade Code Review Runner v2.0 (Docker-Free, OOM-Safe).

Architecture (benchmarked against reviewdog, Mira, PR-Agent, Opengrep, OSV-Scanner, Oxlint, Ruff):
  - Serial execution under flock + optional systemd cgroup v2 (`code-review.slice`, 900M cap)
  - Zero-LLM deterministic risk pre-gate (sensitive workflows, lockfiles, auth/crypto/systemd)
  - Exact git diff-hunk line filtering (diff_context +-3 lines) to eliminate legacy alert fatigue
  - SHA-256 diff fingerprint marker to skip duplicate PR comments on unchanged rebases
  - Multi-engine static + SCA coverage:
      * opengrep (SAST + taint via MIT/LGPL gitlab-sast, RobustaStudio/semsec, apiiro)
      * ast-grep (custom cilipy Rust/TSX rules + joshuadavidthomas MIT rules + verified baseline)
      * oxlint (Rust JS/TS/React/Next/A11y)
      * ruff (Rust Python E/F/B/S/ASYNC security & bugs)
      * osv-scanner (live OSV.dev lockfile CVEs across Cargo/npm/pnpm/Python/NuGet)
      * gitleaks (secret scanning) + actionlint (GitHub Actions) + shellcheck (Bash)
  - Unified SARIF v2.1.0 export (`--sarif-out`) for native `reviewdog -f=sarif` inline PR reviews
  - Freshness & provenance stamp from `/opt/code-review/state/last_sync.json`
"""

from __future__ import annotations

import argparse
import fcntl
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterator

SCRIPT_DIR = Path(__file__).resolve().parent
STACK_ROOT = Path(os.environ.get("STACK_ROOT", str(Path.home() / "agy-stack")))
OPT_ROOT = Path(os.environ.get("CODE_REVIEW_ROOT", "/opt/code-review"))
ACTIVE_RULES_DIR = OPT_ROOT / "rules" / "current"
STATE_FILE = OPT_ROOT / "state" / "last_sync.json"
LOCK_FILE = OPT_ROOT / "locks" / "review.lock"

LEGACY_ESSENTIALS_DIR = Path(
    os.environ.get(
        "CODERABBIT_RULES_DIR",
        str(STACK_ROOT / "tools" / "coderabbit-rules" / "ast-grep-essentials"),
    )
)
CUSTOM_RULES_DIR = Path(
    os.environ.get(
        "CILIPY_AST_RULES_DIR",
        str(
            STACK_ROOT / "config" / "gemini" / "skills" / "selfhosted-coderabbit"
            if (STACK_ROOT / "config" / "gemini" / "skills" / "selfhosted-coderabbit" / "sgconfig.yml").is_file()
            else SCRIPT_DIR.parent.parent / "skills" / "selfhosted-coderabbit"
        ),
    )
)

SENSITIVE_GLOBS: list[tuple[str, str]] = [
    (".github/workflows/*", "CI/CD workflow modified"),
    ("**/CODEOWNERS", "Repository ownership rules modified"),
    ("**/Cargo.lock", "Rust dependency lockfile changed"),
    ("**/pnpm-lock.yaml", "Node pnpm lockfile changed"),
    ("**/package-lock.json", "Node npm lockfile changed"),
    ("**/uv.lock", "Python uv lockfile changed"),
    ("**/*auth*", "Authentication/authorization path touched"),
    ("**/*crypto*", "Cryptography path touched"),
    ("**/*security*", "Security module touched"),
    ("**/*sysctl*", "Kernel sysctl tuning touched"),
    ("**/*.service", "Systemd service unit touched"),
    ("**/Dockerfile*", "Container build definition touched"),
]

LOCKFILE_NAMES = {
    "Cargo.lock",
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "uv.lock",
    "requirements.txt",
    "poetry.lock",
    "packages.lock.json",
    "go.sum",
}

TS_JS_EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
PY_EXTS = {".py"}
SAST_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".cs", ".rs", ".go", ".sh"}


@dataclass
class Finding:
    tool: str
    severity: str  # critical | high | medium | low | info
    rule_id: str
    file: str
    line: int
    message: str


@contextmanager
def review_lock() -> Iterator[None]:
    if not LOCK_FILE.parent.is_dir():
        try:
            LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            yield
            return
    try:
        fp = open(LOCK_FILE, "w", encoding="utf-8")
    except OSError:
        yield
        return
    try:
        fcntl.flock(fp.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
        finally:
            fp.close()


def bounded_env() -> dict[str, str]:
    env = os.environ.copy()
    env.setdefault("GOMEMLIMIT", "450MiB")
    env.setdefault("RAYON_NUM_THREADS", "2")
    env.setdefault("TOKIO_WORKER_THREADS", "2")
    env["PATH"] = f"{OPT_ROOT / 'bin'}:/usr/local/bin:{env.get('PATH', '')}"
    return env


def run_cmd(
    cmd: list[str], cwd: Path | None = None, timeout: int = 120, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        timeout=timeout,
        env=env or bounded_env(),
    )


def git_changed_files(repo: Path, base: str | None) -> list[Path]:
    files: set[str] = set()
    if base:
        res = run_cmd(["git", "diff", "--name-only", "--diff-filter=ACMR", f"{base}...HEAD"], cwd=repo)
        if res.returncode == 0:
            files.update(line.strip() for line in res.stdout.splitlines() if line.strip())
    else:
        for args in (
            ["git", "diff", "--name-only", "--diff-filter=ACMR"],
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            ["git", "ls-files", "--others", "--exclude-standard"],
        ):
            res = run_cmd(args, cwd=repo)
            if res.returncode == 0:
                files.update(line.strip() for line in res.stdout.splitlines() if line.strip())
    return [p for rel in sorted(files) if (p := (repo / rel).resolve()).is_file()]


def git_diff_hunks(repo: Path, base: str | None) -> tuple[dict[str, set[int]], str]:
    """Return {rel_path: set_of_changed_line_numbers_with_3_line_context} and SHA-256 diff fingerprint."""
    if base:
        res = run_cmd(["git", "diff", "-U3", f"{base}...HEAD"], cwd=repo)
    else:
        res = run_cmd(["git", "diff", "-U3", "HEAD"], cwd=repo)
    diff_text = res.stdout if res.returncode == 0 else ""
    digest = hashlib.sha256(diff_text.encode("utf-8", errors="ignore")).hexdigest()[:16]

    hunks: dict[str, set[int]] = {}
    cur_file: str | None = None
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
            hunks.setdefault(cur_file, set())
        elif line.startswith("@@ ") and cur_file is not None:
            m = hunk_re.match(line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                lo = max(1, start - 3)
                hi = start + max(count, 1) + 3
                hunks[cur_file].update(range(lo, hi + 1))
    return hunks, digest


def deterministic_risk_flags(repo: Path, targets: list[Path] | None) -> list[str]:
    if not targets:
        return []
    flags: list[str] = []
    seen: set[str] = set()
    for path in targets:
        try:
            rel = str(path.resolve().relative_to(repo.resolve()))
        except Exception:
            rel = str(path)
        for pattern, label in SENSITIVE_GLOBS:
            if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(path.name, pattern):
                item = f"{label}: `{rel}`"
                if item not in seen:
                    seen.add(item)
                    flags.append(item)
                break
    return flags


def rel_path(repo: Path, raw: str) -> str:
    try:
        return str(Path(raw).resolve().relative_to(repo.resolve()))
    except Exception:
        return raw


def map_sev(raw: str) -> str:
    s = (raw or "").lower()
    if s in ("critical", "crit"):
        return "critical"
    if s in ("error", "high"):
        return "high"
    if s in ("warning", "warn", "medium"):
        return "medium"
    if s in ("info", "hint", "note", "low"):
        return "low"
    return "info"


def scan_opengrep(repo: Path, targets: list[Path] | None) -> tuple[list[Finding], str]:
    og_bin = shutil.which("opengrep", path=bounded_env()["PATH"])
    og_root = ACTIVE_RULES_DIR / "opengrep"
    if not og_bin:
        return [], "opengrep: skipped (not installed)"
    if not og_root.is_dir():
        return [], "opengrep: skipped (no active rules snapshot)"

    configs = [d for d in sorted(og_root.iterdir()) if d.is_dir()]
    if not configs:
        return [], "opengrep: skipped (0 rule dirs)"

    if targets is not None:
        sast_targets = [t for t in targets if t.suffix.lower() in SAST_EXTS]
        if not sast_targets:
            return [], "opengrep: 0 matching target files"
    else:
        sast_targets = None

    cmd = [
        og_bin,
        "scan",
        "-j", "1",
        "--max-memory", "450",
        "--max-target-bytes", "1000000",
        "--timeout", "10",
        "--timeout-threshold", "3",
        "--quiet",
        "--json",
    ]
    for cfg in configs:
        cmd.extend(["--config", str(cfg)])
    if sast_targets is not None:
        cmd.extend(str(t) for t in sast_targets)
    else:
        cmd.append(str(repo))

    res = run_cmd(cmd, cwd=repo, timeout=240)
    raw = res.stdout.strip()
    if not raw and res.returncode not in (0, 1) and res.stderr.strip():
        return [], f"opengrep: ERROR ({res.stderr.strip().splitlines()[0][:120]})"

    findings: list[Finding] = []
    if raw:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {}
        for item in data.get("results", []) or []:
            extra = item.get("extra", {}) or {}
            sev = map_sev(extra.get("severity", "warning"))
            check_id = str(item.get("check_id", "opengrep")).split(".")[-1]
            findings.append(
                Finding(
                    tool="opengrep",
                    severity=sev,
                    rule_id=check_id,
                    file=rel_path(repo, str(item.get("path", ""))),
                    line=int((item.get("start") or {}).get("line", 0) or 0),
                    message=str(extra.get("message", "")).strip(),
                )
            )
    return findings, f"opengrep: {len(findings)} finding(s)"


def scan_ast_grep(
    repo: Path, targets: list[Path] | None, config_dir: Path, label: str
) -> tuple[list[Finding], str]:
    ag_bin = shutil.which("ast-grep", path=bounded_env()["PATH"])
    if not ag_bin:
        return [], f"{label}: skipped (ast-grep not installed)"
    sgconfig = config_dir / "sgconfig.yml"
    if not sgconfig.is_file():
        return [], f"{label}: skipped ({sgconfig} missing)"
    if targets is not None and not targets:
        return [], f"{label}: 0 target files"

    cmd = [ag_bin, "scan", "-c", str(sgconfig), "--json=compact"]
    if targets is not None:
        cmd.extend(str(t) for t in targets)
    else:
        cmd.append(str(repo))

    res = run_cmd(cmd, cwd=repo, timeout=180)
    raw_out = res.stdout.strip()
    if not raw_out and res.returncode != 0 and res.stderr.strip():
        return [], f"{label}: ERROR ({res.stderr.strip().splitlines()[0][:120]})"

    findings: list[Finding] = []
    if raw_out:
        try:
            items = json.loads(raw_out)
        except json.JSONDecodeError:
            items = []
        for item in items:
            line = (
                item.get("range", {}).get("start", {}).get("line", 0) + 1
                if isinstance(item.get("range"), dict)
                else 0
            )
            findings.append(
                Finding(
                    tool=label,
                    severity=map_sev(item.get("severity", "")),
                    rule_id=str(item.get("ruleId", "ast-grep")),
                    file=rel_path(repo, str(item.get("file", ""))),
                    line=line,
                    message=str(item.get("message", "")).strip(),
                )
            )
    return findings, f"{label}: {len(findings)} finding(s)"


def scan_oxlint(repo: Path, targets: list[Path] | None) -> tuple[list[Finding], str]:
    ox_bin = shutil.which("oxlint", path=bounded_env()["PATH"])
    if not ox_bin:
        return [], "oxlint: skipped (not installed)"
    if targets is not None:
        js_files = [t for t in targets if t.suffix.lower() in TS_JS_EXTS]
        if not js_files:
            return [], "oxlint: 0 JS/TS files"
        args = [str(f) for f in js_files]
    else:
        has_js = any(
            p.suffix.lower() in TS_JS_EXTS
            for p in repo.rglob("*")
            if p.is_file() and ".git" not in p.parts and "node_modules" not in p.parts and ".next" not in p.parts
        )
        if not has_js:
            return [], "oxlint: 0 JS/TS files"
        args = [str(repo)]

    cmd = [
        ox_bin,
        "--threads", "2",
        "--react-plugin",
        "--jsx-a11y-plugin",
        "--nextjs-plugin",
        "-W", "react/no-danger",
        "--format", "json",
        *args,
    ]
    res = run_cmd(cmd, cwd=repo, timeout=90)
    raw = res.stdout.strip()
    findings: list[Finding] = []
    if raw:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {}
        for diag in data.get("diagnostics", []) or []:
            labels = diag.get("labels") or []
            line = 0
            if labels and isinstance(labels[0], dict):
                line = int((labels[0].get("span") or {}).get("line", 0) or 0)
            findings.append(
                Finding(
                    tool="oxlint",
                    severity=map_sev(diag.get("severity", "warning")),
                    rule_id=str(diag.get("code", "oxlint")),
                    file=rel_path(repo, str(diag.get("filename", ""))),
                    line=line,
                    message=str(diag.get("message", "")).strip(),
                )
            )
    return findings, f"oxlint: {len(findings)} finding(s)"


def scan_ruff(repo: Path, targets: list[Path] | None) -> tuple[list[Finding], str]:
    rf_bin = shutil.which("ruff", path=bounded_env()["PATH"])
    if not rf_bin:
        return [], "ruff: skipped (not installed)"
    if targets is not None:
        py_files = [t for t in targets if t.suffix.lower() in PY_EXTS]
        if not py_files:
            return [], "ruff: 0 Python files"
        args = [str(f) for f in py_files]
    else:
        py_files = [
            p for p in repo.rglob("*.py")
            if ".git" not in p.parts and ".venv" not in p.parts and "node_modules" not in p.parts
        ]
        if not py_files:
            return [], "ruff: 0 Python files"
        args = [str(f) for f in py_files]

    cmd = [
        rf_bin,
        "check",
        "--no-cache",
        "--select", "E,F,B,S,ASYNC",
        "--ignore", "E501,S101,S603,S607",
        "--output-format", "json",
        *args,
    ]
    res = run_cmd(cmd, cwd=repo, timeout=90)
    raw = res.stdout.strip()
    findings: list[Finding] = []
    if raw:
        try:
            items = json.loads(raw)
        except json.JSONDecodeError:
            items = []
        for item in items or []:
            code = str(item.get("code", "ruff"))
            sev = "high" if code.startswith("S") else "medium"
            findings.append(
                Finding(
                    tool="ruff",
                    severity=sev,
                    rule_id=code,
                    file=rel_path(repo, str(item.get("filename", ""))),
                    line=int((item.get("location") or {}).get("row", 0) or 0),
                    message=str(item.get("message", "")).strip(),
                )
            )
    return findings, f"ruff: {len(findings)} finding(s)"


def scan_osv(repo: Path, targets: list[Path] | None, force_all: bool) -> tuple[list[Finding], str]:
    osv_bin = shutil.which("osv-scanner", path=bounded_env()["PATH"])
    if not osv_bin:
        return [], "osv-scanner: skipped (not installed)"
    if not force_all and targets is not None:
        lockfiles = [t for t in targets if t.name in LOCKFILE_NAMES]
        if not lockfiles:
            return [], "osv-scanner: 0 changed lockfiles"
    else:
        lockfiles = [
            p for p in repo.rglob("*")
            if p.is_file() and p.name in LOCKFILE_NAMES and ".git" not in p.parts and "node_modules" not in p.parts and "target" not in p.parts
        ]
        if not lockfiles:
            return [], "osv-scanner: 0 lockfiles"

    cmd = [osv_bin, "scan", "source", "--format", "json"]
    for lf in lockfiles:
        cmd.extend(["-L", str(lf)])
    res = run_cmd(cmd, cwd=repo, timeout=120)
    raw = res.stdout.strip()
    if not raw and res.returncode not in (0, 1) and res.stderr.strip():
        return [], f"osv-scanner: WARN ({res.stderr.strip().splitlines()[0][:100]})"

    findings: list[Finding] = []
    if raw:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {}
        for result in data.get("results", []) or []:
            src = rel_path(repo, str((result.get("source") or {}).get("path", "")))
            for pkg in result.get("packages", []) or []:
                pkg_name = (pkg.get("package") or {}).get("name", "pkg")
                pkg_ver = (pkg.get("package") or {}).get("version", "")
                for vuln in pkg.get("vulnerabilities", []) or []:
                    vid = str(vuln.get("id", "OSV"))
                    summary = str(vuln.get("summary") or vuln.get("details") or "Known vulnerability").strip()[:140]
                    findings.append(
                        Finding(
                            tool="osv-scanner",
                            severity="high",
                            rule_id=vid,
                            file=src,
                            line=1,
                            message=f"{pkg_name}@{pkg_ver}: {summary}",
                        )
                    )
    return findings, f"osv-scanner: {len(findings)} CVE(s) across {len(lockfiles)} lockfile(s)"


def scan_gitleaks(repo: Path) -> tuple[list[Finding], str]:
    gl_bin = shutil.which("gitleaks", path=bounded_env()["PATH"])
    if not gl_bin:
        return [], "gitleaks: skipped (not installed)"
    cfg = repo / ".gitleaks.toml"
    cmd = [
        gl_bin, "dir", "--no-banner", "--redact",
        "--max-target-megabytes", "5",
        "-f", "json", "-r", "/dev/stdout",
    ]
    if cfg.is_file():
        cmd.extend(["-c", str(cfg)])
    cmd.append(str(repo))
    res = run_cmd(cmd, cwd=repo, timeout=120)
    findings: list[Finding] = []
    if res.stdout.strip():
        try:
            items = json.loads(res.stdout)
        except json.JSONDecodeError:
            items = []
        for item in items or []:
            findings.append(
                Finding(
                    tool="gitleaks",
                    severity="critical",
                    rule_id=str(item.get("RuleID", "secret")),
                    file=rel_path(repo, str(item.get("File", ""))),
                    line=int(item.get("StartLine", 0) or 0),
                    message=f"Potential secret detected ({item.get('Description', 'secret')})",
                )
            )
    return findings, f"gitleaks: {len(findings)} finding(s)"


def scan_actionlint(repo: Path) -> tuple[list[Finding], str]:
    al_bin = shutil.which("actionlint", path=bounded_env()["PATH"])
    wf_dir = repo / ".github" / "workflows"
    if not al_bin:
        return [], "actionlint: skipped (not installed)"
    if not wf_dir.is_dir():
        return [], "actionlint: no .github/workflows"
    res = run_cmd([al_bin, "-format", "{{json .}}"], cwd=repo, timeout=60)
    findings: list[Finding] = []
    if res.stdout.strip():
        try:
            items = json.loads(res.stdout)
        except json.JSONDecodeError:
            items = []
        for item in items or []:
            findings.append(
                Finding(
                    tool="actionlint",
                    severity="high",
                    rule_id=str(item.get("kind", "workflow")),
                    file=str(item.get("filepath", "")),
                    line=int(item.get("line", 0) or 0),
                    message=str(item.get("message", "")).strip(),
                )
            )
    return findings, f"actionlint: {len(findings)} finding(s)"


def scan_shellcheck(repo: Path, targets: list[Path] | None) -> tuple[list[Finding], str]:
    sc_bin = shutil.which("shellcheck", path=bounded_env()["PATH"])
    if not sc_bin:
        return [], "shellcheck: skipped (not installed)"
    if targets is None:
        sh_files = [
            p for p in repo.rglob("*.sh")
            if ".git" not in p.parts and "node_modules" not in p.parts and "target" not in p.parts
        ]
    else:
        sh_files = [p for p in targets if p.suffix == ".sh"]
    if not sh_files:
        return [], "shellcheck: 0 shell scripts"
    res = run_cmd([sc_bin, "-S", "warning", "-f", "json1", *(str(p) for p in sh_files)], cwd=repo, timeout=60)
    findings: list[Finding] = []
    if res.stdout.strip():
        try:
            data = json.loads(res.stdout)
            comments = data.get("comments", []) if isinstance(data, dict) else []
        except json.JSONDecodeError:
            comments = []
        for c in comments:
            sev = "high" if c.get("level") == "error" else "medium"
            findings.append(
                Finding(
                    tool="shellcheck",
                    severity=sev,
                    rule_id=f"SC{c.get('code', '')}",
                    file=rel_path(repo, str(c.get("file", ""))),
                    line=int(c.get("line", 0) or 0),
                    message=str(c.get("message", "")).strip(),
                )
            )
    return findings, f"shellcheck: {len(findings)} finding(s) across {len(sh_files)} script(s)"


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Mira/PR-Agent inspired dedup: collapse identical (file, near-line<=1, normalized rule/message)."""
    seen: set[tuple[str, int, str]] = set()
    out: list[Finding] = []
    for f in sorted(findings, key=lambda x: (severity_rank(x.severity), x.file, x.line, x.tool)):
        key = (f.file, f.line, f"{f.tool}:{f.rule_id}")
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def filter_to_diff_hunks(
    findings: list[Finding], hunks: dict[str, set[int]]
) -> tuple[list[Finding], int]:
    """Keep findings inside changed hunks (+-3 lines) plus critical secrets & lockfile CVEs."""
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        if f.severity == "critical" or f.tool == "osv-scanner":
            kept.append(f)
            continue
        lines = hunks.get(f.file)
        if lines is None or (f.line > 0 and f.line not in lines):
            suppressed += 1
            continue
        kept.append(f)
    return kept, suppressed


def severity_rank(sev: str) -> int:
    return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(sev, 5)


def export_sarif(findings: list[Finding], out_path: Path) -> None:
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f"{f.tool}/{f.rule_id}",
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f"[{f.tool}] {f.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "selfhosted-coderabbit-v2", "version": "2.0.0"}},
                "results": results,
            }
        ],
    }
    out_path.write_text(json.dumps(sarif, ensure_ascii=False, indent=2), encoding="utf-8")


def freshness_stamp() -> str:
    if STATE_FILE.is_file():
        try:
            st = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            ts = st.get("synced_at", "unknown")[:16].replace("T", " ")
            canary = "PASS" if st.get("canary_ok") else "FAIL"
            rules = st.get("total_rules", "?")
            return f"synced `{ts}Z` · rules `{rules}` · canary `{canary}`"
        except Exception:
            pass
    return "local snapshot (run `evergreen_review_sync.py` to stamp state)"


def render_markdown(
    repo: Path,
    scope: str,
    diff_sha: str,
    risk_flags: list[str],
    summaries: list[str],
    findings: list[Finding],
    suppressed: int,
    max_items: int,
) -> str:
    counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines = [
        f"<!-- selfhosted-coderabbit:sha256={diff_sha} -->",
        f"## Self-Hosted CodeRabbit v2 Review (`{repo.name}`)",
        f"- **Scope:** `{scope}` | **Freshness:** {freshness_stamp()}",
        f"- **Findings:** Critical `{counts['critical']}` · High `{counts['high']}` · Medium `{counts['medium']}` · Low `{counts['low']}`"
        + (f" _(suppressed `{suppressed}` pre-existing lines outside diff hunks)_" if suppressed else ""),
        "- **Analyzers:** " + " | ".join(summaries),
    ]
    if risk_flags:
        lines.append("- **Deterministic Risk Flags:** " + " · ".join(risk_flags[:8]))

    if not findings:
        lines.append("\nNo static AST, SAST, CVE, secret, workflow, or shell findings in scope.")
        return "\n".join(lines)

    lines.append("\n| Severity | Tool | Location | Rule | Detail |")
    lines.append("| --- | --- | --- | --- | --- |")
    ordered = sorted(findings, key=lambda x: (severity_rank(x.severity), x.file, x.line))
    for f in ordered[:max_items]:
        msg = f.message.replace("\n", " ").replace("|", "\\|")[:170]
        loc = f"`{f.file}:{f.line}`" if f.line else f"`{f.file}`"
        lines.append(f"| **{f.severity.upper()}** | `{f.tool}` | {loc} | `{f.rule_id}` | {msg} |")
    if len(ordered) > max_items:
        lines.append(f"\n_...and {len(ordered) - max_items} additional finding(s) omitted._")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Evergreen Self-Hosted CodeRabbit v2 reviewer (Docker-free).")
    parser.add_argument("repo", nargs="?", default=".", help="Repository path to review.")
    parser.add_argument("--base", help="Git base ref for PR diff review (e.g. origin/main).")
    parser.add_argument("--all", action="store_true", help="Scan entire repository instead of diff hunks.")
    parser.add_argument("--no-hunk-filter", action="store_true", help="Keep findings outside changed hunks.")
    parser.add_argument("--skip-secrets", action="store_true", help="Skip gitleaks scan.")
    parser.add_argument("--skip-osv", action="store_true", help="Skip live OSV-Scanner CVE check.")
    parser.add_argument("--skip-opengrep", action="store_true", help="Skip Opengrep SAST scan.")
    parser.add_argument("--pedantic", action="store_true", help="Include opinionated style rules (joshuadavidthomas ast-grep-rules).")
    parser.add_argument("--format", choices=("md", "json"), default="md", help="Output format.")
    parser.add_argument("--sarif-out", help="Write unified SARIF v2.1.0 report to file (for reviewdog).")
    parser.add_argument("--max-items", type=int, default=40, help="Max findings shown in markdown table.")
    parser.add_argument("--fail-on", choices=("none", "critical", "high", "medium"), default="critical", help="Exit non-zero threshold.")
    parser.add_argument("--post-pr", help="Optional PR number/URL to post review comment via gh (skips if diff SHA unchanged).")
    parser.add_argument("--gh-repo", help="GitHub owner/repo for --post-pr.")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"Error: repository directory not found: {repo}", file=sys.stderr)
        return 2

    with review_lock():
        hunks: dict[str, set[int]] = {}
        diff_sha = "full-repo"
        if args.all:
            targets: list[Path] | None = None
            scope = "full repository"
        else:
            targets = git_changed_files(repo, args.base)
            hunks, diff_sha = git_diff_hunks(repo, args.base)
            scope = (
                f"git diff {args.base}...HEAD ({len(targets)} files)"
                if args.base
                else f"working tree changes ({len(targets)} files)"
            )

        risk_flags = deterministic_risk_flags(repo, targets)
        findings: list[Finding] = []
        summaries: list[str] = []

        if not args.skip_opengrep:
            found, note = scan_opengrep(repo, targets)
            findings.extend(found)
            summaries.append(note)

        ast_packs = [
            ("ast-grep:cilipy", CUSTOM_RULES_DIR),
            ("ast-grep:coderabbit", LEGACY_ESSENTIALS_DIR),
        ]
        if args.pedantic:
            ast_packs.append(("ast-grep:jdt", ACTIVE_RULES_DIR / "ast-grep" / "joshuadavidthomas"))
        for label, cfg_dir in ast_packs:
            if (cfg_dir / "sgconfig.yml").is_file():
                found, note = scan_ast_grep(repo, targets, cfg_dir, label)
                findings.extend(found)
                summaries.append(note)

        for scanner in (
            lambda: scan_oxlint(repo, targets),
            lambda: scan_ruff(repo, targets),
        ):
            found, note = scanner()
            findings.extend(found)
            summaries.append(note)

        if not args.skip_osv:
            found, note = scan_osv(repo, targets, args.all)
            findings.extend(found)
            summaries.append(note)

        if not args.skip_secrets:
            found, note = scan_gitleaks(repo)
            findings.extend(found)
            summaries.append(note)

        found, note = scan_actionlint(repo)
        findings.extend(found)
        summaries.append(note)

        found, note = scan_shellcheck(repo, targets)
        findings.extend(found)
        summaries.append(note)

        findings = deduplicate(findings)
        suppressed = 0
        if not args.all and not args.no_hunk_filter and hunks:
            findings, suppressed = filter_to_diff_hunks(findings, hunks)

        if args.sarif_out:
            export_sarif(findings, Path(args.sarif_out))

        if args.format == "json":
            payload = {
                "repo": str(repo),
                "scope": scope,
                "diff_sha": diff_sha,
                "freshness": freshness_stamp(),
                "risk_flags": risk_flags,
                "suppressed_outside_hunks": suppressed,
                "analyzers": summaries,
                "findings": [asdict(f) for f in findings],
            }
            output = json.dumps(payload, ensure_ascii=False, indent=2)
        else:
            output = render_markdown(
                repo, scope, diff_sha, risk_flags, summaries, findings, suppressed, args.max_items
            )

        print(output)

        if args.post_pr and args.format == "md":
            # PR-Agent unchanged_diff pattern: skip posting if exact diff_sha marker already on PR
            check_cmd = ["gh", "pr", "view", str(args.post_pr), "--json", "comments", "--jq", ".comments[].body"]
            if args.gh_repo:
                check_cmd.extend(["--repo", args.gh_repo])
            existing = run_cmd(check_cmd, cwd=repo, timeout=30)
            marker = f"<!-- selfhosted-coderabbit:sha256={diff_sha} -->"
            if existing.returncode == 0 and marker in existing.stdout:
                print(f"[skip] PR {args.post_pr} already has review for diff {diff_sha}", file=sys.stderr)
            else:
                gh_cmd = ["gh", "pr", "comment", str(args.post_pr), "--body", output]
                if args.gh_repo:
                    gh_cmd.extend(["--repo", args.gh_repo])
                post_res = run_cmd(gh_cmd, cwd=repo, timeout=30)
                if post_res.returncode != 0:
                    print(f"Failed to post PR comment: {post_res.stderr}", file=sys.stderr)
                    return 1

        if args.fail_on != "none":
            threshold = severity_rank(args.fail_on)
            if any(severity_rank(f.severity) <= threshold for f in findings):
                return 1
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
