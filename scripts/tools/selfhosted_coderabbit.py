#!/usr/bin/env python3
"""
Self-Hosted, Docker-Free CodeRabbit-Grade Code Review Runner (Rust ast-grep powered).

Combines deterministic native analyzers used under the hood by CodeRabbit:
  1. ast-grep (Rust) + coderabbitai/ast-grep-essentials (184 rules, 15 languages)
     + custom skill rules (Rust Tokio/bot safety, TS/JS security)
  2. gitleaks secret & credential scanner
  3. actionlint GitHub Actions workflow linter
  4. shellcheck POSIX/Bash script linter

Designed for low-RAM Linux servers (3.8 GiB RAM, 0 Docker overhead, <100 MB peak RAM).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

SCRIPT_DIR = Path(__file__).resolve().parent
STACK_ROOT = Path(os.environ.get("STACK_ROOT", str(Path.home() / "agy-stack")))
DEFAULT_ESSENTIALS_DIR = Path(
    os.environ.get(
        "CODERABBIT_RULES_DIR",
        str(STACK_ROOT / "tools" / "coderabbit-rules" / "ast-grep-essentials"),
    )
)
DEFAULT_CUSTOM_RULES_DIR = Path(
    os.environ.get(
        "CILIPY_AST_RULES_DIR",
        str(
            STACK_ROOT / "config" / "gemini" / "skills" / "selfhosted-coderabbit"
            if (STACK_ROOT / "config" / "gemini" / "skills" / "selfhosted-coderabbit" / "sgconfig.yml").is_file()
            else SCRIPT_DIR.parent.parent / "skills" / "selfhosted-coderabbit"
        ),
    )
)


@dataclass
class Finding:
    tool: str
    severity: str  # critical | high | medium | low | info
    rule_id: str
    file: str
    line: int
    message: str


def run_cmd(
    cmd: list[str], cwd: Path | None = None, timeout: int = 120
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        timeout=timeout,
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
    result: list[Path] = []
    for rel in sorted(files):
        p = (repo / rel).resolve()
        if p.is_file():
            result.append(p)
    return result


def map_ag_severity(raw: str) -> str:
    s = (raw or "").lower()
    if s in ("error", "critical"):
        return "high"
    if s in ("warning", "warn"):
        return "medium"
    if s in ("info", "hint", "note"):
        return "low"
    return "info"


def scan_ast_grep(
    repo: Path, targets: list[Path] | None, config_dir: Path, label: str
) -> tuple[list[Finding], str]:
    ag_bin = shutil.which("ast-grep")
    if not ag_bin:
        return [], f"{label}: skipped (ast-grep not installed)"
    sgconfig = config_dir / "sgconfig.yml"
    if not sgconfig.is_file():
        return [], f"{label}: skipped ({sgconfig} not found)"
    if targets is not None and not targets:
        return [], f"{label}: 0 target files"

    cmd = [ag_bin, "scan", "-c", str(sgconfig), "--json=compact"]
    if targets is not None:
        cmd.extend(str(t) for t in targets)
    else:
        cmd.append(str(repo))

    res = run_cmd(cmd, cwd=repo, timeout=180)
    findings: list[Finding] = []
    raw_out = res.stdout.strip()
    if not raw_out and res.returncode != 0 and res.stderr.strip():
        first_err = res.stderr.strip().splitlines()[0]
        return [], f"{label}: ERROR ({first_err})"
    if raw_out:
        try:
            items = json.loads(raw_out)
        except json.JSONDecodeError:
            items = []
        for item in items:
            raw_file = item.get("file", "")
            try:
                rel_file = str(Path(raw_file).resolve().relative_to(repo.resolve()))
            except Exception:
                rel_file = raw_file
            line = (
                item.get("range", {}).get("start", {}).get("line", 0) + 1
                if isinstance(item.get("range"), dict)
                else 0
            )
            findings.append(
                Finding(
                    tool=label,
                    severity=map_ag_severity(item.get("severity", "")),
                    rule_id=str(item.get("ruleId", "ast-grep")),
                    file=rel_file,
                    line=line,
                    message=str(item.get("message", "")).strip(),
                )
            )
    return findings, f"{label}: {len(findings)} finding(s)"


def scan_gitleaks(repo: Path) -> tuple[list[Finding], str]:
    gl_bin = shutil.which("gitleaks")
    if not gl_bin:
        return [], "gitleaks: skipped (not installed)"
    cfg = repo / ".gitleaks.toml"
    cmd = [gl_bin, "detect", "--no-git", "-s", str(repo), "--redact", "-f", "json", "-r", "/dev/stdout"]
    if cfg.is_file():
        cmd.extend(["-c", str(cfg)])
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
                    file=str(item.get("File", "")),
                    line=int(item.get("StartLine", 0) or 0),
                    message=f"Potential secret detected ({item.get('Description', 'secret')})",
                )
            )
    return findings, f"gitleaks: {len(findings)} finding(s)"


def scan_actionlint(repo: Path) -> tuple[list[Finding], str]:
    al_bin = shutil.which("actionlint")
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


def scan_shellcheck(repo: Path, targets: Iterable[Path] | None) -> tuple[list[Finding], str]:
    sc_bin = shutil.which("shellcheck")
    if not sc_bin:
        return [], "shellcheck: skipped (not installed)"
    if targets is None:
        sh_files = [
            p
            for p in repo.rglob("*.sh")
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
            raw_file = str(c.get("file", ""))
            try:
                rel_file = str(Path(raw_file).resolve().relative_to(repo.resolve()))
            except Exception:
                rel_file = raw_file
            sev = "high" if c.get("level") == "error" else "medium"
            findings.append(
                Finding(
                    tool="shellcheck",
                    severity=sev,
                    rule_id=f"SC{c.get('code', '')}",
                    file=rel_file,
                    line=int(c.get("line", 0) or 0),
                    message=str(c.get("message", "")).strip(),
                )
            )
    return findings, f"shellcheck: {len(findings)} finding(s) across {len(sh_files)} script(s)"


def severity_rank(sev: str) -> int:
    return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(sev, 5)


def render_markdown(
    repo: Path,
    scope: str,
    summaries: list[str],
    findings: list[Finding],
    max_items: int,
) -> str:
    counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines = [
        f"## Self-Hosted CodeRabbit Review (`{repo.name}`)",
        f"- **Scope:** `{scope}`",
        f"- **Findings:** Critical `{counts['critical']}` · High `{counts['high']}` · Medium `{counts['medium']}` · Low `{counts['low']}`",
        "- **Analyzers:** " + " | ".join(summaries),
    ]
    if not findings:
        lines.append("\nNo static AST, secret, workflow, or shell findings detected.")
        return "\n".join(lines)

    lines.append("\n| Severity | Tool | Location | Rule | Detail |")
    lines.append("| --- | --- | --- | --- | --- |")
    ordered = sorted(findings, key=lambda x: (severity_rank(x.severity), x.file, x.line))
    for f in ordered[:max_items]:
        msg = f.message.replace("\n", " ").replace("|", "\\|")[:180]
        loc = f"`{f.file}:{f.line}`" if f.line else f"`{f.file}`"
        lines.append(f"| **{f.severity.upper()}** | `{f.tool}` | {loc} | `{f.rule_id}` | {msg} |")
    if len(ordered) > max_items:
        lines.append(f"\n_...and {len(ordered) - max_items} additional finding(s) omitted (use `--max-items`)._")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Self-hosted Docker-free CodeRabbit-style static reviewer.")
    parser.add_argument("repo", nargs="?", default=".", help="Repository path to review.")
    parser.add_argument("--base", help="Git base ref for PR diff review (e.g. origin/main or main).")
    parser.add_argument("--all", action="store_true", help="Scan entire repository instead of git changed files.")
    parser.add_argument("--skip-secrets", action="store_true", help="Skip gitleaks scan.")
    parser.add_argument("--format", choices=("md", "json"), default="md", help="Output format.")
    parser.add_argument("--max-items", type=int, default=40, help="Max findings shown in markdown table.")
    parser.add_argument("--fail-on", choices=("none", "critical", "high", "medium"), default="critical", help="Exit non-zero threshold.")
    parser.add_argument("--post-pr", help="Optional PR number/URL to post the markdown review comment via gh.")
    parser.add_argument("--gh-repo", help="GitHub owner/repo for --post-pr.")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"Error: repository directory not found: {repo}", file=sys.stderr)
        return 2

    if args.all:
        targets: list[Path] | None = None
        scope = "full repository"
    else:
        targets = git_changed_files(repo, args.base)
        scope = f"git diff {args.base}...HEAD ({len(targets)} files)" if args.base else f"working tree changes ({len(targets)} files)"

    findings: list[Finding] = []
    summaries: list[str] = []

    for label, cfg_dir in (
        ("ast-grep:coderabbit", DEFAULT_ESSENTIALS_DIR),
        ("ast-grep:cilipy", DEFAULT_CUSTOM_RULES_DIR),
    ):
        found, note = scan_ast_grep(repo, targets, cfg_dir, label)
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

    if args.format == "json":
        payload = {
            "repo": str(repo),
            "scope": scope,
            "analyzers": summaries,
            "findings": [asdict(f) for f in findings],
        }
        output = json.dumps(payload, ensure_ascii=False, indent=2)
    else:
        output = render_markdown(repo, scope, summaries, findings, args.max_items)

    print(output)

    if args.post_pr and args.format == "md":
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
