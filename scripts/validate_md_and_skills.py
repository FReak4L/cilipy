#!/usr/bin/env python3
"""Deterministic validator for Markdown rules, skills, AGENTS.md, and workflow scripts."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path


FORBIDDEN_SKILL_PATTERNS = [
    (r"\bsuperpowers:(?!skills/)[a-z0-9-]+", "dead superpowers:<skill> reference"),
    (r"\.\./subagent-driven-development/", "broken relative path ../subagent-driven-development/"),
    (r"\.\./requesting-code-review/", "broken relative path ../requesting-code-review/"),
    (r"/cs-handoff(?:-setup)?\b", "nonexistent slash command /cs-handoff"),
]

SKILL_SIZE_CAPS = {
    "executing-plans": 5500,
    "writing-plans": 5000,
    "session-handoff": 5000,
}


def parse_frontmatter(md: str) -> tuple[dict[str, str], list[str]]:
    clean = md.lstrip("\ufeff").replace("\r\n", "\n")
    lines = clean.split("\n")
    if not lines or lines[0].strip() != "---":
        return {}, []
    end_idx = None
    in_block = None
    for idx in range(1, len(lines)):
        line = lines[idx]
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))
        if in_block is not None:
            if not stripped or indent > in_block:
                continue
            in_block = None
        if indent == 0 and stripped in ("---", "..."):
            end_idx = idx
            break
        if ":" in stripped:
            _, rest = stripped.split(":", 1)
            val = rest.strip().split(" #", 1)[0].strip()
            if val in (">", ">-", ">+", "|", "|-", "|+"):
                in_block = indent
    if end_idx is None:
        return {}, []
    fm_lines = lines[1:end_idx]
    top_keys: dict[str, str] = {}
    for line in fm_lines:
        if line and not line[0].isspace() and not line.lstrip().startswith("#") and ":" in line:
            k, v = line.split(":", 1)
            top_keys[k.strip()] = v.strip()
    return top_keys, fm_lines


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
    if (root / "config/gemini/rules").is_dir():
        rules_dir = root / "config/gemini/rules"
        skills_dir = root / "config/gemini/skills"
        agents_md = root / "src/ch-base/AGENTS.md"
    else:
        rules_dir = root / "rules"
        skills_dir = root / "skills"
        agents_md = root / "AGENTS.md"

    errors: list[str] = []

    # 1. Rules frontmatter & budget
    total_rule_bytes = 0
    rule_files = sorted(rules_dir.glob("*.md")) if rules_dir.is_dir() else []
    if not rule_files:
        errors.append(f"No rule markdown files found in {rules_dir}")
    for rpath in rule_files:
        txt = rpath.read_text(encoding="utf-8")
        fm, _ = parse_frontmatter(txt)
        if "trigger" not in fm or "description" not in fm:
            errors.append(f"Rule missing trigger/description frontmatter: {rpath.name}")
        total_rule_bytes += len(txt.encode("utf-8"))
    if total_rule_bytes > 14200:
        errors.append(f"Combined always-on rules exceed 14200B budget: {total_rule_bytes}B")

    # 2. AGENTS.md anti-bloat cap (ETH Zurich 2026)
    if agents_md.is_file():
        ab = len(agents_md.read_bytes())
        if ab > 1500:
            errors.append(f"AGENTS.md exceeds 1500B anti-bloat cap: {ab}B ({agents_md})")
    else:
        errors.append(f"Missing lean AGENTS.md at {agents_md}")

    # 3. Skills frontmatter, dead-ref lint, and workflow contracts
    skill_dirs = sorted([d for d in skills_dir.iterdir() if d.is_dir() and not d.name.startswith(".")]) if skills_dir.is_dir() else []
    if not skill_dirs:
        errors.append(f"No skills found in {skills_dir}")

    for sdir in skill_dirs:
        sfile = sdir / "SKILL.md"
        if not sfile.is_file():
            continue
        txt = sfile.read_text(encoding="utf-8")
        fm, _ = parse_frontmatter(txt)
        if fm.get("name") != sdir.name:
            errors.append(f"Skill {sdir.name}: frontmatter name={fm.get('name')!r} != dir name")
        if not fm.get("description"):
            errors.append(f"Skill {sdir.name}: missing frontmatter description")
        if "version" in fm:
            errors.append(f"Skill {sdir.name}: top-level 'version:' should be nested under 'metadata:'")
        for pat, desc in FORBIDDEN_SKILL_PATTERNS:
            if re.search(pat, txt):
                errors.append(f"Skill {sdir.name}: {desc}")
        if sdir.name in SKILL_SIZE_CAPS:
            sz = len(txt.encode("utf-8"))
            cap = SKILL_SIZE_CAPS[sdir.name]
            if sz > cap:
                errors.append(f"Skill {sdir.name}: {sz}B exceeds cap {cap}B")

    # 4. Core coding workflow contract tokens
    for slug, tokens in [
        ("executing-plans", ["F2P", "P2P", "Ruling:", "verification-before-completion"]),
        ("writing-plans", ["Tier 1", "Tier 2", "F2P", "Rollback"]),
        ("code-change-protocol", ["Baseline", "F2P", "P2P", "Anti-reward-hacking", "multi_edit"]),
        ("verification-before-completion", ["F2P", "Anti-Reward-Hacking", "UNVERIFIED"]),
        ("session-handoff", ["tg-<uid>", "ai-memory", "mktemp"]),
        ("systematic-debugging", ["loop-escape", "ARCH_STOP", "verification-before-completion"]),
    ]:
        p = skills_dir / slug / "SKILL.md"
        if not p.is_file():
            errors.append(f"Missing core workflow skill: {p}")
            continue
        txt = p.read_text(encoding="utf-8")
        for tok in tokens:
            if tok not in txt:
                errors.append(f"Skill {slug} missing workflow contract token: {tok!r}")

    # 5. executing-plans/scripts syntax + end-to-end smoke test
    scripts_dir = skills_dir / "executing-plans" / "scripts"
    for sname in ("task-start", "task-done"):
        sp = scripts_dir / sname
        if not sp.is_file():
            errors.append(f"Missing executing-plans script: {sp}")
            continue
        stxt = sp.read_text(encoding="utf-8")
        if "subagent-driven-development" in stxt:
            errors.append(f"Script {sname} still references nonexistent subagent-driven-development")
        res = subprocess.run(["bash", "-n", str(sp)], capture_output=True, text=True)
        if res.returncode != 0:
            errors.append(f"Script {sname} failed bash -n: {res.stderr.strip()}")

    if not errors and (scripts_dir / "task-start").is_file() and (scripts_dir / "task-done").is_file():
        with tempfile.TemporaryDirectory() as td:
            plan_p = Path(td) / "demo-plan.md"
            plan_p.write_text("# Demo\n\n### Task 1: Smoke\nVerify script.\n\n### Task 2: Next\nMore.\n", encoding="utf-8")
            env_tmp = {"PATH": "/usr/bin:/bin", "TMPDIR": td}
            r1 = subprocess.run(["bash", str(scripts_dir / "task-start"), str(plan_p), "1"], capture_output=True, text=True, cwd=td, env=env_tmp)
            if r1.returncode != 0 or "brief:" not in r1.stdout or "base:" not in r1.stdout:
                errors.append(f"task-start smoke failed: rc={r1.returncode} out={r1.stdout!r} err={r1.stderr!r}")
            else:
                r2 = subprocess.run(["bash", str(scripts_dir / "task-done"), str(plan_p), "1", "nogit", "--", "echo", "PASS_OK"], capture_output=True, text=True, cwd=td, env=env_tmp)
                if r2.returncode != 0 or "Task 1: complete" not in r2.stdout:
                    errors.append(f"task-done smoke failed: rc={r2.returncode} out={r2.stdout!r} err={r2.stderr!r}")

    print(
        f"MD & SKILLS VALIDATION: rules={total_rule_bytes}B, skills={len(skill_dirs)}, "
        f"agents_md={len(agents_md.read_bytes()) if agents_md.is_file() else 0}B, errors={len(errors)}"
    )
    for err in errors:
        print(f"  ERROR: {err}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
