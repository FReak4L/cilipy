#!/usr/bin/env python3
"""Deterministic validator for cilipy / agy-telegram Cognitive, IQ, EQ & Prompt Architecture."""

from __future__ import annotations

import math
import re
import sys
from pathlib import Path


def estimate_tokens_fast(text: str) -> int:
    """Exact mirror of agy-mcp-gateway sections/optimizer.rs::estimate_tokens_fast."""
    ascii_chars = sum(1 for c in text if ord(c) < 128)
    non_ascii = len(text) - ascii_chars
    return math.ceil(ascii_chars / 4) + math.ceil((non_ascii * 10) / 17)


def parse_frontmatter(md: str) -> dict[str, str]:
    clean = md.lstrip("\ufeff").replace("\r\n", "\n")
    if not clean.startswith("---\n"):
        return {}
    end = clean.find("\n---", 3)
    if end == -1:
        return {}
    out: dict[str, str] = {}
    for line in clean[4:end].splitlines():
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def main() -> int:
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
    if (root / "config/gemini/rules").is_dir():
        rules_dir = root / "config/gemini/rules"
        skills_dir = root / "config/gemini/skills"
        protocol_rs = root / "src/ch-base/crates/agy-mcp-gateway/src/protocol.rs"
        agent_rt_rs = root / "src/ch-base/crates/agy-ext/src/agent_runtime.rs"
    else:
        rules_dir = root / "rules"
        skills_dir = root / "skills"
        protocol_rs = root / "bot/crates/agy-mcp-gateway/src/protocol.rs"
        agent_rt_rs = root / "bot/crates/agy-ext/src/agent_runtime.rs"

    errors: list[str] = []

    # 1. Rules frontmatter & hard byte/token budgets
    total_rule_bytes = 0
    total_rule_tokens = 0
    for rpath in sorted(rules_dir.glob("*.md")):
        txt = rpath.read_text(encoding="utf-8")
        fm = parse_frontmatter(txt)
        if "trigger" not in fm or "description" not in fm:
            errors.append(f"Rule missing frontmatter trigger/description: {rpath.name}")
        b = len(txt.encode("utf-8"))
        t = estimate_tokens_fast(txt)
        total_rule_bytes += b
        total_rule_tokens += t
        if rpath.name == "skills-and-reasoning.md" and b > 4500:
            errors.append(f"skills-and-reasoning.md exceeds 4500B budget: {b}B")
        if rpath.name == "telegram-output.md" and t > 475:
            errors.append(f"telegram-output.md exceeds 475 tok budget: {t} tok")

    if total_rule_bytes > 14200:
        errors.append(f"Combined always-on rules exceed 14200B budget: {total_rule_bytes}B")

    # 2. Core cognitive & EQ invariants in skills-and-reasoning.md
    sr_path = rules_dir / "skills-and-reasoning.md"
    if not sr_path.is_file():
        errors.append(f"Missing required rule file: {sr_path}")
    else:
        sr_txt = sr_path.read_text(encoding="utf-8")
        for required in [
            "<adaptive_depth",
            "PRECEDENCE: T3>T2>T1>T0",
            "T0_DIRECT",
            "T3_ARCH",
            "<anti_sycophancy",
            "<multi_intelligence",
            "<eq_guard>",
            "no fake feelings",
            "PsySET",
            "EPISTEMIC_STATUS",
            "WEAKEST_LINK",
            "COUNTER_HYPOTHESIS",
            "ARCH_STOP",
            "cognitive-lenses",
            "cognitive-mapping",
            "eq-and-behavioral-steering",
        ]:
            if required not in sr_txt:
                errors.append(f"skills-and-reasoning.md missing invariant token: {required}")

    # 3. Skills frontmatter & required cognitive/EQ/mapping skills
    for slug, must_contain in [
        (
            "cognitive-lenses",
            ["T0_DIRECT", "T3_ARCH", "ANALYTICAL", "SPATIAL_ARCH", "LATERAL", "Weakest Link", "Counter-Hypothesis"],
        ),
        (
            "eq-and-behavioral-steering",
            ["Frustrated", "Exploratory", "Strategic", "Builder", "Ambiguous", "Question Reframing", "PsySET", "Zero Fake Biological Feelings"],
        ),
        (
            "cognitive-mapping",
            ["Code & Dependency Map", "Causal / Root-Cause Map", "Decision & Trade-off Matrix", "Blast-Radius & Risk Map", "System State / Flow Map", "Multi-Agent S-DAG"],
        ),
    ]:
        spath = skills_dir / slug / "SKILL.md"
        if not spath.is_file():
            errors.append(f"Missing required skill: {spath}")
            continue
        stxt = spath.read_text(encoding="utf-8")
        sfm = parse_frontmatter(stxt)
        if sfm.get("name") != slug or not sfm.get("description"):
            errors.append(f"Invalid SKILL.md frontmatter for {slug}")
        for tok in must_contain:
            if tok not in stxt:
                errors.append(f"Skill {slug} missing required concept: {tok}")

    # 4. Rust protocol.rs 1:1 parity between prompts/list and build_prompt_response
    listed_prompts: set[str] = set()
    if not protocol_rs.is_file():
        errors.append(f"Missing required Rust protocol source: {protocol_rs}")
    else:
        ptxt = protocol_rs.read_text(encoding="utf-8")
        list_sec = ptxt.split('"prompts/list"', 1)[1].split('"prompts/get"', 1)[0]
        # Filter out argument names (prompts have description+arguments right after)
        listed_prompts = set(
            re.findall(r'\{\s*"name":\s*"([a-z0-9_]+)",\s*"description":[^}]*"arguments":', list_sec, flags=re.S)
        )
        fn_sec = ptxt.split("async fn build_prompt_response", 1)[1]
        handled_prompts = set(re.findall(r'^\s*"([a-z0-9_]+)"\s*=>\s*\{', fn_sec, flags=re.M))
        if listed_prompts != handled_prompts:
            errors.append(
                f"protocol.rs prompt mismatch: listed={sorted(listed_prompts)} vs handled={sorted(handled_prompts)}"
            )
        if len(listed_prompts) < 9:
            errors.append(f"Expected >= 9 MCP prompts in protocol.rs, found {len(listed_prompts)}")

    # 5. Rust AGENT_CORE_DISCIPLINE invariants
    if not agent_rt_rs.is_file():
        errors.append(f"Missing required Rust agent runtime source: {agent_rt_rs}")
    else:
        atxt = agent_rt_rs.read_text(encoding="utf-8")
        for tok in ["compose_agent_system_prompt", "<anti_sycophancy>", "<eq_guard>", "ARCH_STOP"]:
            if tok not in atxt:
                errors.append(f"agent_runtime.rs missing {tok}")

    print(
        f"PROMPT ARCHITECTURE VALIDATION: rules={total_rule_bytes}B (~{total_rule_tokens} tok), "
        f"prompts={len(listed_prompts)}, errors={len(errors)}"
    )
    for err in errors:
        print(f"  ERROR: {err}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
