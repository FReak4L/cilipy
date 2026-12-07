---
name: selfhosted-coderabbit
description: >-
  100% self-hosted, Docker-free, Rust-powered CodeRabbit-grade code and PR review workflow for
  cilipy and local repositories. Combines ast-grep (Rust) + coderabbitai/ast-grep-essentials (184
  rules across 15 languages) + custom cilipy AST rules + gitleaks + actionlint + shellcheck +
  gortex/graphify blast-radius analysis + multi-lens semantic review. Use when reviewing PRs,
  diffs, commits, security/a11y regressions, or running a pre-push CodeRabbit-level audit locally.
metadata:
  skillport:
    category: code-review
    tags: [coderabbit, self-hosted, ast-grep, rust, security, pr-review, gitleaks, actionlint, shellcheck, cilipy]
---

# Self-Hosted CodeRabbit Review Protocol (Rust / Docker-Free)

Run a complete, zero-cloud, zero-Docker code review pipeline optimized for low-RAM Linux VPS hosts.

## Installed Components

- **AST Engine (`ast-grep` Rust):** `/usr/local/bin/ast-grep`
- **Official CodeRabbit Open-Source Ruleset (`ast-grep-essentials`, 117 active rules verified under `ast-grep 0.51+`):** `~/agy-stack/tools/coderabbit-rules/ast-grep-essentials`
- **Custom `cilipy` AST Rules:** `skills/selfhosted-coderabbit/sgconfig.yml` + `rules/` (`cilipy-rust-blocking-sleep`, `cilipy-rust-dbg-macro`, `cilipy-ts-dangerously-set-inner-html`)
- **Secret Scanner:** `gitleaks`
- **CI Workflow Linter:** `actionlint`
- **Shell Script Linter:** `shellcheck`
- **Unified Runner:** `scripts/tools/selfhosted_coderabbit.py`
- **Bootstrap Installer:** `scripts/tools/install_selfhosted_coderabbit.sh`

## 5-Stage Review Workflow

### Stage 1 — Deterministic Static Scan (Fast, <2s)

Run on uncommitted changes or a PR branch diff against `main`:

```bash
# Review working tree changes
python3 /root/agy-stack/scripts/tools/selfhosted_coderabbit.py /path/to/repo

# Review a PR branch against main
python3 /root/agy-stack/scripts/tools/selfhosted_coderabbit.py /path/to/repo --base origin/main

# Full repository baseline scan (JSON output for agent triage)
python3 /root/agy-stack/scripts/tools/selfhosted_coderabbit.py /path/to/repo --all --format json
```

### Stage 2 — Structural & Blast-Radius Analysis (`gortex` + `graphify`)

For every modified symbol or shared boundary:
1. Run `gortex` `relations` / `change.impact` to inspect callers, usages, and downstream contracts.
2. Run `graphify` `get_pr_impact` / `shortest_path` on tracked repos for whole-graph impact.
3. Verify zero OpenAPI / generated client / schema drift.

### Stage 3 — Semantic & Standards Audit (`cognitive-lenses`)

Inspect the actual diff line-by-line across 5 lenses:
1. **Correctness & Edge Cases:** null/whitespace handling, race conditions, async blocking (Rust Tokio), CSS stacking contexts (`z-index` traps), idempotency.
2. **Security:** URL scheme validation (`javascript:`, `data:`, `//host`), command injection, SSRF, secret leaks, untrusted input parsing.
3. **Accessibility (WCAG 2.2 AA, for UI changes):** keyboard reachability, focus-visible contrast on light & dark surfaces, `aria-label` hierarchy, 24x24px target sizes, no nested interactive controls.
4. **Performance & Resource Discipline:** N+1 queries, memory spikes on 3.8 GiB VPS, unbounded buffers/caches, unnecessary re-renders.
5. **Docs & Test Parity:** stale JSDoc/SPEC comments, regression tests covering every critical invariant.

### Stage 4 — Guarded Autofix & Fresh Verification

- Fix every verified Critical/High finding with the smallest reversible diff.
- Re-run `selfhosted_coderabbit.py` plus native build/lint/test commands (`cargo test`, `pnpm test`, `dotnet build`) and confirm fresh green output before claiming completion.

### Stage 5 — Optional GitHub PR Publication

Post a structured CodeRabbit-style review summary directly onto a GitHub PR (only when asked or part of PR workflow):

```bash
GH_CONFIG_DIR=/root/.config/gh python3 /root/agy-stack/scripts/tools/selfhosted_coderabbit.py \
  /path/to/repo --base origin/main --post-pr <PR_NUMBER> --gh-repo <owner/repo>
```

## Calibration & Constraints

- Never auto-post PR comments or push changes without explicit scope.
- Never claim a clean review without fresh `selfhosted_coderabbit.py` + test output.
- Treat all static findings as evidence to verify against actual code context (filter false positives transparently).
