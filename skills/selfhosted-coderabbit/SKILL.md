---
name: selfhosted-coderabbit
description: >-
  Evergreen (2026+), 100% self-hosted, Docker-free, OOM-safe CodeRabbit-grade code and PR review
  stack for cilipy and multi-language repos (Rust, TS/Next.js, Python, C#/.NET, Bash, GHA YAML).
  Combines Opengrep SAST (MIT/LGPL active feeds), ast-grep (Rust), Oxlint, Ruff, OSV-Scanner,
  cargo-deny, gitleaks, actionlint, shellcheck, reviewdog SARIF diff-hunk filtering, cgroup v2
  isolation (code-review.slice), weekly canary-gated auto-updates, gortex/graphify blast-radius,
  Context7 live docs, and Mira-style evidence-grading semantic critique.
metadata:
  skillport:
    category: code-review
    tags: [coderabbit, self-hosted, evergreen, opengrep, ast-grep, reviewdog, osv-scanner, oxlint, ruff, security, pr-review, cilipy]
---

# Evergreen Self-Hosted CodeRabbit Review Protocol v2.0 (Docker-Free)

Zero-cloud, zero-Docker, year-agnostic code verification engineered for constrained Linux VPS hosts (`3.8 GiB RAM`), strictly isolated inside `code-review.slice` (`MemoryHigh=600M`, `MemoryMax=900M`, `OOMScoreAdjust=700`) so review jobs and weekly updates can never starve production bots or PostgreSQL.

## Installed Evergreen Stack (`/opt/code-review/`)

| Layer | Engine / Source | License | Role |
| --- | --- | --- | --- |
| **Diff Filter & PR Routing** | `reviewdog` + built-in diff-hunk filter (`+-3` lines) + SHA-256 marker | MIT | Eliminates legacy alert fatigue; exports SARIF v2.1.0 for inline PR comments |
| **Deep SAST & Taint** | `opengrep` (`-j 1 --max-memory 450`) + `gitlab-sast` (MIT/LGPL only, `lgpl-cc`/`ee` stripped) + `RobustaStudio/semsec` + `apiiro` | LGPL-2.1 / MIT | Cross-function security & taint for Python, JS/TS, React, C# |
| **AST Structural Rules** | `ast-grep` (Rust) + custom `cilipy` rules + `joshuadavidthomas/ast-grep-rules` (built-in SgLang) + verified CodeRabbit baseline | MIT | Rust Tokio safety, TSX XSS, language idioms |
| **Fast Rust Linters** | `oxlint` (`--react-plugin --jsx-a11y-plugin --nextjs-plugin`) + `ruff` (`E,F,B,S,ASYNC`) + `cargo-deny` | MIT / Apache-2.0 | Millisecond JS/TS/React/A11y, Python security, Rust Cargo advisories |
| **Live CVE & Secrets** | `osv-scanner` (live OSV.dev API) + `gitleaks` + `actionlint` + `shellcheck` | Apache-2.0 / MIT | Real-time CVEs across Cargo/pnpm/npm/Python/NuGet without stale local DB bloat |
| **Auto-Update Control Plane** | `evergreen_review_sync.py` + `manifest.json` + weekly `agy-review-sync.timer` | Internal | 72h release cooldown, SHA-256/`gh attestation verify`, 180d dead-feed guard, Canary Gate, atomic `mv -Tf` swap + `previous` rollback |

## 5-Stage High-Signal Review Protocol

### Stage 1 — Deterministic Static + Diff-Hunk Scan (Isolated in `code-review.slice`)

```bash
# Standard PR diff review (diff-hunk filtered, zero legacy noise, inside cgroup v2 slice)
systemd-run --pipe --wait --slice=code-review.slice -p OOMScoreAdjust=700 -p Nice=15 \
  python3 /root/agy-stack/scripts/tools/selfhosted_coderabbit.py /path/to/repo --base origin/main

# Export unified SARIF for native reviewdog inline PR annotations
python3 /root/agy-stack/scripts/tools/selfhosted_coderabbit.py /path/to/repo \
  --base origin/main --sarif-out /tmp/review.sarif
reviewdog -f=sarif -filter-mode=diff_context -fail-level=error < /tmp/review.sarif

# Full repository baseline audit (JSON)
python3 /root/agy-stack/scripts/tools/selfhosted_coderabbit.py /path/to/repo --all --format json
```

### Stage 2 — Graph Blast Radius & Live Framework Grounding

1. Run `gortex` (`relations`, `change.impact`) + `graphify` (`get_pr_impact`, `shortest_path`) on modified symbols to trace callers and contract boundaries.
2. Query `Context7` (`resolve-library-id` -> `query-docs`) before judging framework APIs (Next.js, React, Tailwind, Tokio, .NET) so review standards stay accurate in 2026, 2027, and beyond regardless of model cutoff.

### Stage 3 — Evidence-Grading Semantic Critique (`Mira` + `cognitive-lenses`)

Inspect the actual diff hunks for logic, concurrency, CSS stacking context, WCAG 2.2 AA accessibility, and security bugs, then run an **Evidence-Grading Critic Pass** (never an adversarial "find why this is wrong" pass that kills subtle real bugs):
1. Grade every candidate finding strictly against the diff hunk & callers:
   - **`proven`**: concrete file:line + verified execution path/invariant violation -> **KEEP (uncapped)**
   - **`plausible`**: strong risk signal with clear verification step -> **KEEP (cap nits/suggestions at <= 3)**
   - **`unsupported`**: speculative or ungrounded in code/docs -> **DROP**
2. **Round Convergence:** On follow-up review pushes (Round 2+), raise the bar to `WARNING`/`HIGH` regressions only; strip any summary bullet whose underlying finding was dropped.

### Stage 4 — Guarded Autofix & Fresh Verification

Apply minimal reversible fixes for verified `Critical`/`High` issues, then re-run both `selfhosted_coderabbit.py` and native project tests (`cargo test`, `pnpm test`, `dotnet build`) before claiming completion.

### Stage 5 — Optional PR Publication (Deduplicated)

`--post-pr <num> --gh-repo <owner/repo>` embeds `<!-- selfhosted-coderabbit:sha256=<hash> -->` and automatically skips posting if the PR already has a comment for the identical diff fingerprint.

## Evergreen Maintenance & Rollback

```bash
# Dry-run weekly updater
python3 /root/agy-stack/scripts/tools/evergreen_review_sync.py --dry-run

# Manual sync (0h cooldown override for urgent CVE binary updates)
systemd-run --pipe --wait --slice=code-review.slice -p OOMScoreAdjust=700 \
  python3 /root/agy-stack/scripts/tools/evergreen_review_sync.py --cooldown-hours 0

# Instant rollback if an upstream ruleset ever causes regressions
ln -sfn "$(readlink /opt/code-review/rules/current.previous)" /opt/code-review/rules/current.rb \
  && mv -Tf /opt/code-review/rules/current.rb /opt/code-review/rules/current

# Hold a rolled-back binary so weekly sync skips auto-updating it (`touch /opt/code-review/state/<tool>.hold`)
touch /opt/code-review/state/<tool>.hold
```
