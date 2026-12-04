---
name: writing-plans
description: Use when you have a spec or requirements for a multi-step task, before touching code. Produces lean, verifiable, reversible plans sized to task complexity.
---

# Writing Plans

Write implementation plans concise enough to hold in context, concrete enough that an implementer makes zero guesses on interfaces, files, or acceptance tests. DRY. YAGNI. Reversible slices.

## Contract
- **Entry:** Framed problem or spec (`problem-framing` if requirements are ambiguous) + codebase inspection (`gortex` / `graphify` / `read_file`).
- **Exit:** Self-reviewed plan with exact file paths, interfaces, F2P+P2P verification commands, and rollback path.
- **Next:** Load `executing-plans` (inline) or `dispatching-parallel-agents` / `antigravity-multi-agent-orchestration` (when >=2 disjoint tasks justify parallel subagents).

## Two Planning Tiers (Match Scope, Avoid Bloat)
1. **Tier 1 — Inline Plan (2–5 tasks, single session):**
   - Record directly in `task_tracker(command="plan")` / `update_steps` or a concise chat outline.
   - No mandatory markdown file on disk unless the user asks for one.
2. **Tier 2 — Documented Plan (>5 tasks, multi-session, or parallel agents):**
   - Save where the user or repository convention expects (default: workspace plan path or artifact; never pollute protected/mirror repos against `github-sync.md`).
   - Use the structure in [references/plan-template.md](references/plan-template.md).

## Planning Discipline
1. **Scope Check:** If requirements span multiple independent subsystems, split into separate plans or disjoint parallel tracks (`cognitive-mapping` Map #1 + Map #6 S-DAG).
2. **File & Interface Map:** List exact files to create/modify and exact function/type signatures produced vs consumed before writing tasks.
3. **Right-Sized Tasks:** Each task is the smallest independently verifiable deliverable with:
   - Exact files & interfaces.
   - **F2P + P2P verification:** a failing test/check that proves the new behavior (F2P) plus existing regression checks (P2P), with exact runnable commands and expected results.
   - **Rollback & Budget:** explicit rollback step (`git_ops(checkpoint)` / `undo_edit`) and awareness of time/disk/token caps.
4. **No Transcripts:** State signatures, invariants, and test assertions — never paste full boilerplate implementations that make the plan longer than the code.
5. **Commit Policy:** Do NOT hardcode per-step `git commit` commands if the workspace is non-git or governed by a sync script (`github-sync.md`). Follow the repo's actual VCS rules.

## Self-Review Before Execution
Verify 4 items inline (no subagent needed):
1. **Spec Coverage:** Every requirement maps to a concrete task; no `"TBD"` or `"handle edge cases"` placeholders.
2. **Signature Consistency:** Names/types consumed by later tasks match what earlier tasks produce.
3. **Failure Modes:** Top 3–5 edge cases / security boundaries have explicit test assertions.
4. **Reversibility & Constraints:** Every step is testable with tools actually available in this environment; note any missing runner up front.

## Execution Handoff
When user approval is needed before coding, present the plan concisely and recommend:
- **Inline (`executing-plans`)** — fastest & lowest token cost for <=5 coupled tasks.
- **Parallel subagents (`dispatching-parallel-agents` / `antigravity-multi-agent-orchestration`)** — when >=2 genuinely disjoint tracks benefit from isolated contexts and an independent verifier.
