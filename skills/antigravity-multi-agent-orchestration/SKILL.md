---
name: antigravity-multi-agent-orchestration
description: >-
  Decide whether and how to split work across multiple agents in Antigravity (subagents or the
  native swarm), then run the full loop: frame, decompose, assign roles, brief, run parallel or
  sequential, merge, verify, critique. Use for any large or multi-part task, when 2+ independent
  subtasks exist, or when the user asks for multi-agent / parallel work.
metadata:
  skillport:
    category: multi-agent
    tags: [multi-agent, antigravity, swarm, subagents, orchestration, parallel]
---
# Multi-agent orchestration in Antigravity

## 1. Should I split?
Split when **all** hold: ≥2 subtasks that can proceed independently; each is big enough to be worth
a fresh context (>~10 min of work or a large read); outputs can be verified separately.
Do **not** split: small tasks, tightly coupled edits behind one interface, one-file changes,
or when the plan itself is still unclear (frame and plan first). Default to `invoke_subagent`
(or `.parallel/` worktrees); NEVER start native `/swarm` unless the user explicitly invoked `/swarm`.

### Team Sizing & Preset Matrix
| Complexity | Size | Preset Composition | Tool Isolation |
|---|---|---|---|
| Simple | 1–2 | 1 implementer + 1 verifier | `readonly:true` for reviewers/researchers |
| Moderate | 2–3 | 2–3 disjoint domain reviewers (or 2 writers + 1 verifier) | Disjoint `owns` globs; auto-worktree on overlap |
| Complex | 3–4 | 3 specialized analysts/writers + 1 verifier | Compact Q+context briefs only (anti-anchoring) |
| Very Complex | 4–5 | Max 4 writers + 1 dedicated verifier/integrator | Disk-backed `.parallel/<run>/board.md` state |

### Team Sizing & Preset Matrix
| Complexity | Size | Preset Composition | Tool Isolation |
|---|---|---|---|
| Simple | 1–2 | 1 implementer + 1 verifier | `readonly:true` for reviewers/researchers |
| Moderate | 2–3 | 2–3 disjoint domain reviewers (or 2 writers + 1 verifier) | Disjoint `owns` globs; auto-worktree on overlap |
| Complex | 3–4 | 3 specialized analysts/writers + 1 verifier | Compact Q+context briefs only (anti-anchoring) |
| Very Complex | 4–5 | Max 4 writers + 1 dedicated verifier/integrator | Disk-backed `.parallel/<run>/board.md` state |

## 2. Parallel vs sequential
- **Parallel:** read-only research/review/debug angles; implementation with disjoint file ownership
  or isolated workspaces (swarm `branch` workspace / git worktrees).
- **Sequential:** dependent steps (schema → API → UI), shared interfaces, migrations, anything on
  shared infra (DB, firewall, services) — one writer at a time.
- Mixed pipeline (typical): Map #1+#6 S-DAG → parallel coders → parallel verifiers (tests + security + perf) → integrator → final review.

## 3. Loop
1. Frame (`problem-framing`), build **Map #1 (Code/Deps)** + **Map #6 (S-DAG)** via `cognitive-mapping` (`gortex`/`graphify`) before emitting `PLAN.json` so `owns` globs are graph-verified disjoint and `depends_on` forms an acyclic DAG.
2. Choose roles (`agent-team-roles`), size the team lean (+1 verifier per 2–4 writers).
3. Brief each worker (`agent-brief-template`) — self-contained, ownership, done-checks, evidence (give reviewers compact Q+facts only — anti-anchoring).
4. Run: subagents or parallel runner with disk-backed phase state (`.parallel/<run>/board.md` + `agents/<k>/result.md` — never rely on chat memory).
5. Merge + cross-verify (`multi-agent-result-merging`): preserve **Strongest Dissent** rather than smoothing conflicts away; run parallel verification fan-out on risky merges; share durable findings via `multi-agent-shared-state`.
6. Final `self-critique` and `verification-before-completion`, then report.

Related skills: dispatching-parallel-agents, parallel-debugging, agent-brief-template,
multi-agent-result-merging, multi-agent-shared-state, executing-plans, cognitive-mapping.
