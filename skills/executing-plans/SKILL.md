---
name: executing-plans
description: Use when executing an implementation plan step-by-step in the current session — tracks tasks via task_tracker/ledger, enforces F2P+P2P verification per task, and supports git or non-git workspaces.
---

# Executing Plans

Execute an implementation plan task by task in the current session with fresh verification at every task boundary and one whole-change review at the end.

## Contract
- **Entry:** Approved plan (file path or inline `task_tracker` list) + baseline passing state (or documented pre-existing failures).
- **Exit:** Every planned task marked `done` with fresh F2P+P2P verification evidence, all rulings logged, and whole-change review completed.
- **Next:** Load `verification-before-completion` before final report; on failures load `systematic-debugging` (after 2 failed attempts load `loop-escape`).

## Continuous Execution & Stop Conditions
Execute tasks continuously without asking "should I continue?" between tasks. Stop and ask ONLY for:
1. Irreversible/destructive operations or security-sensitive changes.
2. External side effects (merging, pushing to shared branches, restarting live services, publishing).
3. A plan contradiction that cannot be resolved from the spec or codebase without guessing.

For minor plan defects or interface mismatches resolvable from the spec/code, decide and record:
`Ruling: <decision> — <why> — <cost if wrong>`.

## Setup
1. **Workspace & Safety:** Prefer an isolated branch/worktree when in a git repo (never edit directly on `main` without explicit consent). Create a non-destructive checkpoint before risky edits (`git_ops(action="checkpoint")`). In non-git workspaces, track edited files explicitly and use `file_editor(undo_edit)` or backups.
2. **State Tracking:** Populate `task_tracker(command="plan")` (or `update_steps`) with all tasks. For long plans (>5 tasks or multi-session), also keep a disk ledger (e.g., via `scripts/task-start` & `scripts/task-done`, or `.plan-runs/<plan>/progress.md`) so compaction cannot erase progress.
3. **Baseline Check:** Run the narrowest relevant test/build command BEFORE Task 1 to separate pre-existing failures from your changes.
4. **Pre-flight Scan:** Check shared interfaces across tasks (consumed vs produced types/files) and resolve mismatches up front.

## Per-Task Loop
1. **Start:** Read the exact task spec (or run `scripts/task-start <plan> <N>` for documented plans). Mark task `in_progress`.
2. **Implement (F2P -> Fix -> P2P):**
   - For bugs/features with test harnesses: write/run a failing test first (F2P), apply the minimal reversible change (`code-change-protocol`), then confirm both the new test and existing regression tests pass (P2P).
   - Never weaken assertions, skip tests, or mock the target under test to force a pass.
   - If a step fails: inspect stderr and load `systematic-debugging`. At 2 failed attempts -> `loop-escape`. At 3 -> `ARCH_STOP` (challenge assumptions before attempt #4).
3. **Verify & Record:** Run the task's verification command (or `scripts/task-done <plan> <N> <base> -- <cmd>`). Redirect verbose output to a log file and inspect the tail/summary. Mark the task `done` ONLY after exit code 0 with 0 failures.
4. **Commit Policy:** Follow the repository's commit/sync rules (e.g. `github-sync.md` forbids committing directly inside mirrored source trees; commit only when the repo workflow allows it).

## Final Review & Finish
1. **Whole-Change Review:** Dispatch one fresh reviewer subagent (`invoke_subagent`, read-only) over the full diff + rulings list when available; otherwise run `self-critique` explicitly noting self-review.
2. **Grade & Fix:** See [references/review-and-rulings.md](references/review-and-rulings.md) for severity re-grading, single-pass Critical/Important fixes, and deferred minors.
3. **Report:** Include changed paths, fresh verification commands + pass counts, `Rulings made`, and `Deferred minors`. Clean up temporary scratch logs if created.
