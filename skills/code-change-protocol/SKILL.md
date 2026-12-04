---
name: code-change-protocol
description: Use for any code edit, feature, refactor or bugfix. Baseline, locate, make the smallest reversible change, verify F2P+P2P narrow-to-wide, and review the diff. Keeps diffs small, correct and verified.
---

# Code Change Protocol

## Contract
- **Entry:** Clear requirement or root cause + target codebase access.
- **Exit:** Minimal verified diff passing both new checks (F2P) and existing tests (P2P), diff-reviewed, zero leaked secrets.
- **Next:** Load `verification-before-completion` before reporting done; on failures load `systematic-debugging`; after 2 failed fixes load `loop-escape`.

## Protocol
0. **Baseline (P2P):** Run the narrowest existing check/test BEFORE editing so pre-existing failures are separated from your change. Before risky multi-file edits, save a non-destructive checkpoint (`git_ops(action="checkpoint")`).
1. **Locate:** Search symbols and callers first (`gortex`, `oh_find_symbols`, `grep`). Read only the relevant lines plus callers.
2. **Understand the contract:** Check types, callers, tests, error paths, and blast radius (`change.impact`) before touching shared symbols.
3. **Plan the smallest reversible slice:** No unrelated refactors, no speculative features (YAGNI).
4. **Edit atomically:** Use `multi_edit(atomic=true)` for coupled edits so partial failures roll back cleanly; match existing style, handle errors explicitly, leave zero placeholder/`TODO` stubs.
5. **Verify narrow to wide (F2P + P2P):**
   - For bugs/new behavior: prove a failing test/check first (F2P), apply the fix, then run build/typecheck, targeted tests, full suite, and linter (P2P).
   - **Anti-reward-hacking:** Never weaken assertions, skip/delete failing tests, or mock the target under test to make checks pass.
   - **Constrained environments:** If a required compiler/runner is unavailable, run the strongest available check (syntax/static check) and explicitly report what remains `UNVERIFIED`.
6. **Review diff hunk by hunk:** Check off-by-one, empty/UTF-8/null inputs, concurrency/async stack size, leaked secrets, and removed behavior.
7. **Report:** Changed paths, exact verification commands with pass counts, and remaining risks.
