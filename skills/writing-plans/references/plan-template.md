# Writing Plans — Full Documented Plan Template

Use this template for Tier 2 (Documented) plans spanning >5 tasks, multiple sessions, or parallel subagents.

```markdown
# [Feature Name] Implementation Plan

**Goal:** [One sentence describing the user-visible outcome]
**Architecture:** [2-3 sentences on approach and key module boundaries]
**Tech Stack / Constraints:** [Versions, dependencies, budget/timeout limits, forbidden paths]
**Spec / Source:** [Path or link to requirements, issue, or problem statement]

## Review Focus (Top Failure Modes)
1. [Input class or failure mode most likely to break in production -> expected behavior]
2. [Boundary / concurrency / security condition -> expected behavior]

---

### Task 1: [Focused Deliverable]

**Files:**
- Create: `path/to/new_file`
- Modify: `path/to/existing_file`
- Test: `path/to/test_file`

**Interfaces:**
- Consumes: [exact function/type signatures from existing code or earlier tasks]
- Produces: [exact function/type signatures later tasks depend on]

**Rollback:** [How to revert safely if verification fails, e.g. `git_ops(restore)` or `undo_edit`]

- [ ] **Step 1 (F2P):** Add failing test `<test_name>` pinning the requirement.
  - Run: `<narrow test command>` -> Expected: FAIL before implementation.
- [ ] **Step 2 (Implement):** Write the minimal change implementing `<signature>` in `<path>`.
- [ ] **Step 3 (P2P):** Run `<narrow test command>` and `<existing suite command>` -> Expected: 0 failures, 0 warnings.
```
