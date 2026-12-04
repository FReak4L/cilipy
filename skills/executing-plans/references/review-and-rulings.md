# Executing Plans — Final Review Grading & Rationalizations

Loaded on demand during Final Review (not required per task).

## Final Review Grading
Re-grade findings by user-visible effect before acting:
- **Critical / Important:** Fix in ONE pass. Each fix requires a failing reproduction test (F2P) -> minimal fix -> passing test + green regression suite (P2P). Record in ledger: `Final: fixed <finding> — <test> F2P->P2P`.
- **Minor:** Defer to ledger (`Final: minor (deferred): <one-liner>`) and list under "Deferred minors" in final report so the user decides.
- **Declined / Disputed:** Record as a ruling (`Final: Ruling: <finding> — <why code stands> — <cost if wrong>`).

## Common Rationalizations

| Excuse | Reality |
|---|---|
| "I remember Task N" | You remember a summary. Re-read the task spec/brief for exact names and edge cases. |
| "Skip watching the test fail" | A test never seen failing proves nothing about the bug. Run F2P first. |
| "Run tests only at the end" | Per-task checks isolate which change broke behavior. Run narrow-to-wide per task. |
| "Fix silently without logging" | Undocumented plan deviations hide decisions from the reviewer and user. Log a `Ruling:`. |
| "Check in after every task" | Only stop for destructive/security/external-side-effect actions or an unresolvable broken plan. |
| "Weaken the assertion so tests pass" | Reward hacking invalidates verification. Fix the implementation or log a spec ruling. |
| "Tests should pass, trivial change" | `should` is not evidence. Run a fresh command and read full exit status + output. |
