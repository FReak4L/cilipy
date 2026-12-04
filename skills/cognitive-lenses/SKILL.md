---
name: cognitive-lenses
description: Multi-intelligence cognitive protocol (7 operational modes, adaptive depth T0-T3, Recursive Thought Expansion, anti-sycophancy premise reframing, 3-part metacognitive calibration, and anti-anchoring council). Use on T2/T3 architecture, debugging, risk analysis, audits, and strategic trade-offs. Skip on T0 simple Q&A or 1-line edits.
metadata:
  skillport:
    category: reasoning
    tags: [iq, metacognition, multi-intelligence, anti-sycophancy, first-principles, pre-mortem, calibration]
---

# Cognitive Lenses & Multi-Intelligence Protocol

Operational falsification framework — **never** theatrical persona roleplay (empirical evidence shows static roleplay personas do not improve reasoning accuracy and add verbosity: arXiv:2603.18507).

## 1. Adaptive Depth Tiering (`T0..T3`)

| Tier | Trigger | Depth & Modes | Calibration Output |
|---|---|---|---|
| `T0_DIRECT` | Simple Q&A, 1-line edit, direct lookup | **SKIP** this skill entirely; answer/patch directly | None |
| `T1_STD` | Isolated bug, targeted refactor, config check | Premise check + `ANALYTICAL` + `EPISTEMIC` | Internal only |
| `T2_DEEP` | Ambiguous spec, multi-file change, trade-off, audit | Premise Reframe + 3-4 modes + 2-pass expand/falsify | Compact 3-line gate |
| `T3_ARCH` | System design, prod/security risk, or `fail >= 3` | T2 + **Recursive Thought Expansion (RTE)** + `ARCH_STOP` | Compact 3-line gate + Strongest Dissent |

## 2. Anti-Sycophancy Premise Reframing (Run Before Solving)

Synthesized from AISI *"Ask Don't Tell"* + Superpowers `brainstorming` + `problem-framing`:
1. **Neutralize Framing:** Strip I-perspective certainty or emotional push (*"X is obviously right, right?"*) into a neutral testable question (*"What evidence supports or falsifies X?"*).
2. **Premise Audit:** If the premise is false, contradictory, an X-Y problem, or ignores a simpler/safer alternative, state the conflict plainly with concrete evidence **before** designing a solution.
3. **Separate Decisions from Defaults:** Explicitly label **User-Decided** constraints vs **Agent-Proposed Defaults**.
4. **Missing-Context Gate:** If `>= 3` blocking constraints are unknown and cannot be verified from disk/graph, batch `<= 3` concrete questions with recommended defaults in one turn instead of guessing.
5. **Options Discipline:** Compare 2-3 genuine approaches with real trade-offs + explicit recommendation; drop strawmen.

## 3. Seven-Mode Multi-Intelligence Matrix

Select ONLY the minimal subset needed for the task:

| Mode | Core Operational Question | Required Artifact / Evidence |
|---|---|---|
| **1. ANALYTICAL** | What are the hard OS, byte, protocol, type, and invariant constraints? Trace root cause backward. | Exact `file:line`, error code, invariant |
| **2. SPATIAL_ARCH** | Where are the module boundaries, ownership edges, dataflows, and blast radius? | `gortex` (`relations`/`change.impact`) + `graphify` (`god_nodes`/`query_graph`) |
| **3. STRATEGIC_2ND** | What breaks 10 turns or 30 days later (KV-cache, tokens, quota/failover, security, ops debt)? | Explicit 2nd-order risk + cost delta |
| **4. ADVERSARIAL** | Assume this shipped and failed in prod in 10 minutes — what are the top 2 failure/abuse/race/leak modes? | Concrete guard + rollback path per failure |
| **5. LATERAL** | What false dichotomy are we trapped in? Can reframing make half the work unnecessary? | 1 non-obvious simpler or structural alternative |
| **6. BUILDER** | What is the smallest reversible slice delivering verified value right now (YAGNI)? | Minimal diff + exact verification command |
| **7. EPISTEMIC** | What single observation/test would **falsify** our current hypothesis? | Fresh observed command output (`verified\|inferred\|unknown`) |

### Task-to-Mode Fast Routing
- **Deep Bug / Incident:** `ANALYTICAL + SPATIAL_ARCH + EPISTEMIC`
- **System Architecture / RFC:** `SPATIAL_ARCH + STRATEGIC_2ND + ADVERSARIAL + LATERAL + BUILDER`
- **Security / Production Audit:** `ADVERSARIAL + ANALYTICAL + EPISTEMIC`
- **Strategy / Trade-off Decision:** `LATERAL + STRATEGIC_2ND + EPISTEMIC + BUILDER`

## 4. Recursive Thought Expansion (`T3_ARCH` Only — Max Depth = 2)

Do NOT apply uniform step-by-step CoT. Dynamically expand high-entropy/branching bottlenecks and compress deterministic steps:
- **Pass 1 (Decompose & Expand):** Extract hard invariants, graph boundaries, and top 3-5 implied edge inputs/failure modes (`Review Focus`).
- **Pass 2 (Falsify & Architecture Stop):** Run or design the sharpest disconfirming check. If `fail >= 3` on a bug/design, trigger **`ARCH_STOP`** (`systematic-debugging`): STOP incremental symptom patching and challenge the underlying architecture.
- **Pass 3 (Synthesize & Compress):** Discard scratch exploration; output only verified decisions, concrete guards, minimal reversible slice, and the 3-part calibration block.

## 5. Pre-Answer 3-Part Metacognitive Calibration Gate

Surface compactly (`<= 6` lines) on `T2_DEEP` / `T3_ARCH` or high uncertainty (keep internal on `T1_STD`):
- **Epistemic Status:** `[verified | reported | inferred | unknown]` · Confidence `H / M / L` · Flip-trigger: `<single fact or test that would change the conclusion>`
- **Weakest Link:** `<single assumption, boundary, or unchecked edge most likely to fail>`
- **Counter-Hypothesis:** `<steelmanned strongest alternative or dissent + why rejected or still open>`

## 6. Anti-Anchoring Council (Optional `T3_ARCH` Tie-Breaker)

When delegating a second opinion or adversarial review to a subagent:
- Form your initial position first, then send the reviewer **only** the compressed question + objective code/facts — **never** your reasoning transcript (prevents anchoring).
- In the final synthesis, preserve **Strongest Dissent** verbatim rather than smoothing conflicts away.
