---
name: cognitive-mapping
description: Graph-grounded Cognitive Mapping & Reasoning protocol (GraphCogent Sensory->Working Buffer->Execution loop backed by gortex + graphify + ai-memory) with 6 concrete operational map types: Code/Dependency, Causal/RCA, Decision Matrix, Blast-Radius/Risk, System State/Flow, and Multi-Agent S-DAG. Load before complex architecture, root-cause analysis, shared-symbol refactors, or multi-agent decomposition.
metadata:
  skillport:
    category: reasoning
    tags: [cognitive-mapping, gortex, graphify, s-dag, rca, blast-radius, architecture, mermaid]
---

# Cognitive Mapping & Graph-Reasoning Protocol

Structured externalization of mental models grounded in live code graphs (`gortex`, `graphify`) and durable decisions (`ai-memory`) — inspired by *GraphCogent*, *GraphMind*, *Reasoning with Graphs (RwG)*, and *S-DAG* multi-agent topologies.

## 1. Activation Gate
- **SKIP** on `T0_DIRECT` / `TurnProfile::Lite` / trivial 1-file lookups or edits.
- Pick **1–2 map types max** matching the task; never draw decorative diagrams without file:line evidence.

## 2. Three-Phase Execution Loop (Sensory -> Working Buffer -> Execution)
1. **SENSORY (Graph-First Grounding):**
   - Query `gortex` (`search` -> `relations` / `change.impact` / `trace`) + `graphify` (`god_nodes`, `query_graph(depth=2..3)`) + `ai-memory` (`<= 1` search) BEFORE opening large files.
   - **Workspace Scope & Timeout Fallback:** `gortex` isolates 1 workspace per repo (check `cwd` vs repo root, e.g. `ch-base` vs `workspace`). If `analyze` returns `analysis_pending` or times out, do NOT stack parallel `analyze` calls — fall back sequentially to targeted `search` + `relations` + `change.impact` + disk read.
   - Tag every structural claim mentally or explicitly as **`EXTRACTED`** (AST/disk observed), **`INFERRED`** (graph/model reasoned), or **`UNVERIFIED`**.
2. **WORKING BUFFER (Compact Map Materialization):**
   - Materialize the minimal map needed in-turn; for multi-step or multi-agent work, write the map to disk (`.parallel/<run>/board.md` or `.handoff/`) so downstream agents read disk state rather than relying on chat memory.
3. **EXECUTION & FALSIFICATION:**
   - Execute the smallest reversible slice, run a disconfirming check (`cognitive-lenses`), verify with fresh command output, and refresh `graphify update <repo>` after major code merges.

## 3. Six Concrete Cognitive Map Types

### Map #1 — Code & Dependency Map
- **When:** Unfamiliar subsystem, cross-crate refactor, symbol ownership discovery.
- **Tools:** `gortex.search(symbols)` + `gortex.relations(callers/dependencies)` + `graphify.god_nodes` / `query_graph` (fallback: `oh_find_symbols` + `oh_grep_files`).
- **Compact Format:**
  - `HUBS:` `[symbol @ file:line (in/out degree, EXTRACTED|INFERRED)]`
  - `BOUNDARIES:` `[crate/module -> crate/module (contract)]`
  - `GAPS:` `[unindexed repo / stale graphify / missing tests]`

### Map #2 — Causal / Root-Cause Map (RCA)
- **When:** Bugs, flakes, race conditions, regressions, production incidents.
- **Tools:** `gortex.relations(callers)` + `gortex.trace(call_chain)` + logs / `git bisect`.
- **Compact Format:**
  | Hypothesis | Supporting Evidence (`file:line`) | Disconfirming Test (1 cmd) | Verdict |
  |---|---|---|---|
  | H1 | ... | ... | ALIVE / REFUTED |
  *(Rule: test `>= 2` competing hypotheses before patching; record prevention guard after fix.)*

### Map #3 — Decision & Trade-off Matrix
- **When:** Architecture choice, library/protocol selection, KV-cache/quota trade-off.
- **Tools:** `graphify.query_graph` + `ai-memory` prior ADRs + `opt_token_estimate`.
- **Compact Format:** Compare `>= 2` real options across weighted criteria (**Security 3x | Correctness 2x | Reversibility 2x | Perf/KV-Cache 1x | Complexity 1x**), plus **2nd-Order Impact (10 turns / 30 days)** and **Rollback Path**.

### Map #4 — Blast-Radius & Risk Map
- **When:** Editing shared symbols/interfaces, schemas, configs, rules, or live deploy paths.
- **Tools:** `gortex.change(impact)` + `gortex.relations(references)` + `gortex.change(tests)`.
- **Compact Format:**
  - `TARGET:` `symbol @ file:line`
  - `DEPTH-1 CALLERS` & `DEPTH-2+ TRANSITIVE` + lock/concurrency notes
  - `RISK RANK:` `Security > Bugs > Architecture > Performance > Style`
  - `PRE-MORTEM TOP-2 FAILURES + GUARDS` + diff-preview check before editing.

### Map #5 — System State / Flow Map
- **When:** Async lifecycles, state machines, failover, OAuth/webhook/parallel pipelines.
- **Tools:** `gortex.trace(flow/path)` + disk-verified state enums/transitions.
- **Compact Format:** Grounded Mermaid (`flowchart LR`, `sequenceDiagram`, or `stateDiagram-v2`; quote special labels, no HTML) where **every node/transition cites `file:line`** and annotates locks, timeouts, and failure edges.

### Map #6 — Multi-Agent S-DAG Decomposition Map
- **When:** `>= 2` disjoint verifiable subtasks, `[parallel-plan]`, or multi-agent reviews/fixes.
- **Tools:** Build from Map #1 (module boundaries) + Map #4 (impact) before spawning agents.
- **Compact Format:**
  - `TEAM PRESET & SIZE:` Simple `1-2` | Moderate `2-3` | Complex `3-4` | Very Complex `4-5` (+1 verifier per 2-4 writers; strict `readonly` vs writer isolation).
  - `S-DAG TABLE:` `id | role (RO/Writer) | owns (disjoint globs) | depends_on (acyclic) | needs_worktree | done_check`
  - `DISK STATE:` `.parallel/<run>/board.md` + `agents/<k>/result.md`
  - `MERGE ORDER:` interfaces -> implementations -> parallel verification fan-out (tests + security + perf) + Strongest Dissent preservation.
