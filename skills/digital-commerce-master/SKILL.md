---
name: digital-commerce-master
description: >-
  Use when writing, auditing, localizing, de-AI-ing, brand-voicing, pricing,
  sourcing, cleaning, testing, or dry-running digital-commerce products,
  categories, checkout instructions, SEO/AIO/GEO/SXO metadata, or supplier
  catalogs, and when scaling one reusable AI skill across 300+ commerce or ops
  topics on any model tier (SLM to frontier). Trigger even on short cues like
  "product copy", "text branding", "tone", "AI tells", "markup", "fallback", or
  "dry run".
---

# Digital Commerce & Text-Branding Master Skill (`agentskills.io` v2026.12)

> **Foundational Law:** Violating the letter of a safety or verification rule is violating its spirit.
> **Code for Facts, Models for Judgment:** Offload regex audits, schema diffs, length checks, pricing math, and payload locks to deterministic scripts (`python3` / `unittest`). Never rely on LLM memory for counts, prices, warranties, or live HTML state.

---

## 1. Model-Tier Consciousness Adapter (Select ONCE at Start)

Identify your operating tier and follow **only** the matching control loop so weak models never suffer context rot and frontier models apply full adversarial rigor:

| Tier | Model Class | Control Mode | Batch Limit | Required Verification |
|---|---|---|---|---|
| **Tier-L (Deterministic)** | Small / fast / local (`7B–32B`, `flash-lite`, `haiku`) | Follow the **Finite-State Machine (§3)** literally. Execute 1 atomic SKU/topic at a time. **MUST** run `python3 scripts/validate_catalog.py <input.json>` for every catalog/SKU check (or rubric/unit checks for offline non-catalog tasks per §3). Never improvise regexes or bulk rewrites. | `1–5` items/turn | `validate_catalog.py` (or offline rubric) PASS + exact field diff print |
| **Tier-M (Structured)** | Standard coding/writing (`sonnet`, `flash`, `gpt-5-mini`) | Run **Progressive Disclosure (§2)** + Patch-Only scripts + `unittest` suite + Self-Critique rubric before any live apply. | `10–40` items/turn | Full `unittest` PASS + dry-run JSON + Diff-Lock |
| **Tier-H (Adversarial Frontier)** | Frontier reasoning (`pro`, `opus`, `o3/gpt-5.4`) | Activate **5 Cognitive Lenses** (`First-Principles`, `Skeptic`, `Pre-Mortem`, `Builder`, `Second-Order`) + spawn **Independent Superpowers Reviewer subagent** (`NO-GO -> CONDITIONAL-GO -> GO`) before any live write. | Full catalog (`80–300+`) via sharded Patch-Only | Independent `GO` + `unittest` PASS + post-apply live HTML/API verification |

---

## 2. Progressive Disclosure Map (Load ONLY What the Task Needs)

Never read all reference modules upfront. Load **only** the module matching your active domain:

| Need | Load Reference File | Core Contents |
|---|---|---|
| Copywriting, Text Branding, 6 Tone Modes, De-AI, H2-2026 SEO/AIO/GEO/SXO, Persian RTL/BiDi | `references/01-copy-voice-deai-seo.md` | 4-pillar Voice Profile, 6-tone register lock, 6-category AI-tell scanner, Nov–Dec 2026 Google Core / AIO / GEO / `llms.txt` / IETF AIPREF |
| Discovery, Pricing & Margin Governance, Multi-Supplier Failover, Patch-Only Dry-Run, TDD, Rollback | `references/02-discovery-pricing-ops.md` | Value-metric + margin-floor pricing, multi-offer fallback, fresh-fetch Diff-Lock applier, `0600` backup, `systemd` isolation |
| Scaling to **300+ Topics**, Meta-Topic Synthesis (`#301+`), Prompt Engineering Synthesis (`26+` Skills / `7` Superpowers), Pressure Evals | `references/03-300-topic-router-evals.md` | `10×30 = 300` indexed topic taxonomy, universal Topic Slot Contract, cross-tier prompt templates, `evals/evals.json` pressure suite |
| Deterministic Validator & Evals (All Tiers, mandatory for Tier-L) | `scripts/validate_catalog.py` & `evals/evals.json` | Runnable zero-dependency Python validator (`python3 scripts/validate_catalog.py`) + 4 TDD pressure scenarios |

---

## 3. Universal 7-Stage Finite-State Machine (All Tiers)

Execute applicable stages strictly in order. **Never skip a mandatory gate.**
*(Offline / non-live tasks such as outlines, greenfield drafts, or pure design specs skip live-target parts of `S1`, catalog-only payload/diff-lock checks in `S5`, and live apply in `S6`—verifying instead via rubric/unit checks. All catalog or live-target reads/writes MUST pass every gate in `S0–S6`.)*

```text
[S0: ROUTE & TIER] -> [S1: DISCOVER & VERIFY LIVE] -> [S2: VOICE & DRAFT]
        -> [S3: DE-AI & SANITIZE] -> [S4: SEO/GEO + PRICING/SUPPLIER LOCK]
        -> [S5: PATCH-ONLY DRY-RUN + TDD] -> [S6: SUPERPOWERS REVIEW -> APPLY -> VERIFY LIVE]
```

### S0 — Route, Scope & Minimal-Change Contract
1. Classify the request into one or more of the **10 Core Domains** (or map via `references/03-300-topic-router-evals.md` for any of the 300+ topics).
2. Lock the **Minimal-Change Rule:** If auditing an existing live catalog, **do NOT rewrite clean items**. Touch only fields with verified P0/P1 defects or explicit owner scope.
3. Lock **Immutable Commercial Fields** unless the owner explicitly requested a commercial edit:
   - `priceRials`, `markupPercent`, `markupRials`, `salePriceRials`, `offers`, `hidden`, `images`, `validityDays`, `guaranteeDays`, `categories`, and **all live indexed `slug`s**.

### S1 — Discover & Ground Against Live State (Zero Assumptions)
1. **Read Live Source First:** Fresh-fetch live product/category/page state (Admin API/RSC, public catalog API, live HTML `<title>`, `Product`/`FAQPage` JSON-LD, `/robots.txt`, `/sitemap.xml`, `/llms.txt`).
2. **Verify Platform Rendering Facts:** Confirm whether fields render as plain text (`whitespace-pre-line` -> NO Markdown `##`/`**`) or rich HTML, and whether the layout `title.template` automatically appends `| Brand` (never duplicate brand inside `metaTitle`).
3. **Ground Every Fact:** Cross-check `validityDays`, `guaranteeDays`, `availableStock`, `activeOfferId`, `fallbackEnabled`, `requiredInputs`, and `deliveryInstruction` against public copy before writing a single word.

### S2 — Text Branding & Tone Selection (1-to-1 Voice Lock)
Select **exactly one** primary tone mode per surface (details & examples in `references/01-copy-voice-deai-seo.md`):
- **T1. Gen-Z Polite Direct (`-ید`)** — Primary storefront & categories (sharp, warm, zero `-ین` street slang, zero bureaucratic `وارد شود`).
- **T2. Modern Plain Persian/English** — Technical FAQs, specs, legal/warranty disclaimers (consistent formal endings; **never mix formal & informal inside the same paragraph**).
- **T3. Dev / Pro Technical** — API/IDE/AI power tools (lead with quota numbers, model names, exact limits).
- **T4. Economy Transparent** — Budget/eco SKUs (state short/no warranty and tradeoffs upfront without apologetic filler).
- **T5. Post-Purchase Operational (`deliveryInstruction`)** — Crisp active imperatives (`وارد کنید`, `بپذیرید`); must **100% agree** with public `description` & `faq` (never leave stale premade boilerplate on redeem-code SKUs!).
- **T6. Incident / Outage / Recovery** — Fact-first, zero excuses, clear next action.

**4 Non-Negotiable Text-Branding Pillars:**
1. **First-Party Brand Ownership:** Own every policy directly as your brand. **Hard Ban** on B2B/middleman leaks (`تأمین‌کننده`, `فروشنده`, third-party redemption domains in public copy; keep third-party redeem URLs strictly in post-purchase `deliveryInstruction`).
2. **Organic Brand Anchors (Zero Cloned Suffixes):** Weave the brand name naturally into existing panel/support mentions (`پنل <برند>`, `پشتیبانی <برند>`). **Never** stamp identical boilerplate suffixes across `>=3` products.
3. **Specifics Beat Adjectives:** Lead with exact numbers, mechanisms, and honest caveats (5-second test).
4. **RTL/BiDi & Plain-Text Safety:** Use Unicode `•` bullets + `\n` in `whitespace-pre-line` fields; max 2 consecutive Latin tokens before a Persian word so 375px mobile wrapping never scrambles.

### S3 — De-AI, Clean & Forensic Sanitization
1. **NEVER run destructive global regex find-and-replace over prose.** Global verb replacements (`تحویل داده می‌شود -> تحویل می‌گیرید`, `توسط -> با`) destroy grammar and cause register whiplash. Use **detection-only scanners + hand-verified surgical edits**.
2. **Audit ALL Buyer-Facing Surfaces** — including `metaTitle`, `metaDescription`, `tagline`, `description`, `highlights`, `specs`, `faq`, AND **`deliveryInstruction`** (often forgotten and full of B2B leaks or stale contradictions!).
3. **Use Persian-Safe Word Boundaries in Scanners:** Always guard informal verb checks with `(?:^|[\s،؛.(])...(?=$|[\s،؛.)!؟:])` so formal words (`هستند`, `دارند`, `ندارند`, `می‌شناسید`, `محتواست`) never trigger false positives.
4. **Zero-Leak Hygiene:** Strip/redact secrets, cookies, OAuth tokens, supplier buy prices (`marginRials`, `markupRials`, `providerProductId`), and private IPs from all logs, reports, snapshots, and handoffs.

### S4 — H2-2026 SEO/AIO/GEO/SXO + Pricing & Supplier Gates
- **SEO / AIO / GEO / SXO (Nov–Dec 2026 Standard):**
  - Target **Google Nov 2026 Core Update** criteria (*effort, originality, talent, accuracy*) and guard against **Supersession-Decay Filtering (SDF)** with fresh, verified facts.
  - Write self-contained, citable FAQ answers for **AI Overviews Query Fan-Out** (zero cross-SKU duplicate FAQ answers -> prevents Scaled Content Abuse).
  - Verify live `<title>` total (`metaTitle` `38–52c` + `~13c` layout auto-brand = `51–65c`), `metaDescription` (`120–155c`), `Product` + `FAQPage` JSON-LD, `llms.txt`, `robots.txt` / IETF `AIPREF` (`Content-Usage`: `search`, `ai-use`, `train-ai`).
- **Pricing & Supplier Resilience (`references/02-discovery-pricing-ops.md`):**
  - Price = `max(cost_floor, value_anchored_tier)` using Good / Better (anchor) / Best packaging; enforce category markup policy; lock commercial fields during content patches.
  - Enable `fallbackEnabled=True` whenever `>=2` active offers exist; verify Priority-1 display stock (`activeOfferId`) separately from fulfillment failover; set `hidden=True` (`robots=noindex`, removed from `/sitemap.xml`) on permanently delisted SKUs; alert owner when `featured=True` SKUs hit `stock==0`.

### S5 — Patch-Only Dry-Run & TDD (The Iron Law)
```text
NO LIVE WRITE WITHOUT: (1) PATCH-ONLY DELTA JSON + (2) PASSING UNIT TESTS + (3) EXPLICIT OWNER APPROVAL
```
1. **Patch-Only Format:** Store **ONLY** `{sku_id: {changed_field: new_value}}`. **NEVER** feed a sanitized snapshot (which stripped `markupRials` or `providerProductId`) into a live save payload!
2. **Test-First Gates (`unittest`):** Assert (a) only allowlisted delta keys exist, (b) untouched SKUs are byte-identical, (c) zero P0/P1 text/B2B/risky/grammar/ZWNJ defects remain across the entire catalog, (d) `build_locked_payload()` rejects disallowed fields, live slug edits, and unresolved RSC `$` references, and (e) `verify_post_save()` catches any unexpected drift or offer mutation.

### S6 — Independent Superpowers Review, Live Apply & Verification
1. **Adversarial Review Gate (Tier-H / High-Stakes):** Hand the Patch-Only JSON + live snapshot + Voice Profile to an **independent read-only reviewer** to hunt factual contradictions (e.g., warranty days vs duration), grammar slips, and missed `deliveryInstruction` leaks. Fix every blocker until `GO` + full test suite green.
2. **Hardened Live Apply (Only After Owner Approval):**
   - Run via isolated `systemd` oneshot service (`MemoryMax`, `TimeoutStartSec`, proxy-free env, `finally:` closes all browser processes -> `ZERO_CHROME`).
   - For each SKU: fresh-fetch live object -> save raw pre-edit backup (`chmod 0600`) -> check idempotency -> merge ONLY delta keys -> save (3x retry on `429/502/503/504`) -> re-fetch live -> run **Diff-Lock** (`unexpected == []`, `offers_changed == False`, `unresolved_refs == []`) -> **Auto-Rollback** immediately on any drift.
3. **Post-Apply Live Verification (Fresh Evidence Only):** Check `HTTP 200`, public API parity, live HTML snippet presence, `Product` JSON-LD validity, `/sitemap.xml` count, `noindex` on hidden SKUs, and `ZERO_CHROME`.

---

## 4. Bulletproofing: Rationalizations & Red Flags (STOP Rules)

| Excuse / Rationalization | Reality (Hard Counter) |
|---|---|
| "Global regex over all N SKUs is faster" | Destroys grammar (`به شما تحویل می‌گیرید`) and causes register whiplash. Detection via `python3 scripts/validate_catalog.py`; edits surgical and hand-verified. |
| "`deliveryInstruction` isn't indexed, skip it" | Buyers read it right after paying. Stale boilerplate (e.g., premade text on a redeem SKU) and `تأمین‌کننده` leaks destroy trust and cause refunds. |
| "I'll save directly from the sanitized snapshot" | Sanitized snapshots strip `markupRials` / offer metadata and silently corrupt pricing. ALWAYS fresh-fetch live + merge delta only. |
| "I already checked 3 SKUs manually, tests are overkill" | Manual spot-checks miss hidden typos, ZWNJ bugs, duplicate FAQs, and warranty contradictions (e.g., conflating duration with warranty days). Run full suite. |
| "The skill is long, I'll summarize and skip references" | Load only the 1 relevant reference module (`01`, `02`, or `03`) for your active task—never guess rules from memory. |
| "Just tweak 1 extra thing while I'm here" | Scope creep breaks minimal-change discipline and causes untracked drift. Stick strictly to verified P0/P1 findings. |

**RED FLAGS — STOP IMMEDIATELY if you catch yourself:**
- Proposing a live write before a passing Patch-Only dry-run + `unittest` run
- Mixing `-ین` slang, formal `می‌شود`, and informal `می‌شه` in the same paragraph
- Writing a `description` or `faq` without first reading live `validityDays`, `guaranteeDays`, and `deliveryInstruction`
- Leaving `chrome`/`chromium` processes running or logging secrets/buy prices
- Claiming `PASS` / `DONE` without fresh command output from the current turn

---

## 5. Scaling to 300+ Topics (Universal Extension Slot)

When asked about **any** topic outside the 10 core examples (from the 300-topic taxonomy in `references/03-300-topic-router-evals.md` or any brand-new topic `#301+`), never invent a separate chaotic prompt. Bind the topic to this **5-Slot Universal Contract**:
1. **`Target & Surface`**: Exact artifact/URL/field + rendering engine (plain text / HTML / JSON-LD / API / code).
2. **`Voice & Audience`**: Tone mode (`T1–T6`) + Brand Voice Profile constraints.
3. **`Hard Invariants`**: Immutable fields + domain hard bans + factual source of truth.
4. **`Deterministic Validator`**: Python/CLI assertion that can fail RED before the change and pass GREEN after.
5. **`Reversible Execution`**: Patch-Only dry-run -> backup (`0600`) -> Diff-Lock apply -> fresh live verification.
