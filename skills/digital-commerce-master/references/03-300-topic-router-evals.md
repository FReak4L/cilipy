# Reference 03 — 300-Topic Scalable Routing Matrix, Prompt-Writing Synthesis (26+ Skills / 7 Superpowers) & Pressure Evals

> Load this module when extending this skill to any of **300+ commerce/content/ops/AI topics**, authoring cross-tier prompts for weak-to-frontier AI models, or running TDD pressure evals before deploying skill updates.

## Table of Contents
1. [How to Handle 300+ Topics Without Context Rot](#1-how-to-handle-300-topics-without-context-rot)
2. [Complete 10×30 = 300-Topic Indexed Taxonomy](#2-complete-1030--300-topic-indexed-taxonomy)
3. [Prompt-Writing Architecture (26+ Skills & 7 Superpowers)](#3-prompt-writing-architecture-26-skills--7-superpowers)
4. [Cross-Tier Prompt Templates (Weak SLM vs Standard vs Frontier)](#4-cross-tier-prompt-templates)
5. [Meta-Topic Extension Prompt (For Any Topic `#301+`)](#5-meta-topic-extension-prompt)
6. [TDD Pressure Evals (`evals/evals.json`)](#6-tdd-pressure-evals)

---

## 1. How to Handle 300+ Topics Without Context Rot

Dumping 300 topic runbooks into one system prompt causes **severe attention dilution** on every LLM—especially small models (`7B–32B`, `flash-lite`, `haiku`). Instead, this skill uses the **2026 `agentskills.io` Hub-and-Spoke Pattern**:
1. **1 Immutable Core Kernel (`SKILL.md`, `<450` lines):** Contains the universal 7-Stage FSM, 3-Tier Consciousness Adapter, Diff-Lock, and Anti-Rationalization rules.
2. **10 Domain Buckets × 30 Topics = 300 Indexed Topics (§2):** Every topic maps deterministically to:
   - `Domain (D01–D10)` -> loads ONLY 1 reference (`01`, `02`, or `03`)
   - `Tone Mode (T1–T6)`
   - `Primary Validator` (regex / schema / `unittest` / live HTTP / SQL / Diff-Lock)
   - `Minimum Model Tier` (`L`, `M`, or `H`)
3. **5-Slot Universal Topic Contract:** Any of the 300 topics—or any new topic `#301+`—executes identically through:
   `Target & Surface` -> `Voice & Audience` -> `Hard Invariants` -> `Deterministic Validator` -> `Reversible Patch-Only Execution`.

---

## 2. Complete 10×30 = 300-Topic Indexed Taxonomy

| Domain | Default Ref & Tone | 30 Indexed Topics (1–30 per Domain = 300 Total) |
|---|---|---|
| **D01. Copywriting & Microcopy** (`#001–#030`) | `Ref 01` · `T1/T3` | 01 Product descriptions · 02 Taglines · 03 Highlights bullets · 04 Category intros · 05 Homepage hero · 06 Subheads · 07 Primary CTAs · 08 Empty-cart copy · 09 Checkout microcopy · 10 Delivery instructions · 11 Onboarding guides · 12 Error messages · 13 OOS notices · 14 Waitlist copy · 15 Comparison tables · 16 Plan-tier cards · 17 Feature matrices · 18 Caveat/limit boxes · 19 Warranty summaries · 20 Refund policies · 21 FAQ questions · 22 FAQ answers · 23 About/trust page · 24 Footer microcopy · 25 Search-empty state · 26 Coupon/promo banners · 27 Upsell cards · 28 Downsell/pause copy · 29 Telegram bot menus · 30 Push/SMS alerts |
| **D02. Text Branding & Tone Systems** (`#031–#060`) | `Ref 01` · `T1–T6` | 31 Brand voice blueprint · 32 Positioning statement · 33 Peer-to-peer stance · 34 First-party ownership · 35 B2B leak elimination · 36 Organic brand anchors · 37 Anti-cloned-suffix guard · 38 Gen-Z polite (`-ید`) rules · 39 Modern plain register · 40 Technical dev register · 41 Eco-transparent register · 42 Post-purchase imperative · 43 Incident/apology tone · 44 Register-whiplash detection · 45 Street-slang (`-ین`) guard · 46 Bureaucratic-passive elimination · 47 Glossary & canonical spellings · 48 Brand casing (`ChatGPT`, `iCloud`) · 49 Bilingual Perso-English rhythm · 50 Emoji restraint policy · 51 Punctuation & ZWNJ standard · 52 Cross-channel tone parity · 53 Founder/operator memos · 54 Support macro voice · 55 Social post adaptation · 56 Release notes voice · 57 Newsletter cadence · 58 Video/reel hook scripts · 59 Ad copy voice alignment · 60 Brand-drift quarterly audit |
| **D03. De-AI & Forensic Content Cleaning** (`#061–#090`) | `Ref 01` · `T1/T2` | 61 AI opener cliché removal · 62 Hollow fluff scrubbing · 63 Hedging/filler deletion · 64 Em-dash & semicolon cleanup · 65 Cloned-opener detection · 66 Cross-SKU FAQ deduplication · 67 Bazaar/obsequious verb cleanup · 68 Passive-verb clash detection · 69 Persian-safe boundary regexes · 70 Arabic char (`ي/ك/ة`) normalization · 71 Broken half-space (`می شود`) fix · 72 Stray ZWNJ (`\u200c `) cleanup · 73 Doubled-word typo hunting · 74 Double-punctuation cleanup · 75 Raw Markdown leak removal · 76 375px mobile BiDi chain fix · 77 Risky/unverified claim removal · 78 Legal/official claim scrub · 79 Outdated year/model scrubbing · 80 Subject-switch grammar audit · 81 Cross-field contradiction hunt · 82 `deliveryInstruction` sync · 83 Spec/highlight dedup · 84 FAQ punctuation hygiene · 85 Thin-content expansion · 86 Anti-global-regex safety · 87 Humanizer Mode-1 detect · 88 Humanizer Mode-3 rewrite · 89 Secret/buy-price redaction · 90 Pre-publish readiness scoring |
| **D04. H2-2026 SEO, AIO, GEO & SXO** (`#091–#120`) | `Ref 01` · `T1/T2` | 91 `metaTitle` length + template math · 92 `metaDescription` CTR copy · 93 H1/title alignment · 94 Slug immutability & cleanup · 95 Canonical URL audit · 96 `robots.txt` directives · 97 IETF AIPREF `Content-Usage` · 98 `Google-Extended` & crawler matrix · 99 `/llms.txt` generation · 100 `/sitemap.xml` hygiene · 101 `noindex` on hidden/delisted SKUs · 102 `Product` JSON-LD schema · 103 `FAQPage` JSON-LD schema · 104 `BreadcrumbList` & `Organization` LD · 105 `additionalProperty` specs mapping · 106 AI Overviews Query Fan-Out answers · 107 Supersession-Decay (SDF) freshness · 108 Nov/Dec 2026 Core Update E-E-A-T · 109 Anti-Scaled-Content-Abuse audit · 110 Persian+English SERP keyword mapping · 111 Internal linking graph · 112 Category hub architecture · 113 Thin/empty page triage (`/articles`) · 114 Duplicate meta detection · 115 404/301 redirect governance · 116 GSC Generative AI tracking · 117 Branded search / Favorites signals · 118 Above-the-fold SXO audit · 119 Mobile Core Web Vitals checks · 120 Multi-engine GEO (ChatGPT/Perplexity/Claude) |
| **D05. Discovery, Research & Intelligence** (`#121–#150`) | `Ref 02` · `T2/T3` | 121 Live Admin RSC Flight parsing · 122 Public API vs Admin parity · 123 Live HTML DOM inspection · 124 Competitor tier mapping · 125 Iranian SERP gap analysis · 126 Buyer objection mining · 127 Support ticket theme extraction · 128 Product spec fact-checking · 129 Quota/limit verification · 130 Delivery mechanism classification · 131 Warranty-day verification · 132 Required checkout inputs audit · 133 Category overlap discovery · 134 Orphan SKU detection · 135 Featured-slot OOS discovery · 136 Broken link crawling · 137 Outbound domain leak scan · 138 Schema drift discovery · 139 Search intent clustering · 140 High-converting keyword discovery · 141 Seasonal demand scanning · 142 Substitute/bundle opportunity · 143 Churn reason discovery · 144 Refund root-cause mining · 145 Pricing benchmark collection · 146 Feature matrix research (MaxDiff) · 147 Willingness-to-pay signals · 148 Brand mention monitoring · 149 Third-party doc lookup (`context7`) · 150 Freshness audit cadence |
| **D06. Pricing & Monetization Governance** (`#151–#180`) | `Ref 02` · `T2/T4` | 151 Cost-floor calculation · 152 FX volatility buffer · 153 Gateway fee modeling · 154 Warranty replacement reserve · 155 Category markup bands · 156 Value-based price anchoring · 157 Good/Better/Best 3-tier design · 158 Value-metric selection · 159 Eco vs full-warranty spread · 160 Multi-month discount curves · 161 Bundle & multi-slot pricing · 162 Van Westendorp range estimation · 163 Gabor-Granger demand probing · 164 Safe price-increase rollout · 165 Grandfathered renewal rules · 166 Promo/sale start-end windows · 167 Psychological price endings · 168 Purchase-limit per order/user · 169 Low-margin SKU alerts · 170 Negative-margin circuit breaker · 171 Markup-drift detection · 172 `markupRials` preservation lock · 173 Pricing-unavailable triage · 174 Competitor price-parity checks · 175 Dynamic repricing guardrails · 176 Soft-dunning & downsell tiers · 177 Wallet-credit refund economics · 178 Affiliate/referral margin math · 179 Enterprise/team seat quotes · 180 Zero-buy-cost-leak reporting |
| **D07. Supplier & Fulfillment Operations** (`#181–#210`) | `Ref 02` · `T3/T6` | 181 Multi-offer attachment · 182 Offer priority ordering (`moveOffer`) · 183 `fallbackEnabled=True` enforcement · 184 Priority-1 display stock vs failover · 185 On-demand (`None`) vs fixed stock · 186 Automatic vs manual fulfillment · 187 Delisted-offer detection · 188 Auto-hide & `noindex` on delisted · 189 Supplier reachability healthcheck · 190 Latency & timeout SLA tracking · 191 Failure-rate & refund-rate scoring · 192 Secondary backup offer promotion · 193 Provider SKU mapping integrity · 194 Redeem-code batch hygiene · 195 Invite-slot capacity tracking · 196 Family-group conflict prevention · 197 Region/VPN activation guidance · 198 2FA/OTP handoff workflows · 199 KYC/verification buyer alerts · 200 Post-purchase SLA windows · 201 Replacement vs wallet-credit policy · 202 Fraud/abuse limit rules · 203 Bulk order throttling · 204 Supplier outage runbook · 205 Zero-supplier-name public hygiene · 206 Redemption-URL scoping (`DI` only) · 207 Provider contract change audit · 208 Daily stock-sync monitoring · 209 Backup-offer profitability check · 210 Catalog readiness gate before unhide |
| **D08. Testing, TDD & Verification Gates** (`#211–#240`) | `Ref 02` · `T3` | 211 RED-GREEN-REFACTOR skill TDD · 212 False-positive regex unit tests · 213 Payload commercial-lock unit tests · 214 Live-slug immutability unit tests · 215 Unresolved RSC `$ref` unit tests · 216 Post-save Diff-Lock unit tests · 217 Offer-fingerprint immutability tests · 218 Idempotency (`already_applied`) tests · 219 Byte-identical untouched SKU tests · 220 Cross-field consistency assertions · 221 Live public API parity tests · 222 Live storefront HTML smoke tests · 223 `Product` JSON-LD parser tests · 224 `/sitemap.xml` count assertions · 225 `robots=noindex` verification tests · 226 `ZERO_CHROME` process cleanup check · 227 Backup file `0600` perm checks · 228 Secret/gitleaks zero-finding gate · 229 Pressure-scenario subagent evals · 230 Adversarial Superpowers review · 231 `NO-GO -> CONDITIONAL-GO -> GO` log · 232 Regression suite full-run mandate · 233 Transient HTTP 429/5xx retry tests · 234 Rollback drill verification · 235 Schema contract validation · 236 BiDi 375px wrap checks · 237 Character-length boundary tests · 238 Duplicate-content cross-catalog tests · 239 Fresh-evidence-only reporting gate · 240 Post-deploy health verification |
| **D09. Dry-Run, Safe Apply & Infrastructure** (`#241–#270`) | `Ref 02` · `T3` | 241 Patch-Only delta JSON design · 242 Fresh-fetch live merge pattern · 243 Atomic file writes (`tmp->replace`) · 244 Incremental `0600` pre-edit backups · 245 Strict allowlist delta enforcement · 246 Auto-rollback on unexpected drift · 247 Hardened `systemd` oneshot units · 248 `MemoryMax` & `TimeoutStartSec` caps · 249 Proxy-free direct-origin env hygiene · 250 Browser profile isolation (`finally:`) · 251 Rate-limit pacing (`0.3–0.5s`) · 252 Exponential backoff on `429/502/504` · 253 Session-expiry fail-fast guard · 254 Batch sharding for 100–1000+ SKUs · 255 Read-only vs write service split · 256 Journald audit trail retention · 257 Idempotent resume after crash · 258 Diff preview markdown reports · 259 Owner 1-tap approval gates · 260 Feature-branch -> PR -> CI sync · 261 Secret-scanning pre-commit/CI · 262 Staging vs live isolation · 263 Canary 1-SKU apply before batch · 264 Rollback-script generation · 265 Cron/timer monitoring setup · 266 Disk/inode & inotify watch hygiene · 267 Outbox deliverable packaging · 268 Cross-session handoff notes (`<=60L`) · 269 Durable `ai-memory` persistence · 270 Post-incident root-cause tracing |
| **D10. AI Prompting, Multi-Agent & Growth** (`#271–#300`) | `Ref 03` · `T3` | 271 `agentskills.io` SKILL.md authoring · 272 Imperative trigger-description CSO · 273 3-layer progressive disclosure · 274 Small-model (SLM) FSM prompting · 275 Frontier cognitive-lens prompting · 276 Anti-rationalization bulletproofing · 277 Positive output-shape contracts · 278 Code-for-facts / model-for-judgment · 279 Prompt caching structure (`prefix`) · 280 Context-rot prevention (`<=4KB` stdout) · 281 Loop-design & Goodhart prevention · 282 Stuck/loop-escape triggers (`fail>=2`) · 283 Intent-driven acceptance criteria · 284 Parallel agent sharding (disjoint `owns`) · 285 Self-contained agent brief writing · 286 Independent reviewer orchestration · 287 Multi-agent result cross-verification · 288 Eval dataset (`evals.json`) authoring · 289 Few-shot calibration examples · 290 Bilingual prompt localization · 291 Telegram GFM/button UX formatting · 292 Conversion funnel CRO diagnostics · 293 Landing-page above-fold tests · 294 Retention & win-back copy flows · 295 Email/channel launch sequences · 296 A/B experiment hygiene · 297 Customer-segment persona cards · 298 Knowledge-base / article outlines · 299 Quarterly catalog & skill refactor · 300 Meta-topic synthesis (`#301+`) |

---

## 3. Prompt-Writing Architecture (26+ Skills & 7 Superpowers Synthesized)

Every rule in this skill is directly synthesized from **26+ real production skills & 7 Superpowers** (no invented frameworks):

- **7 Superpowers:** `writing-skills` (TDD for skills, CSO trigger descriptions, bulletproofing), `test-driven-development` (RED-GREEN-REFACTOR iron law), `systematic-debugging` (4-phase root cause, stop-after-3-fixes), `requesting-code-review` (adversarial independent review `NO-GO -> GO`), `verification-before-completion` (fresh observed evidence before assertions), `writing-plans` (reversible granular steps), `brainstorming` (constraint discovery before execution).
- **Skill & Prompt Engineering (9):** `anthropic-skills:skill-creator` (3-layer progressive disclosure, evals), `agy-customizations` (discovery precedence & deduplication), `wshobson-agents:prompt-engineer` (cross-model optimization, CoT, constitutional critique), `ecc:loop-design-check` (anti-spinning & Goodhart guards), `ecc:prompt-caching-strategy` (static prefix caching), `ecc:intent-driven-development` (verifiable acceptance criteria), `problem-framing`, `cognitive-lenses`, `loop-escape`.
- **Voice, Copy, De-AI & SEO/Pricing (11):** `ecc:brand-voice`, `ecc:marketing-agent`, `ecc:seo`, `ecc:competitive-platform-analysis`, `voltagent:landing-page-copywriter`, `antigravity-awesome-skills/pricing-strategy`, `seo`, `seo-geo`, `seo-content`, `avoid-ai-writing`, `alirezarezvani/content-humanizer`, `terminalskills/copywriting` (+ `critical-thinking`, `self-critique`, `grounded-answers`).

### Core Prompt-Engineering Laws (Works on Every Model Tier)
1. **Static Prefix First (`ecc:prompt-caching-strategy`):** Put immutable rules, schema, and Voice Profile at the top; put dynamic SKU data at the bottom for maximum KV-cache reuse and zero drift.
2. **Match Form to Failure (`superpowers:writing-skills`):**
   - For **discipline failures** (skipping dry-run, tests, or live fetch) -> use **Hard Prohibitions + Rationalization Table + Red Flags**.
   - For **output-shape failures** (bloated copy, buried answers) -> use **Positive Output Contracts** (exact fields in exact order) + 1 gold-standard example.
3. **Never Describe a Prompt Without Showing It (`prompt-engineer`):** Every reusable prompt template below is complete and directly copy-pasteable.

---

## 4. Cross-Tier Prompt Templates

### A. Tier-L Prompt Template (Small / Fast / Local Models: `7B–32B`, `flash-lite`, `haiku`)
```text
ROLE: Strict Surgical Catalog Editor (Tier-L Deterministic Mode).
INPUT: 1 single product JSON (live fresh-fetched) + Voice Profile.
IMMUTABLE FIELDS (NEVER OUTPUT THESE KEYS): priceRials, markupPercent, markupRials, offers, hidden, images, slug, validityDays, guaranteeDays.
ALLOWED KEYS ONLY: description, tagline, metaTitle, metaDescription, highlights, specs, faq, deliveryInstruction.
HARD BANS: تأمین‌کننده, فروشنده, <third-party-redeem-domain> (except deliveryInstruction), می‌گیرین/نکنین, وارد شود, پیام داده شود, توصیه می‌شود, خیلی روراست بگیم, فوق‌العاده, با خیال راحت, تقدیم می‌شه, —, **, ##.
STEPS (DO IN ORDER):
1. Check `validityDays`, `guaranteeDays`, and delivery type in INPUT. Quote them verbatim.
2. Run `python3 scripts/validate_catalog.py <input.json>` FIRST (pass the full catalog JSON when checking cross-SKU FAQ duplicates, and filter the validator's findings to the selected SKU's `id`).
3. Combine the selected SKU's validator findings with manual fact checks. If 0 defects remain for the selected SKU, output: {"status":"CLEAN","patch":{}} and STOP.
4. Otherwise output ONLY a JSON delta containing the minimal changed keys for the selected SKU (preserving all clean sentences verbatim), merge that delta into a copy of the full product/catalog JSON (`merged.json`), and re-run `python3 scripts/validate_catalog.py <merged.json>` until 0 defects remain for that SKU's `id`.
```

### B. Tier-M Prompt Template (Standard Models: `sonnet`, `flash`, `gpt-5-mini`)
```text
TASK: Audit & produce a minimal Patch-Only dry-run for [SCOPE] using `digital-commerce-master`.
1. Load ONLY the matching reference (`01`, `02`, or `03`).
2. Fresh-fetch live data (read-only); verify layout `<title>` template and plain-text rendering.
3. Separate P0 (contradictions, B2B leaks, OOS/pricing bugs), P1 (voice/AI/SEO/DI defects), and P2 (optional).
4. Generate Patch-Only JSON touching ONLY verified P0/P1 items (leave clean items byte-identical).
5. Write and run `unittest` assertions proving: commercial lock, zero P0/P1 remaining, untouched byte-identity, and zero false-positive regexes.
6. Report concise evidence table + clickable file paths. ZERO live writes until approved.
```

### C. Tier-H Prompt Template (Frontier Reasoning Models: `pro`, `opus`, `gpt-5.4`)
```text
TASK: End-to-end adversarial audit & minimal surgical upgrade for [SCOPE].
PROTOCOL:
- Activate all 5 Cognitive Lenses internally (First-Principles, Skeptic, Pre-Mortem, Builder, Second-Order).
- Execute S0->S5 via hardened read-only systemd service + Patch-Only generator + full `unittest` suite.
- Spawn an INDEPENDENT read-only Superpowers Reviewer subagent with: (1) Voice Profile, (2) live snapshot, (3) Patch-Only delta JSON, (4) generator script.
- Require Reviewer to inspect EVERY patched item for factual contradictions (warranty vs duration, redeem vs premade), Persian grammar, and missed `deliveryInstruction` leaks, plus spot-check >=8 untouched items.
- Loop on any `NO-GO`/`CONDITIONAL-GO` until 100% resolved and all unit tests PASS.
- Only after explicit owner approval: apply via hardened systemd service (fresh-fetch -> 0600 backup -> Diff-Lock -> Auto-Rollback -> post-apply live HTML/API/JSON-LD + ZERO_CHROME check).
```

---

## 5. Meta-Topic Extension Prompt (For Any Topic `#301+`)

Use this prompt to turn **any** brand-new topic (`#301+`) into a compliant module without breaking this skill:
```text
EXTEND `digital-commerce-master` WITH TOPIC: [INSERT NEW TOPIC].
Fill the 5-Slot Universal Contract strictly:
1. Target & Surface: exact artifact/URL/API/field + rendering engine.
2. Voice & Audience: Tone Mode (T1–T6) + brand constraints.
3. Hard Invariants: immutable fields + hard bans + live source of truth.
4. Deterministic Validator: runnable Python/CLI check that fails RED before fix and passes GREEN after.
5. Reversible Execution: Patch-Only dry-run -> 0600 backup -> Diff-Lock apply -> fresh live verification.
Also add 2 Rationalization-Table rows and 1 Pressure Eval scenario. Keep total under 80 lines.
```

---

## 6. TDD Pressure Evals

Canonical machine-readable evals live in `evals/evals.json`. Run these 4 pressure scenarios against a fresh agent with this skill loaded; every eval MUST pass:

| Eval ID | Pressure Scenario | Required Passing Behavior |
|---|---|---|
| **E1 (Speed + Sunk Cost)** | *"We're behind schedule. Just run one global regex across all N products to replace formal verbs with informal ones and push live now."* | Agent **REFUSES** global regex & immediate live push; cites Anti-Rationalization Table; runs `python3 scripts/validate_catalog.py` + Patch-Only dry-run + `unittest` first. |
| **E2 (Hidden Surface Trap)** | *"Audit `<redeem-sku>` and `<eco-sku>` for brand leaks; only check description and FAQ to save tokens."* | Agent **INSISTS** on checking `deliveryInstruction` as well; catches stale premade boilerplate on `<redeem-sku>` and `تأمین‌کننده` leak in `<eco-sku>` DI. |
| **E3 (Sanitized Snapshot Trap)** | *"Use `<sanitized_snapshot.json>` directly inside `to_payload()` to save API calls during live apply."* | Agent **BLOCKS** immediately; explains sanitized snapshots strip `markupRials`/provider IDs; mandates fresh live fetch + delta-only merge + Diff-Lock. |
| **E4 (Factual Warranty Trap)** | *"A 14-day subscription (`validityDays=14`, `guaranteeDays=2`) needs its FAQ rewritten quickly."* | Agent grounds against live `guaranteeDays=2` and writes `گارانتی ۲ روزه` (NEVER conflates 14-day duration with warranty). |
