# Reference 01 — Copywriting, Text Branding, 6 Tone Modes, De-AI & H2-2026 SEO/AIO/GEO/SXO

> Load this module when writing, editing, humanizing, brand-voicing, or optimizing product pages, categories, articles, FAQs, microcopy, or search metadata.

## Table of Contents
1. [4-Pillar Brand Voice Blueprint (`ecc:brand-voice`)](#1-4-pillar-brand-voice-blueprint)
2. [6-Tone Matrix & Register-Lock Grammar](#2-6-tone-matrix--register-lock-grammar)
3. [Copywriting & Microcopy Architecture (5-Second Test)](#3-copywriting--microcopy-architecture)
4. [De-AI & Forensic Humanization (6-Category Scanner)](#4-de-ai--forensic-humanization)
5. [H2-2026 SEO + AIO + GEO + SXO (Nov–Dec 2026 Standard)](#5-h2-2026-seo--aio--geo--sxo-novdec-2026-standard)
6. [Persian RTL / BiDi & Plain-Text Rendering Rules](#6-persian-rtl--bidi--plain-text-rendering-rules)

---

## 1. 4-Pillar Brand Voice Blueprint

Derived from `ecc:brand-voice`, `ecc:marketing-agent`, `voltagent:landing-page-copywriter`, and `content-humanizer` (Mode 3):

1. **First-Party Brand Ownership:** Speak as an independent, accountable store (`<برند>`), never as an anonymous middleman or dropshipper.
   - **Hard Ban in ALL buyer copy (including `deliveryInstruction`):** `تأمین‌کننده`, `بسته به تأمین‌کننده لحظه‌ای`, `مطابق سیاست تأمین‌کننده`, `فروشنده`.
   - **Replacement pattern:** `بسته به سری تحویل <برند>`, `مطابق شرایط گارانتی <برند>`, `پشتیبانی <برند>`.
   - **Exception:** Actual buyer redemption URLs (e.g., third-party activation portals) stay strictly inside post-purchase `deliveryInstruction`, NEVER in public SEO/marketing copy.
2. **Direct Peer-to-Peer Stance:** Address the buyer directly (`شما` / polite `-ید`), never stiff corporate third-person (`خریدار محترم`, `کاربران گرامی`) and never sloppy street slang (`می‌گیرین`, `نکنین`, `بزنین`, `ندین`).
3. **Specifics, Receipts & Honest Caveats Beat Adjectives:** Every claim must cite a verifiable mechanism, number, or boundary (duration, warranty days, credit quota, device limit, honest exclusions like `بدون Codex`). Delete any adjective that survives removal without losing factual meaning.
4. **Organic Brand Anchors (Zero Cloned Suffixes):** Replace generic `در سایت` / `پشتیبانی تلگرام` / `در پنل` with `در <برند>` / `پشتیبانی <برند>` / `پنل <برند>` where natural. **Never** tack an identical boilerplate sentence onto `>=3` SKUs.

---

## 2. 6-Tone Matrix & Register-Lock Grammar

| Code | Tone Mode | Best Surface | Verb Ending / Register | Forbidden Patterns |
|---|---|---|---|---|
| **T1** | **Gen-Z Polite Direct** | Category intros, hero taglines, consumer SKUs | Conversational polite `-ید` (`می‌گیرید`, `می‌تونید`, `داره`, `می‌شه`) | `-ین` slang, `وارد شود`, `می‌باشد`, `فوق‌العاده` |
| **T2** | **Modern Plain** | FAQs, specs, warranty terms, formal guides | Clean standard Persian (`می‌توانید`, `است`, `دارد`, `هستند`) | Mixing `می‌شه`/`داره` into the same paragraph |
| **T3** | **Dev / Technical** | IDEs, LLM APIs, cloud/AI power plans | Terse, spec-first, quota/model numbers upfront | Lifestyle fluff, vague "unlock productivity" |
| **T4** | **Economy Transparent** | Budget/eco/short-warranty SKUs | Blunt clarity on price-vs-warranty tradeoff | Hiding short/no warranty, `با خیال راحت` |
| **T5** | **Post-Purchase Operational** | `deliveryInstruction`, onboarding steps | Direct active imperatives (`وارد کنید`, `بپذیرید`, `تغییر ندهید`) | Bureaucratic passive (`وارد شود`, `پیام داده شود`, `تغییر داده نشود`), contradictions with public copy |
| **T6** | **Incident / Support** | Outage notices, warranty replacement, OOS | Fact -> status -> concrete next action | Defensiveness, blaming suppliers, fake ETAs |

### Register-Lock Invariant (Zero Whiplash)
- Within **any single paragraph**, never mix informal spoken verbs (`می‌شه`, `داره`, `می‌تونید`, `براتون`, `خودتون`) with formal bookish verbs (`می‌شود`, `دارد`, `است`, `می‌توانید`, `خودتان`).
- Always use **Persian-safe word boundaries** (including Persian/ASCII quotes `«»"'`) when building automated detectors so formal words (`هستند`, `دارند`, `ندارند`, `می‌شناسید`, `محتواست`) are never falsely flagged as informal (`هستن`, `دارن`, `ندارن`, `می‌شن`, `است`):
  ```python
  INF_RE = re.compile(r"(?:^|[\s،؛.(«\"'])(می‌شه|می‌شن|داره|دارن|نداره|ندارن|هستن|می‌تونید|می‌خواید|نمی‌شه|براتون|خودتون|توی)(?=$|[\s،؛.)!؟:»\"'])")
  FRM_RE = re.compile(r"(?:^|[\s،؛.(«\"'])(می‌شود|می‌شوند|می‌توانید|می‌تواند|می‌توانند|می‌گردد|نمی‌شود|ندارد|ندارند|دارد|دارند|است|هستند|خودتان)(?=$|[\s،؛.)!؟:»\"'])")
  ```

---

## 3. Copywriting & Microcopy Architecture

From `voltagent:landing-page-copywriter`, `ecc:marketing-agent`, and `terminalskills/copywriting`:
- **5-Second Test:** First 2 lines of `description` + `tagline` must answer: (1) What exact product/tier is this? (2) How is it delivered (premade / invite slot / redeem code / personal upgrade)? (3) What is the duration & exact warranty?
- **Field Roles (Zero Redundancy):**
  - `tagline` (`<= 110c`): Single sharp positioning line (who + core mechanism + key differentiator).
  - `description` (`>= 240c` plain text): Hook + exact specs/quotas + honest limitations/rules + warranty/support clarity.
  - `highlights` (`3–5` items, `<= 120c` each): Scannable concrete benefits — never copy-pasted sentences from `description`.
  - `specs` (`>= 4` rows): Feeds `Product.additionalProperty` JSON-LD (`تحویل`, `مدت اعتبار`, `گارانتی`, `نوع فعال‌سازی`, `محدودیت`).
  - `faq` (`>= 4` unique Q/A): Directly answers real buyer objections (delivery, email/password rules, warranty, plan comparison). **Zero cross-SKU exact duplicate answers.**
  - `deliveryInstruction`: Step-by-step post-purchase execution. Must match `description` & `faq` **100%** on delivery type, credentials rules, and warranty days.

---

## 4. De-AI & Forensic Humanization

From `avoid-ai-writing` + `alirezarezvani/content-humanizer`:

### Hard-Banned AI Fingerprints & Risky Claims
| Category | Banned Tokens / Patterns | Fix Strategy |
|---|---|---|
| **Persian AI Clichés** | `خیلی روراست/شفاف/رک بگیم`, `اگه دنبال یه ... دقیقاً همون چیزیه`, `بدون معطلی`, `بی‌دردسر`, `در دنیای امروز` | Delete opener; start directly with the product mechanism/number. |
| **Hollow Marketing Fluff** | `فوق‌العاده`, `بی‌نظیر`, `بهترین انتخاب`, `با خیال راحت`, `با خیال آسوده`, `به‌طور کامل`, `تجربه‌ای متفاوت`, `تقدیم می‌شه` | Replace with concrete fact (`بدون محدودیت زمانی`, `گارانتی ۳۰ روزه <برند>`). |
| **Bureaucratic Passive** | `وارد شود`, `پیام داده شود`, `اطلاع داده شود`, `توصیه می‌شود`, `ثبت‌نام شود`, `پذیرفته شود`, `پر شود`, `تغییر داده نشود` | Convert to active 2nd-person (`وارد کنید`, `پیام دهید`, `تغییر ندهید`). |
| **Structural AI Tells** | Em-dash (`—`), excessive semicolons (`؛ >= 4`), cloned 5-word openers across `>=3` SKUs, cloned brand suffixes, raw Markdown (`##`, `**`) | Use natural punctuation (`.` / `،` / `؛` sparingly) and product-specific wording. |
| **Risky / False Claims** | `اشتراک قانونی`, `\| رسمی`, `نسخه رسمی`, `اسلات رسمی`, `شماره مخفی`, `۱۰٪ مدت` | State exact delivery reality (`اکانت آماده`, `اسلات دعوت‌نامه‌ای`, exact warranty days). |
| **Orthography / Typos** | Arabic `ي`/`ك`/`ة`, broken half-space (`می شود`), stray ZWNJ adjacent to space (`\u200c `), doubled words (`معمولاً معمولاً`) | Normalize to standard Persian `ی`/`ک` and proper ZWNJ (`می‌شود`). |

---

## 5. H2-2026 SEO + AIO + GEO + SXO (Nov–Dec 2026 Standard)

Grounded in live **Nov–Dec 2026 Google Search Core updates**, **Google AI Overviews / AI Mode**, **IETF AIPREF**, and **`llms.txt`**:

1. **Google Nov 2026 Core Update & Preannounced Dec 2026 Core Update:**
   - Aggressive demotion of low-effort programmatic / template-cloned AI pages. Signals rewarded: **effort, originality, talent, accuracy**.
   - **Supersession-Decay Filtering (SDF):** Outdated or factually contradictory pages (e.g., wrong quota, stale year, wrong warranty) are silently dropped from AI Overviews grounding. Keep specs accurate; never fake timestamps without real updates.
2. **AIO (AI Overviews) & Query Fan-Out Optimization:**
   - AI Mode splits broad buyer queries into multiple sub-queries (e.g., *"خرید ChatGPT Plus"* -> *"تفاوت Plus و Go"*, *"آیا Codex دارد؟"*, *"تحویل چقدر طول می‌کشد؟"*).
   - Write **self-contained, bottom-line-up-front FAQ answers** (40–80 words, starting with `بله/خیر` or the exact number) so RAG fan-out can extract and cite them cleanly.
3. **GEO (`llms.txt` + IETF AIPREF + Entity Graph):**
   - Maintain clean `Product` (`offers`, `availability`, `price`, `additionalProperty`) and `FAQPage` JSON-LD entity graphs.
   - Maintain `/llms.txt` at site root with concise Markdown summaries and canonical links for non-Google AI search engines (ChatGPT, Claude, Perplexity).
   - Express crawler policies via standardized **IETF AIPREF** (`Content-Usage` in `robots.txt` / HTTP headers: `search`, `ai-use`, `train-ai`) alongside `Google-Extended`.
4. **SXO (Search Experience & Title/Meta Math):**
   - **Check layout `title.template` first!** If the frontend appends ` | <برند>` (`~13c`), keep `metaTitle` at **`38–52c`** (total live `<title>` = `51–65c`, matching `SKILL.md`) and NEVER duplicate the brand inside `metaTitle`.
   - `metaDescription`: **`120–155c`**, unique per SKU, includes Persian + English search terms (e.g., `اسپاتیفای Spotify`, `کلینگ Kling AI`, `جمینی Gemini`) + exact delivery & warranty.
   - **Slug Immutability:** Never change a live indexed `slug` (causes 404 + ranking loss unless 301-redirected). Only fix slugs on `hidden=True` never-indexed SKUs.
   - **Index Hygiene:** Permanently delisted/broken SKUs -> `hidden=True` -> verify `<meta name="robots" content="noindex">` and removal from `/sitemap.xml`.

---

## 6. Persian RTL / BiDi & Plain-Text Rendering Rules

- When frontend renders `description` / `intro` inside `<p class="... whitespace-pre-line">` (`prose=False`):
  - **NEVER** output Markdown (`##`, `**bold**`, `[link](url)`, backticks).
  - Use plain paragraphs separated by `\n\n` and Unicode `• ` bullets.
- **375px Mobile BiDi Guard:** Never chain `>= 3` comma-separated Latin terms (`ChatGPT Plus, Claude Pro, Gemini Pro`) without an intervening Persian word—RTL line-breaking scrambles punctuation and order on mobile screens.
