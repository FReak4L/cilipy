# Reference 02 — Discovery, Pricing Governance, Multi-Supplier Ops, Dry-Run, TDD & Safe Live Apply

> Load this module when auditing catalogs, researching markets/competitors, setting or auditing prices/markups, managing multi-supplier failover/stock, or building dry-run / testing / live-apply automation.

## Table of Contents
1. [Discovery & Live Grounding Protocol](#1-discovery--live-grounding-protocol)
2. [Pricing & Margin Governance (`pricing-strategy`)](#2-pricing--margin-governance)
3. [Multi-Supplier Operations & Failover Resilience](#3-multi-supplier-operations--failover-resilience)
4. [Patch-Only Dry-Run & Diff-Lock Architecture](#4-patch-only-dry-run--diff-lock-architecture)
5. [TDD, Verification Gates & Hardened `systemd` Execution](#5-tdd-verification-gates--hardened-systemd-execution)
6. [Incident Rollback & Zero-Leak Security Rules](#6-incident-rollback--zero-leak-security-rules)

---

## 1. Discovery & Live Grounding Protocol

Derived from `ecc:competitive-platform-analysis`, `superpowers:systematic-debugging`, and `grounded-answers`:

1. **Multi-Surface Discovery (Before Writing Anything):**
   - **Live Admin State:** Fresh-fetch every active product via authenticated Admin API / RSC Flight parser (never rely on stale CSVs or cached snapshots for writes).
   - **Live Public Storefront:** Inspect `/`, `/products`, `/product/<slug>`, `/robots.txt`, `/sitemap.xml`, `/llms.txt`, and public catalog API JSON.
   - **Live Local SERP:** Run targeted competitor/keyword searches (e.g., `search-v3` `batch_search` with `strict_ast=false, allow_relax=true`) to capture real buyer vocabulary (Persian transliterations + English brand names + high-intent modifiers like `خرید اکانت`, `اشتراک`, `تحویل فوری`, `شخصی`, `اقتصادی`).
2. **Real Schema Verification:** Never guess CMS field names. Confirm real keys on live payload before scripting:
   - Visibility & SEO index control (`hidden` -> controls `robots=noindex` & `/sitemap.xml` inclusion)
   - Homepage slot (`featured`), gallery (`images`), JSON-LD properties (`specs`, `faq`), checkout (`deliveryInstruction`, `requiredInputs`), supply (`offers`, `activeOfferId`, `fallbackEnabled`, `availableStock`, `pricingUnavailableReason`), pricing (`priceRials`, `markupPercent`, `markupRials`).
3. **Cross-Field Consistency Matrix:** Verify that `name`, `metaTitle`, `metaDescription`, `tagline`, `description`, `specs`, `faq`, `deliveryInstruction`, `validityDays`, and `guaranteeDays` tell **one unified factual story**.

---

## 2. Pricing & Margin Governance

Derived from `antigravity-awesome-skills/pricing-strategy` + late-2026 dynamic digital-subscription pricing standards:

### The 3 Pricing Decisions
1. **Packaging (Good / Better / Best):**
   - **Good (Eco / Budget):** Lower cost, transparent short/no warranty (`0–7d`), premade/shared tradeoffs explicitly stated.
   - **Better (Anchor — Primary Conversion Tier):** Full-period warranty (`30–365d`), personal/private access, automatic instant delivery.
   - **Best (Power / Pro / Multi-Slot):** Higher quotas, team/admin slots, priority support.
2. **Value Metric:** Scale price with what buyers actually value (duration `1m/3m/12m`, credit tier `131K/300K/1M`, quota multiplier `5x/20x`, storage `2TB/5TB`, seat count).
3. **Price Floor & Margin Policy:**
   - `Customer Perceived Value > Store Price > Next Best Alternative > Cost Floor (buy price + FX buffer + gateway fee + warranty replacement reserve)`.
   - Enforce category-level markup bands explicitly (e.g., high-competition commodity/account category at lower markup such as `15%`, standard digital subscriptions at target margin band such as `50–60%`, eco/promo exceptions explicitly documented & owner-approved).

### Pricing Safety Invariants (Zero Accidental Drift)
- **Commercial Lock:** Content/SEO/Brand patches MUST NEVER touch `priceRials`, `markupPercent`, `markupRials`, `salePriceRials`, `saleStartsAt`, `saleEndsAt`, `offers`, `validityDays`, or `guaranteeDays`.
- **Sanitized-Snapshot Trap (CRITICAL):** Audit snapshots strip sensitive fields (`markupRials`, `marginRials`, `providerProductId`) to prevent leaks. **NEVER** serialize a sanitized snapshot back into a live `saveProduct()` payload—doing so zeroes out `markupRials` or breaks offer bindings! Always fresh-fetch the live raw object from Admin and merge **only** allowlisted delta keys.
- **Zero Cost Leakage:** Never print or commit supplier buy prices, `marginRials`, `markupRials`, or provider SKU IDs in public reports, Telegram replies, Git repos, or memory notes.

---

## 3. Multi-Supplier Operations & Failover Resilience

1. **Redundant Supply & Automatic Failover:**
   - Attach multiple vetted supplier offers per high-demand SKU whenever available (`priority: 1, 2, ...`).
   - Enforce `fallbackEnabled = True` on every SKU with `>= 2` active offers so fulfillment automatically routes to Backup Offer #2 if Primary Offer #1 spikes or empties.
2. **Display Stock vs Fulfillment Failover Trap:**
   - Many storefronts display `availableStock` strictly from **Priority 1 (`activeOfferId`)**, even when `fallbackEnabled = True`!
   - **Diagnostic Rule:** If `availableStock == 0` while a backup offer is in stock, promote the in-stock backup offer to Priority 1 (e.g., `moveOffer(prodId, offerId, "up")`) and verify live `Product` JSON-LD flips `OutOfStock -> InStock` with `hasPrice=True`.
   - Note: `availableStock == None` paired with an active offer and valid `priceRials` indicates **on-demand / unlimited stock** (NOT out of stock!).
3. **Out-of-Stock & Delisted Triage:**
   - **Primary offer permanently delisted (`pricingUnavailableReason = primary_offer_missing`) and no backup:** Set `hidden = True` immediately -> confirm live `<meta name="robots" content="noindex">` and removal from `/sitemap.xml`.
   - **Live visible SKU temporarily OOS (`stock == 0`):** Flag to owner—especially if `featured == True` on homepage (showing OOS items in hero/featured slots burns ad spend and SXO trust!).

---

## 4. Patch-Only Dry-Run & Diff-Lock Architecture

Never mutate a live catalog directly from a chat turn or an ad-hoc script. Follow this exact 4-layer safety contract:

```json
{
  "version": "v2.2.1-minimal-text-branding",
  "readOnlyDryRun": true,
  "patches": {
    "<redeem-sku-id>": {"deliveryInstruction": "..."},
    "<short-title-sku-id>": {"metaTitle": "..."}
  }
}
```

```python
# Layer 2: Strict Pre-Write Lock (tested BEFORE live apply)
def build_locked_payload(pid: int, before: dict, delta: dict) -> dict:
    assert delta and set(delta.keys()) <= ALLOWED_DELTA_KEYS
    assert not find_unresolved_refs(before), "Unresolved RSC $ref!"
    if "slug" in delta:
        assert before.get("hidden") is True, "Live slug mutation FORBIDDEN!"
    payload = to_payload(before)  # preserves live markupRials, offers, pricing!
    for k, v in delta.items():
        payload[k] = v
    return payload
```

```python
# Layer 3: Post-Save Diff-Lock + Concurrent-Safe Auto-Rollback
SERVER_MANAGED_KEYS = {"updatedAt", "modifiedAt", "version", "etag"}
COMMERCIAL_KEYS = {"priceRials", "markupPercent", "markupRials", "salePriceRials", "offers"}
after = load_live_product(pid)
changed_all, _, offers_changed = diff_admin_products(before, after)
unexpected = [k for k in changed_all if k not in delta and k not in SERVER_MANAGED_KEYS]
mismatched = [k for k, v in delta.items() if not field_matches(after.get(k), v, k)]
# Content patches lock `offers_changed == False`; dedicated supplier-ops gates allow ONLY the requested offer promotion.
offer_violation = offers_changed and (not ALLOW_SUPPLIER_OFFER_OP)
if unexpected or mismatched or offer_violation or find_unresolved_refs(after):
    # Concurrent-update guard: NEVER overwrite a commercial field modified by another admin after `before` was read!
    concurrent_commercial = [k for k in COMMERCIAL_KEYS if k in changed_all and k not in delta]
    if concurrent_commercial or (offers_changed and ALLOW_SUPPLIER_OFFER_OP):
        raise RuntimeError(f"SKU #{pid} ABORTED without rollback (concurrent commercial edit detected: {concurrent_commercial})")
    # Safe conditional rollback: restore ONLY the delta keys we touched onto the fresh `after` object
    rb_payload = to_payload(after)
    for k in delta:
        rb_payload[k] = before.get(k)
    save_live_product(pid, rb_payload)
    raise RuntimeError(f"SKU #{pid} delta rolled back cleanly: unexpected={unexpected}")
```

---

## 5. TDD, Verification Gates & Hardened `systemd` Execution

Derived from `superpowers:test-driven-development`, `superpowers:verification-before-completion`, and `ecc:loop-design-check`:

1. **Test-First Gates (`python3 -m unittest discover -v`):**
   - Test every audit regex against real false positives (e.g., `برین اف ام` must NOT trip `-ین` slang; `هستند/دارند/ندارند` must NOT trip whiplash; `بدون گارانتی کامل` must NOT trip warranty contradiction).
   - Test `build_locked_payload()` rejects commercial key edits, visible slug edits, and unresolved `$1a` flight tokens.
   - Test `verify_post_save()` catches 1-field drift (`markupRials` change or `offers[0].priority` change).
   - Test idempotency (`is_already_applied()`) so interrupted batch runs can resume safely without double-writing.
   - Test byte-identity of all untouched SKUs (`(N - patched)/N` unchanged).
2. **Hardened `systemd` Oneshot Isolation:**
   - Run every live read audit and every live apply inside a dedicated `systemd` oneshot unit:
     - `Type=oneshot`, `TimeoutStartSec=180..300`, `MemoryMax=768M`, `StandardOutput=journal`.
     - Strip all proxy env vars (`ALL_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY`) for direct origin stability.
     - Always retry transient `429/502/503/504` up to `3x` with fresh action token reload + `0.3–0.5s` pacing.
     - Always run `close --all` in `finally:` and verify `pgrep -af '[c]hrome|[c]hromium'` returns **ZERO_CHROME**.
3. **Post-Apply Live Storefront Verification (Mandatory):**
   - For every visible patched SKU, fetch live public API + live HTML (`Cache-Control: no-cache`) and assert: `HTTP 200`, `apiMatch=True`, `htmlOk=True`, `Product` JSON-LD present, zero B2B strings leaked, and `/sitemap.xml` count unchanged.

---

## 6. Incident Rollback & Zero-Leak Security Rules

- **Incremental Pre-Edit Backup:** Write raw live `before` object to `/var/lib/<service>/backups/pre_<run>_<ts>.json` with `chmod 0600` atomically (`tmp -> os.replace`) **before** saving each SKU.
- **Stop-on-3-Failures Rule (`superpowers:systematic-debugging`):** If 3+ fixes fail or drift repeats across SKUs, STOP immediately—do not attempt Fix #4 without inspecting root architecture (RSC parser, server action schema, or session expiry).
- **Zero Secrets:** Never write `.env`, cookies, OAuth tokens, proxy credentials, VPS IPs, or buy costs to logs, reports, outbox files, Git commits, or cross-session memory.
