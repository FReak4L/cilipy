#!/usr/bin/env python3
"""Zero-dependency deterministic validator for `digital-commerce-master` (all tiers, mandatory for Tier-L).

Usage:
  python3 scripts/validate_catalog.py <catalog_or_product.json> [--third-party-domain example.com]

Checks every product (including buyer-facing `deliveryInstruction`) for:
  - P0: B2B/middleman leaks (`تأمین‌کننده`, `فروشنده`, optional public third-party domain),
        risky claims (`اسلات/نسخه/اشتراک رسمی`, `شماره مخفی`, `اشتراک قانونی`), raw Markdown, 3+ Latin BiDi chains.
  - P1: `-ین` street slang, bureaucratic passives, Persian-safe intra-paragraph register whiplash,
        AI clichés & hollow fluff (`با خیال راحت`, `تقدیم می‌شه`, `فوق‌العاده`, `—`),
        Arabic chars / broken half-spaces / stray ZWNJ adjacent to space, duplicate FAQ answers across catalog.
Exits 0 if 0 P0/P1 text defects found; exits 1 with compact JSON report otherwise.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

B2B_RE = re.compile(r"(تأمین‌کننده|تامین‌کننده|فروشنده)", re.I)
SLANG_IN_RE = re.compile(
    r"(?:^|[\s،؛.(«\"'])(می‌گیرین|می‌تونین|نکنین|بگیرین|بزنین|ببینین|ندین|دارین|هستین|کنین|بفرستین|نفرستین)(?=$|[\s،؛.)!؟:»\"'])"
)
BUREAUCRATIC_PASSIVE_RE = re.compile(
    r"(وارد\s+شود|پیام\s+داده\s+شود|اطلاع\s+داده\s+شود|توصیه\s+می‌شود|ثبت‌نام\s+شود|پذیرفته\s+شود|پر\s+شود|تغییر\s+داده\s+نشود|استفاده\s+شود)"
)
INF_RE = re.compile(
    r"(?:^|[\s،؛.(«\"'])(می‌شه|می‌شن|داره|دارن|نداره|ندارن|هستن|می‌تونید|می‌خواید|نمی‌شه|براتون|خودتون|توی)(?=$|[\s،؛.)!؟:»\"'])"
)
FRM_RE = re.compile(
    r"(?:^|[\s،؛.(«\"'])(می‌شود|می‌شوند|می‌توانید|می‌تواند|می‌توانند|می‌گردد|نمی‌شود|ندارد|ندارند|دارد|دارند|است|هستند|خودتان)(?=$|[\s،؛.)!؟:»\"'])"
)
AI_CLICHE_FLUFF_RE = re.compile(
    r"(خیلی\s+(?:روراست|شفاف|رک)\s+بگیم|شفاف\s+بگیم|اگه\s+دنبال\s+(?:یه|یک)|دقیقاً\s+همون|بدون\s+معطلی|بی‌دردسر|—|"
    r"فوق‌العاده|بی‌نظیر|تجربه‌ای\s+متفاوت|در\s+دنیای\s+امروز|بهترین\s+انتخاب|با\s+خیال\s+راحت|با\s+خیال\s+آسوده|به‌طور\s+کامل|تقدیم\s+می‌ش[هند])"
)
RISKY_CLAIM_RE = re.compile(
    r"(شماره\s+مخفی|\|\s*رسمی\b|نسخه\s+رسمی|اسلات\s+رسمی|اشتراک\s+رسمی|اشتراک\s+قانونی|۱۰٪\s*مدت|10%\s*مدت|معمولاً\s+معمولاً|مستقیمی|اکانت\s+اکانت)",
    re.I,
)
ARABIC_OR_ZWNJ_RE = re.compile(
    r"([يكة]|\u200c\s|\s\u200c|(?:^|\s)(?:می|نمی)\s+(?:شود|شوند|شه|شن|کند|کنند|کنید|کنه|توانید|تونید|گیرد|گیرید|دهد|دهید))"
)
MARKDOWN_RE = re.compile(r"(^|\n)#{1,6}\s|\*\*[^*\n]+\*\*|```|`[^`\n]+`|\[[^\]\n]+\]\(https?://[^)\s]+\)")
BIDI_RE = re.compile(
    r"[A-Za-z][A-Za-z0-9.+_-]*(?:\s+[A-Za-z0-9.+_-]+)*(?:\s*[،,]\s*[A-Za-z][A-Za-z0-9.+_-]*(?:\s+[A-Za-z0-9.+_-]+)*){2,}"
)


def has_whiplash(text: str) -> bool:
    for para in (x.strip() for x in text.split("\n\n") if x.strip()):
        if INF_RE.search(para) and FRM_RE.search(para):
            return True
    return False


def validate_products(prods: list[dict[str, Any]], third_party_domain: str = "") -> dict[str, Any]:
    faq_counts = Counter(
        (fq.get("answer") or "").strip()
        for p in prods
        for fq in (p.get("faq") or [])
        if (fq.get("answer") or "").strip()
    )
    findings: list[dict[str, Any]] = []
    for p in prods:
        pid = p.get("id", "unknown")
        desc = (p.get("description") or "").strip()
        tl = (p.get("tagline") or "").strip()
        di = (p.get("deliveryInstruction") or "").strip()
        faqs = p.get("faq") or []
        pub = "\n\n".join(
            [
                p.get("metaTitle") or "",
                p.get("metaDescription") or "",
                tl,
                desc,
                "\n".join(p.get("highlights") or []),
                "\n".join(f"{s.get('label','')} {' '.join(s.get('values') or [])}" for s in (p.get("specs") or [])),
                "\n\n".join(f"{f.get('question','')}\n{f.get('answer','')}" for f in faqs),
            ]
        )
        errs: list[str] = []
        if B2B_RE.search(pub):
            errs.append(f"P0:B2B_PUBLIC({sorted(set(B2B_RE.findall(pub)))})")
        if B2B_RE.search(di):
            errs.append(f"P0:B2B_DI({sorted(set(B2B_RE.findall(di)))})")
        if third_party_domain and third_party_domain.lower() in pub.lower():
            errs.append(f"P0:PUBLIC_DOMAIN_LEAK({third_party_domain})")
        if RISKY_CLAIM_RE.search(pub + "\n" + di):
            errs.append(f"P0:RISKY_CLAIM({sorted(set(RISKY_CLAIM_RE.findall(pub + chr(10) + di)))})")
        if MARKDOWN_RE.search(desc + "\n" + tl):
            errs.append("P0:RAW_MARKDOWN")
        if BIDI_RE.search(desc + "\n" + tl):
            errs.append("P0:BIDI_CHAIN")
        if SLANG_IN_RE.search(pub) or SLANG_IN_RE.search(di):
            errs.append(f"P1:SLANG_IN({sorted(set(SLANG_IN_RE.findall(pub + chr(10) + di)))})")
        if BUREAUCRATIC_PASSIVE_RE.search(pub) or BUREAUCRATIC_PASSIVE_RE.search(di):
            errs.append(f"P1:BUREAUCRATIC_PASSIVE({sorted(set(BUREAUCRATIC_PASSIVE_RE.findall(pub + chr(10) + di)))})")
        if AI_CLICHE_FLUFF_RE.search(pub) or AI_CLICHE_FLUFF_RE.search(di):
            errs.append(f"P1:AI_CLICHE_FLUFF({sorted(set(AI_CLICHE_FLUFF_RE.findall(pub + chr(10) + di)))[:4]})")
        if ARABIC_OR_ZWNJ_RE.search(pub + "\n" + di):
            errs.append("P1:ARABIC_OR_ZWNJ")
        if has_whiplash(desc) or has_whiplash(di) or any(has_whiplash(f.get("answer") or "") for f in faqs):
            errs.append("P1:REGISTER_WHIPLASH")
        dup_idx = [i for i, f in enumerate(faqs) if faq_counts[(f.get("answer") or "").strip()] >= 2]
        if dup_idx:
            errs.append(f"P1:DUPLICATE_FAQ({dup_idx})")
        if errs:
            findings.append({"id": pid, "slug": p.get("slug", ""), "errors": errs})
    return {"checked": len(prods), "failingSkus": len(findings), "findings": findings}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("input_json", help="Path to single product JSON or {'products': [...]} catalog JSON")
    ap.add_argument("--third-party-domain", default="", help="Optional third-party redeem domain forbidden in public copy")
    args = ap.parse_args()

    raw = json.loads(Path(args.input_json).read_text(encoding="utf-8"))
    prods = raw["products"] if isinstance(raw, dict) and "products" in raw else (raw if isinstance(raw, list) else [raw])
    report = validate_products(prods, third_party_domain=args.third_party_domain)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["failingSkus"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
