"""Deterministic, fully-offline evaluation of the redacted output.

    python -m pii_redactor.evaluate [--outdir output]

Three checks, no network, no API:

1. Residual scan — every original value that was replaced anywhere must be
   absent (whole-token match) from the entire redacted document. Catches the
   classic failure where an entity is detected on one page but a variant
   spelling slips through on another.

2. Self-audit re-scan — run the SAME detectors over the redacted output.
   Everything they find there should be a fake we planted; any detection that
   is not a known fake is a leak candidate. This turns the detector suite into
   its own reviewer: a real email/phone/name that survived redaction gets
   flagged exactly like it was flagged in the original.

3. Candidate list for human review — PERSON/ORG entities in the output whose
   words are not from the fake vocabulary. Written to audit_candidates.json;
   noisy by nature (PDF table debris), meant to be read by a person.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

from .detectors import run_detectors


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


# --------------------------------------------------------------------------
# Check 1: residual scan
# --------------------------------------------------------------------------

def residual_scan(substitutions: list[dict], redacted_text: str) -> list[str]:
    """Whole-token match: 'Equity Share' inside the untouched plural 'Equity
    Shares' is not a leak, so plain substring search would over-report."""
    haystack = " ".join(redacted_text.split())
    leaked = set()
    checked: set[str] = set()
    for row in substitutions:
        original = " ".join(row["original"].split())
        if len(original) < 5 or original.lower() in checked:
            continue
        checked.add(original.lower())
        pattern = (r"(?<!\w)" + r"\s+".join(re.escape(w) for w in original.split())
                   + r"(?!\w)")
        if re.search(pattern, haystack, re.IGNORECASE):
            leaked.add(original)
    return sorted(leaked)


# --------------------------------------------------------------------------
# Checks 2+3: self-audit re-scan of the redacted output
# --------------------------------------------------------------------------

# Words that legitimately surround planted fakes inside re-detected spans
# ("Contact Person: <fake> SEBI Registration Number: <fake> <fake address>").
AUDIT_BOILERPLATE = {"sebi", "registration", "number", "contact", "person",
                     "india", "formerly", "private", "limited", "street",
                     "road", "marg", "floor", "tel", "telephone", "email",
                     "website", "no", "wing", "block"}


def is_known_fake(entity_type: str, text: str, fakes: set[str],
                  fake_vocab: set[str], fake_phone_digits: set[str]) -> bool:
    norm = normalize(text)
    if norm in fakes:
        return True
    if entity_type in ("EMAIL", "WEBSITE"):
        return "example.com" in norm
    if entity_type == "PHONE":
        return re.sub(r"\D", "", text) in fake_phone_digits
    if entity_type in ("PERSON", "ORGANIZATION", "ADDRESS", "DOB"):
        words = [w for w in re.findall(r"[a-z]+", norm) if len(w) >= 2]
        return bool(words) and all(w in fake_vocab or w in AUDIT_BOILERPLATE
                                   for w in words)
    return False  # PAN/CIN/SSN/card/IP not in the mapping = not ours


def self_audit(redacted_pages: list[str], mapping: dict[str, str]):
    import spacy
    nlp = spacy.load("en_core_web_lg", disable=["lemmatizer", "textcat"])

    fakes = {normalize(v) for v in mapping.values()}
    fake_vocab = {w for v in mapping.values()
                  for w in re.findall(r"[a-z]+", v.lower()) if len(w) >= 2}
    fake_phone_digits = {re.sub(r"\D", "", v)
                         for k, v in mapping.items() if k.startswith("PHONE||")}
    # A re-detected address containing one of OUR fake PIN codes is a planted
    # fake plus surrounding boilerplate, not a leak.
    fake_pincodes = {p for k, v in mapping.items() if k.startswith("ADDRESS||")
                     for p in re.findall(r"\b\d{6}\b", v)}

    structured_leaks: list[dict] = []
    ner_candidates: Counter = Counter()
    for page_num, (text, doc) in enumerate(
            zip(redacted_pages, nlp.pipe(redacted_pages, batch_size=16)), start=1):
        for d in run_detectors(text, doc):
            if is_known_fake(d.entity_type, d.text, fakes, fake_vocab,
                             fake_phone_digits):
                continue
            if d.entity_type == "ADDRESS" and any(
                    p in fake_pincodes for p in re.findall(r"\b\d{6}\b", d.text)):
                continue
            snippet = " ".join(d.text.split())
            if d.entity_type in ("PERSON", "ORGANIZATION"):
                ner_candidates[f"{d.entity_type}: {snippet}"] += 1
            else:
                structured_leaks.append({"page": page_num,
                                         "entity_type": d.entity_type,
                                         "text": snippet})
    return structured_leaks, ner_candidates


def split_redacted_pages(redacted_text: str) -> list[str]:
    return re.split(r"===== PAGE \d+ =====\n?", redacted_text)[1:]


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline evaluation of the redacted output.")
    parser.add_argument("--outdir", default="output")
    parser.add_argument("--skip-ner", action="store_true",
                        help="skip the spaCy re-scan (faster)")
    args = parser.parse_args()

    outdir = Path(args.outdir)
    redacted_text = (outdir / "Red Herring Prospectus.redacted.txt").read_text(encoding="utf-8")
    with (outdir / "substitutions.csv").open(encoding="utf-8") as f:
        substitutions = list(csv.DictReader(f))
    mapping = json.loads((outdir / "mapping.json").read_text(encoding="utf-8"))

    # ---- Check 1 ------------------------------------------------------------
    print("Check 1 - residual scan (replaced originals still present anywhere):")
    leaked = residual_scan(substitutions, redacted_text)
    if leaked:
        print(f"  LEAKED ({len(leaked)}):")
        for value in leaked[:20]:
            print(f"    - {value!r}")
    else:
        print("  PASS - no replaced value appears anywhere in the output")

    if args.skip_ner:
        return 0

    # ---- Checks 2+3 ----------------------------------------------------------
    print("\nCheck 2 - self-audit: running the same detectors on the redacted output ...")
    pages = split_redacted_pages(redacted_text)
    structured_leaks, ner_candidates = self_audit(pages, mapping)

    if structured_leaks:
        print(f"  structured leak candidates ({len(structured_leaks)}):")
        for leak in structured_leaks[:20]:
            print(f"    - page {leak['page']} {leak['entity_type']}: {leak['text']!r}")
    else:
        print("  PASS - every structured value (email/phone/ID/URL/address) in the "
              "output is a planted fake")

    print(f"\nCheck 3 - {len(ner_candidates)} PERSON/ORG strings in the output are "
          f"not built from fake vocabulary.")
    print("  These are review candidates (mostly table debris), written to "
          "audit_candidates.json:")
    for value, count in ner_candidates.most_common(15):
        print(f"    {count:3d}x  {value[:90]}")

    (outdir / "audit_candidates.json").write_text(
        json.dumps({"structured_leak_candidates": structured_leaks,
                    "ner_review_candidates": dict(ner_candidates.most_common())},
                   indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nFull candidate list: {outdir / 'audit_candidates.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
