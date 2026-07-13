"""Redaction pipeline entry point.

    python -m pii_redactor.redact [PDF] [--outdir output]

Two passes over the document:

Pass 1 (detect): structured detectors + spaCy NER on every page. All detected
person/company names go into a registry. Names spaCy tagged ORG but whose
tokens are known person-name tokens get reclassified to PERSON (spaCy mixes
these up in tables and headers).

Pass 2 (sweep + replace): every registered name is swept across ALL pages
(case-insensitive, whitespace-flexible), so an entity detected once is
redacted everywhere — including ALL-CAPS headers and table rows the NER model
misses. Bare surname mentions and company acronyms ("KSH" for "KSH
International ...") are swept too, mapped consistently with their parent
entity. Then every span is replaced with its fake value.
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import fitz  # PyMuPDF
import spacy

from .detectors import (Detection, EMAIL_RE, GEO_LANG_TERMS, PERSON_DROP_TOKENS,
                        normalize_entity, run_detectors)
from .mapper import HONORIFICS, PiiMapper

PAGE_MARKER = "===== PAGE {n} ====="

# Corporate-form words: a name containing these is an organization no matter
# how person-like its other tokens look.
CORP_TOKENS = {"trust", "llp", "limited", "ltd", "private", "pvt", "bank",
               "securities", "capital", "ventures", "industries", "technologies"}
# Acronyms that are market/legal vocabulary, not company identifiers.
COMMON_ACRONYMS = {"IPO", "GST", "RBI", "SEBI", "BSE", "NSE", "ASBA", "UPI",
                   "SCSB", "LLP", "PLC", "CIN", "PAN", "DIN", "ISIN", "NAV",
                   "EPS", "GAAP", "IFRS", "EBITDA", "CAGR", "KYC", "NRI",
                   "FPI", "QIB", "RTA", "DRHP", "RHP", "MOA", "AOA"}


def extract_pages(pdf_path: Path) -> list[str]:
    with fitz.open(pdf_path) as doc:
        return [page.get_text() for page in doc]


def _merge_addresses(detections: list[Detection], text: str) -> list[Detection]:
    """Adjacent addresses (Unit 1/2/3 listings) produce overlapping spans;
    dropping one would leak its unique part — merge them instead. A structured
    value straddling an address boundary (a DIN right before a director's home
    address) widens the address, so no digits are left hanging outside."""
    addresses = sorted((d for d in detections if d.entity_type == "ADDRESS"),
                       key=lambda d: d.start)
    merged: list[Detection] = []
    for det in addresses:
        if merged and det.start <= merged[-1].end:
            merged[-1].end = max(merged[-1].end, det.end)
        else:
            merged.append(Detection(det.start, det.end, "ADDRESS",
                                    det.text, det.detector))
    others: list[Detection] = []
    for det in detections:
        if det.entity_type == "ADDRESS":
            continue
        hit = next((a for a in merged
                    if det.start < a.end and a.start < det.end
                    and det.priority >= 2), None)
        if hit:
            hit.start = min(hit.start, det.start)
            hit.end = max(hit.end, det.end)
        else:
            others.append(det)
    for a in merged:
        a.text = text[a.start:a.end]
    return others + merged


def resolve_overlaps(detections: list[Detection], text: str) -> list[Detection]:
    """Greedy selection: higher-priority spans win; among equals, longer wins.

    ADDRESS has top priority so a full address span swallows the phone/email
    fragments inside it; a full-name span swallows the surname sweep inside it.
    """
    detections = _merge_addresses(detections, text)
    ordered = sorted(detections, key=lambda d: (-d.priority, -(d.end - d.start), d.start))
    kept: list[Detection] = []
    for det in ordered:
        if not any(det.start < k.end and k.start < det.end for k in kept):
            kept.append(det)
    return sorted(kept, key=lambda d: d.start)


# --------------------------------------------------------------------------
# Registry + sweep construction
# --------------------------------------------------------------------------

def _person_name_tokens(name: str) -> list[str]:
    return [t for t in re.findall(r"[a-z]+", name)
            if len(t) >= 2 and t not in HONORIFICS]


def lowercase_prose_words(full_text: str) -> set[str]:
    """Words that occur in lowercase in running prose are ordinary English,
    not names. Emails/URLs are stripped first so a name inside an address like
    'ksh@...' doesn't disqualify its token — including emails the PDF broke
    across lines ('cherag.gyara\\n@i...'), which EMAIL_RE can't match: any
    dotted compound or @-fragment is address debris, not prose."""
    prose = EMAIL_RE.sub(" ", full_text)
    prose = re.sub(r"(?:https?://|www\.)\S+", " ", prose)
    prose = re.sub(r"\b[\w-]+(?:\.[\w-]+)+\b|@\S+", " ", prose)
    return set(re.findall(r"\b[a-z][a-z]+\b", prose))


def build_registry(page_detections: list[list[Detection]],
                   lowercase_words: set[str]) -> dict[str, str]:
    """normalized name -> final entity type, reconciling PERSON/ORG labels.

    Names made ENTIRELY of ordinary lowercase-prose words are rejected: PDF
    heading fragments like 'THE' or 'FACE' otherwise register as organizations
    and the sweep stamps fakes over every 'the' in the document. A real name
    carrying a corporate marker ('Broad Family Trust') survives via the
    CORP_TOKENS exception.
    """
    registry: dict[str, str] = {}
    for dets in page_detections:
        for d in dets:
            if d.entity_type in ("PERSON", "ORGANIZATION"):
                norm = normalize_entity(d.text)
                # PERSON label wins over ORG for the same string.
                if registry.get(norm) != "PERSON":
                    registry[norm] = d.entity_type

    for name in list(registry):
        tokens = [t for t in re.findall(r"[a-z]+", name) if len(t) >= 2]
        if not tokens:
            del registry[name]
            continue
        if all(t in lowercase_words for t in tokens):
            if len(tokens) >= 2 and any(t in CORP_TOKENS for t in tokens):
                continue  # e.g. "Broad Family Trust" — common words + "trust"
            del registry[name]

    person_tokens = {t for name, typ in registry.items() if typ == "PERSON"
                     for t in _person_name_tokens(name)}
    # Reclassify ORG-labelled strings that are really people: at least half
    # their tokens are known person-name tokens and none are corporate forms.
    for name, typ in list(registry.items()):
        if typ != "ORGANIZATION":
            continue
        tokens = _person_name_tokens(name)
        if not tokens or any(t in CORP_TOKENS for t in tokens):
            continue
        known = sum(t in person_tokens for t in tokens)
        if known >= 2 and known * 2 >= len(tokens):
            registry[name] = "PERSON"
    return registry


def build_sweep(registry: dict[str, str], full_text: str,
                display: dict[str, str], mapper: PiiMapper):
    """Compile one big regex that finds every registered name anywhere in the
    document, plus bare person surname/name tokens and company acronyms.

    Returns (compiled_regex, {normalized -> entity_type}).
    """
    lowercase_words = lowercase_prose_words(full_text)
    targets: dict[str, str] = {}   # normalized -> type
    for name, typ in registry.items():
        targets[name] = typ

    person_tokens = {t for name, typ in registry.items() if typ == "PERSON"
                     for t in _person_name_tokens(name)}
    for token in person_tokens:
        # Locality/label words inside mislabelled spans ("Shivaji Nagar" as
        # PERSON) must not become document-wide person sweeps.
        if (len(token) >= 4 and token not in lowercase_words
                and token not in targets and token not in GEO_LANG_TERMS
                and token not in PERSON_DROP_TOKENS):
            targets[token] = "PERSON"

    # Company acronyms: "KSH International Private Limited" -> sweep "KSH",
    # mapped to the first word of the parent company's fake name. An ALL-CAPS
    # display ("PUNE EDITION") is a caps phrase, not acronym + name — skip.
    for name, typ in registry.items():
        if typ != "ORGANIZATION":
            continue
        shown = display.get(name, name)
        first_word = shown.split()[0].strip("(),.")
        if (2 <= len(first_word) <= 6 and first_word.isupper()
                and not shown.isupper()
                and first_word.isalpha() and first_word not in COMMON_ACRONYMS
                and first_word.lower() not in lowercase_words
                and first_word.lower() not in GEO_LANG_TERMS
                and first_word.lower() not in targets):
            parent_fake = mapper.replacement_for("ORGANIZATION", shown)
            mapper.mapping[f"ORGANIZATION||{first_word.lower()}"] = parent_fake.split()[0]
            targets[first_word.lower()] = "ORGANIZATION"

    def flex(word: str) -> str:
        """Long name tokens tolerate a line break INSIDE the token — PDF
        columns wrap mid-word ('Subba\\nyya')."""
        if len(word) < 6:
            return re.escape(word)
        return r"\s{0,2}".join(re.escape(c) for c in word)

    patterns = sorted(targets, key=len, reverse=True)
    combined = re.compile(
        r"\b(?:" + "|".join(r"\s+".join(flex(w) for w in p.split())
                            for p in patterns) + r")\b",
        re.IGNORECASE,
    )
    # A flex match ("Subba yya") won't normalize back to its key ("subbayya"),
    # so keep a whitespace-squashed lookup too.
    squashed = {k.replace(" ", ""): v for k, v in targets.items()}
    return combined, targets, squashed


def sweep_page(text: str, sweep_re: re.Pattern, targets: dict[str, str],
               squashed: dict[str, str]) -> list[Detection]:
    found = []
    for m in sweep_re.finditer(text):
        norm = normalize_entity(m.group())
        typ = targets.get(norm) or squashed.get(norm.replace(" ", ""))
        if typ:
            found.append(Detection(m.start(), m.end(), typ, m.group(), "sweep"))
    return found


def build_structured_sweep(page_detections: list[list[Detection]]):
    """Document-wide patterns for structured values detected at least once.

    Phones get a digit-by-digit pattern tolerant of any separators, so
    '+ 91 20\n45053237' is caught even where a line break defeated the
    phonenumbers matcher.
    """
    patterns: list[tuple[re.Pattern, str]] = []
    seen: set[tuple[str, str]] = set()
    for dets in page_detections:
        for d in dets:
            if d.entity_type == "PHONE":
                digits = re.sub(r"\D", "", d.text)
                if len(digits) >= 8 and ("PHONE", digits) not in seen:
                    seen.add(("PHONE", digits))
                    body = r"[\s\-()./]{0,3}".join(digits)
                    patterns.append((re.compile(rf"(?<!\d)\+?\s?{body}(?!\d)"), "PHONE"))
            elif d.entity_type in ("EMAIL", "IN_PAN", "COMPANY_ID"):
                key = (d.entity_type, d.text.lower())
                if key not in seen:
                    seen.add(key)
                    patterns.append((re.compile(r"(?<!\w)" + re.escape(d.text) + r"(?!\w)",
                                                re.IGNORECASE), d.entity_type))
    return patterns


def structured_sweep_page(text: str, patterns) -> list[Detection]:
    return [Detection(m.start(), m.end(), typ, m.group(), "sweep")
            for rx, typ in patterns for m in rx.finditer(text)]


# --------------------------------------------------------------------------
# Replacement
# --------------------------------------------------------------------------

def redact_page(text: str, detections: list[Detection], registry: dict[str, str],
                mapper: PiiMapper, page_num: int, log: list[dict],
                canonical: dict[str, str]) -> str:
    for det in sorted(detections, key=lambda d: d.start, reverse=True):
        # Registry reconciliation may have re-typed this name.
        entity_type = det.entity_type
        source = det.text
        if entity_type in ("PERSON", "ORGANIZATION"):
            norm = normalize_entity(det.text)
            entity_type = registry.get(norm, entity_type)
            # A flex match ("Subba yya") must reuse its canonical entity's
            # fake, not mint fresh tokens for the broken pieces.
            source = canonical.get(norm.replace(" ", ""), det.text)
        replacement = mapper.replacement_for(entity_type, source)
        if det.text.isupper() and any(c.isalpha() for c in det.text) \
                and not replacement.isupper():
            replacement = replacement.upper()
        log.append({
            "page": page_num,
            "entity_type": entity_type,
            "detector": det.detector,
            "original": det.text,
            "replacement": replacement,
        })
        text = text[:det.start] + replacement + text[det.end:]
    return text


def main() -> int:
    parser = argparse.ArgumentParser(description="Redact PII from a PDF into a text file.")
    parser.add_argument("pdf", nargs="?", default="Red Herring Prospectus.pdf")
    parser.add_argument("--outdir", default="output")
    args = parser.parse_args()

    pdf_path = Path(args.pdf)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    print(f"Extracting text from {pdf_path.name} ...")
    pages = extract_pages(pdf_path)
    print(f"  {len(pages)} pages, {sum(len(p) for p in pages):,} characters")

    print("Loading spaCy NER model (en_core_web_lg) ...")
    nlp = spacy.load("en_core_web_lg", disable=["lemmatizer", "textcat"])

    t0 = time.time()
    print("Pass 1: detection ...")
    page_detections: list[list[Detection]] = []
    display: dict[str, str] = {}  # normalized -> first-seen original casing
    for text, doc in zip(pages, nlp.pipe(pages, batch_size=16)):
        dets = run_detectors(text, doc)
        page_detections.append(dets)
        for d in dets:
            if d.entity_type in ("PERSON", "ORGANIZATION"):
                display.setdefault(normalize_entity(d.text), re.sub(r"\s+", " ", d.text))

    full_text = "\n".join(pages)
    registry = build_registry(page_detections, lowercase_prose_words(full_text))
    # A name rejected from the registry is a junk detection — drop its page
    # spans too, or the fragment still gets replaced at its own location.
    page_detections = [[d for d in dets
                        if d.entity_type not in ("PERSON", "ORGANIZATION")
                        or normalize_entity(d.text) in registry]
                       for dets in page_detections]
    mapper = PiiMapper()
    # Fakes must not collide with any real detected name token.
    mapper.forbidden = {t for name in registry for t in re.findall(r"[a-z]+", name)
                        if len(t) >= 3}
    sweep_re, targets, squashed = build_sweep(registry, full_text, display, mapper)
    canonical = {k.replace(" ", ""): display.get(k, k) for k in targets}
    structured_patterns = build_structured_sweep(page_detections)
    print(f"  {len(registry)} unique names registered, "
          f"{len(targets)} sweep targets (incl. bare tokens/acronyms), "
          f"{len(structured_patterns)} structured sweep patterns")

    print("Pass 2: sweep + replace ...")
    log: list[dict] = []
    redacted_pages: list[str] = []
    counts: Counter = Counter()
    for page_num, text in enumerate(pages, start=1):
        detections = resolve_overlaps(page_detections[page_num - 1]
                                      + sweep_page(text, sweep_re, targets, squashed)
                                      + structured_sweep_page(text, structured_patterns),
                                      text)
        counts.update(registry.get(normalize_entity(d.text), d.entity_type)
                      if d.entity_type in ("PERSON", "ORGANIZATION") else d.entity_type
                      for d in detections)
        redacted_pages.append(redact_page(text, detections, registry, mapper,
                                          page_num, log, canonical))
    print(f"Finished in {time.time() - t0:.1f}s")

    # -- outputs -------------------------------------------------------------
    redacted_path = outdir / "Red Herring Prospectus.redacted.txt"
    redacted_path.write_text(
        "\n\n".join(PAGE_MARKER.format(n=i + 1) + "\n" + p
                    for i, p in enumerate(redacted_pages)),
        encoding="utf-8",
    )

    subs_path = outdir / "substitutions.csv"
    with subs_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["page", "entity_type", "detector",
                                               "original", "replacement"])
        writer.writeheader()
        writer.writerows(log)

    mapper.save(outdir / "mapping.json")

    print(f"\nRedacted document : {redacted_path}")
    print(f"Substitution log  : {subs_path}  ({len(log)} substitutions)")
    print(f"Entity mapping    : {outdir / 'mapping.json'}  "
          f"({len(mapper.mapping)} unique entities)")
    print("\nDetections by type:")
    for entity_type, count in counts.most_common():
        print(f"  {entity_type:<14} {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
