# PII Redaction Tool

Reads the Red Herring Prospectus PDF (128 pages, ~340,000 characters) and
produces a redacted copy in which all personally identifiable information is
replaced with realistic fake values. Replacement is consistent across the
document: the same real entity always maps to the same fake entity, and
related names stay related (family members share a fake surname).

## Setup and usage

```bash
pip install -r requirements.txt
python -m spacy download en_core_web_lg

python -m pii_redactor.redact      # writes the redacted document to output/
python -m pii_redactor.evaluate    # runs the evaluation checks
```

The pipeline is fully offline and deterministic. A complete run takes about
8 seconds and produces the same output every time (seeded fake generation).

## Approach

The pipeline is layered rather than built on a single technique:

1. **Structured detectors** (`pii_redactor/detectors.py`) - regex patterns
   backed by real validation for PII with a fixed shape: email addresses;
   phone numbers (validated with Google's `phonenumbers` library rather than
   matched by shape, so financial figures are not flagged); credit card
   numbers (issuer prefix and Luhn checksum - Luhn alone passes roughly 10%
   of random digit strings in a financial document); SSNs; IPv4/IPv6
   addresses; dates of birth (dates with explicit birth context only); postal
   addresses (anchored on Indian PIN codes, tolerant of "411 001" spacing and
   PDF text-layer artifacts, expanded to cover the full address block);
   company websites; company names as capitalized word chains ending in a
   corporate suffix; names in labeled fields ("Contact Person: ...") and in
   FirstName-Initial-Surname form. Because the document is an Indian
   prospectus, PAN, CIN, SEBI/firm registration numbers and director DINs are
   also detected - a registry number identifies its owner as surely as a name.
2. **Named-entity recognition** - spaCy `en_core_web_lg` for person and
   company names, filtered through an allowlist of regulators, statutes,
   exchanges and offer terminology, with additional handling for
   PDF-specific problems (entities merged across line breaks, table
   fragments, all-caps acronyms).
3. **Global sweep** (`pii_redactor/redact.py`) - the recall layer. Every name
   detected anywhere is swept across all pages case-insensitively and
   tolerant of line breaks, including breaks inside a word. This covers
   ALL-CAPS headers and table rows that NER misses, bare surname mentions,
   and company acronyms, which map to the same fake as their parent entity.
4. **Consistent replacement** (`pii_redactor/mapper.py`) - Faker (`en_IN`)
   with a fixed seed. Person fakes are composed from per-token fakes so full
   names, short forms and bare surnames stay mutually consistent. Generated
   fakes are checked against the set of real detected names so a fake can
   never coincide with a real one. Phones, card numbers and registry IDs are
   replaced format-preservingly; emails use `example.com` domains.

Microsoft Presidio and plain spaCy pipelines were evaluated as alternatives;
a purpose-built layered implementation was chosen because it keeps every
detection rule explicit, auditable and independently testable.

## Scope decisions

Redacted: names of individuals, private companies and trusts, emails, phone
numbers, postal addresses, company websites, PAN/CIN/SEBI registration
numbers, DINs, credit cards, SSNs, IPs, dates of birth.

Kept, deliberately: regulators and public bodies (SEBI, RBI, exchanges,
ministries, courts), statute and regulation names, standalone city and state
names (a city name alone identifies nobody; full addresses are redacted as
spans), fiscal dates and financial figures, and offer/application reference
terminology. Order and ticket style identifiers were not treated as
sensitive.

SSNs, credit cards, IPs and dates of birth do not occur in this document
(verified by pattern scan of the source); their detectors are implemented
and active.

## Evaluation

Three automated checks plus a manual audit; all reproducible with
`python -m pii_redactor.evaluate`.

1. **Residual scan** - every value that was replaced anywhere must be absent
   (whole-token match) from the entire output. This catches the common
   failure of an entity detected on one page slipping through in a header or
   table elsewhere. An early version of the tool leaked 207 values this way
   before the sweep layer was added. Final result: pass, zero leaks.
2. **Self-audit re-scan** - the same detectors are run over the redacted
   output; everything they find there must be a fake planted by the tool.
   Final result: pass.
3. **Review-candidate extraction** - person/company strings in the output
   that are not built from fake vocabulary are written to
   `audit_candidates.json` for human review.
4. **Manual audit** - every review candidate was checked against the source
   document, every unique detected entity was classified by hand, and a
   51-probe ground-truth list (every real name, company, trust, domain,
   registry number and address fragment identified during review) was
   grepped against the output. Final result: zero leaks.

Final run: 804 substitutions across 369 unique entities. Manual
classification of all detections puts occurrence-weighted precision at
roughly 92% for persons and 85% for organizations; the false-positive tail
consists of generic table fragments, which cost readability but never
privacy. Recall issues found during evaluation (line-wrapped names, spaced
PIN codes, registry numbers, labeled contact names missed by NER) were each
fixed with a dedicated detector or sweep improvement and verified closed.

## Known limitations

- PDF table extraction produces broken word fragments; a small number are
  misidentified as entities and replaced. This is cosmetic noise with no
  privacy impact; fixing it properly requires layout-aware extraction.
- The allowlist of public bodies and offer terminology is curated, not
  exhaustive. An unlisted public institution would be needlessly redacted
  (harmless); the reverse case, a private company containing an allowlisted
  substring, was checked for and not observed.
- Quasi-identifiers inherent to the document (industry, product names)
  remain, as removing them would destroy the document's purpose.
- Fake values are realistic by design, so redacted text is not visually
  distinguishable from original text. The substitution log produced with
  each run is the authoritative record of what changed.

## Extending to a new PII type

1. Add a detector function in `pii_redactor/detectors.py` returning
   `Detection` spans and append it to `STRUCTURED_DETECTORS` (assign a
   priority in `PRIORITY` if it should win overlaps).
2. Add a `_gen_<type>` method to `PiiMapper` in `pii_redactor/mapper.py` for
   its fake replacement. A missing generator falls back to
   `[TYPE-REDACTED]`.

Aadhaar numbers, GSTINs or vehicle registrations are each a change of about
ten lines.

## Repository contents

The committed output is the redacted document only. Run-time audit artifacts
(`mapping.json`, `substitutions.csv`, `audit_candidates.json`) contain
original PII by nature and are therefore not committed, and the source PDF is
likewise excluded.
