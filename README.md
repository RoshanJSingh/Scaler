# PII Redaction Tool

This tool takes a Red Herring Prospectus PDF (128 pages, about 340,000 characters) and produces a copy where every piece of personal information has been swapped for a realistic fake. The swaps are consistent across the whole document. The same real person or company always becomes the same fake one, and related names stay related, so family members still share a (fake) surname.

## Setup and usage

```bash
pip install -r requirements.txt
python -m spacy download en_core_web_lg

python -m pii_redactor.redact      # writes the redacted document to output/
python -m pii_redactor.evaluate    # runs the evaluation checks
```

Everything runs offline. A full run takes about 8 seconds, and because the fake values are generated from a fixed seed, the output is the same every time.

## Approach

No single technique catches everything, so the pipeline has four layers.

**1. Pattern detectors** (`pii_redactor/detectors.py`). Regular expressions, backed by real validation, for PII that has a fixed shape:

- email addresses
- phone numbers, checked with Google's `phonenumbers` library instead of matched by shape, so financial figures are not flagged by mistake
- credit card numbers, checked by issuer prefix and the Luhn checksum (Luhn alone passes about 10% of random digit strings in a financial document)
- SSNs and IPv4/IPv6 addresses
- dates of birth, but only dates that appear next to birth-related words
- postal addresses, anchored on Indian PIN codes, tolerant of spacing like "411 001" and of PDF text glitches, and widened to cover the whole address block
- company websites
- company names written as a run of capitalised words ending in a suffix like Limited or Pvt
- names in labelled fields ("Contact Person: ...") and names written as FirstName Initial Surname

Since this is an Indian prospectus, it also finds PAN, CIN, SEBI and firm registration numbers and director DINs. A registration number points to its owner just as clearly as a name does.

**2. Named entity recognition.** spaCy's `en_core_web_lg` finds person and company names. Its results are filtered against an allowlist of regulators, laws, stock exchanges and offer terms. There is extra handling for problems that come from PDFs, such as names split across line breaks, broken table text and all-caps acronyms.

**3. Global sweep** (`pii_redactor/redact.py`). This is the layer that catches what the others miss. Every name found anywhere is searched for on every page, ignoring case and line breaks, even when the break falls in the middle of a word. This picks up all-caps headers and table rows that NER misses, bare surnames, and company acronyms, which are mapped to the same fake as the full company name.

**4. Consistent replacement** (`pii_redactor/mapper.py`). Fake values come from Faker (`en_IN`) with a fixed seed. A fake person's name is built one word at a time, so the full name, short forms and the surname on its own all line up. Every fake is checked against the list of real names found, so a fake can never match a real person. Phone numbers, card numbers and registration IDs keep their original format, and emails use `example.com` addresses.

I also tried Microsoft Presidio and a plain spaCy pipeline. I went with my own layered version because every rule is written out, easy to check, and can be tested on its own.

## What is and is not redacted

Redacted: names of people, private companies and trusts, emails, phone numbers, postal addresses, company websites, PAN, CIN and SEBI registration numbers, DINs, credit cards, SSNs, IP addresses and dates of birth.

Kept on purpose: regulators and public bodies (SEBI, RBI, the exchanges, ministries, courts), names of laws and regulations, city and state names on their own (a city alone does not identify anyone; full addresses are still redacted), fiscal dates and financial figures, and standard offer and application terms. Order and ticket style IDs were not treated as sensitive.

There are no SSNs, credit card numbers, IP addresses or dates of birth in this particular document (I checked the source with a pattern scan). Those detectors are still built and switched on.

## Evaluation

There are three automatic checks and one manual audit. The automatic ones can be rerun with `python -m pii_redactor.evaluate`.

1. **Leftover scan.** Every value that was replaced anywhere must not appear anywhere in the output (whole-word match). This catches the common mistake where a name is caught on one page but slips through in a header or table somewhere else. An early version leaked 207 values this way, which is why the sweep layer exists. Final result: passed, no leaks.
2. **Re-scan of the output.** The same detectors are run on the redacted file. Everything they find there must be a fake that the tool put in. Final result: passed.
3. **Review list.** Person and company strings in the output that are not made of fake vocabulary are written to `audit_candidates.json` so a person can check them.
4. **Manual audit.** I checked every item on the review list against the source, sorted every unique detected entity by hand, and searched the output for a list of 51 known real values (every real name, company, trust, domain, registration number and address fragment found during review). Final result: no leaks.

The final run made 804 replacements across 369 unique entities. Going by my manual labels, and weighting by how often each one appears, precision is about 92% for people and 85% for organisations. The false positives are mostly bits of table text, which hurts readability a little but never exposes anything private. Every recall problem found during testing (names split across lines, PIN codes with spaces, registration numbers, labelled contact names that NER missed) got its own detector or sweep fix and was checked again.

## Known limitations

- Text pulled out of PDF tables comes out as broken word fragments, and a few of them get mistaken for names and replaced. This only affects how the text reads, not privacy. Fixing it properly would need layout-aware extraction.
- The allowlist of public bodies and offer terms is hand-picked, not complete. A public body that is not on the list would be redacted when it did not need to be, which is harmless. The opposite case, a private company whose name contains an allowlisted word, was checked for and not found.
- Some details that come with the document, like the industry and product names, are left in. Removing them would make the document useless.
- The fakes look real on purpose, so you cannot tell redacted text from original text just by reading it. The substitution log written on each run is the record of what was changed.

## Adding a new kind of PII

1. Write a detector function in `pii_redactor/detectors.py` that returns `Detection` spans, and add it to `STRUCTURED_DETECTORS`. If it should win when it overlaps with another detector, give it a priority in `PRIORITY`.
2. Add a `_gen_<type>` method to `PiiMapper` in `pii_redactor/mapper.py` to make its fake value. If there is no generator, the text is replaced with `[TYPE-REDACTED]`.

Aadhaar numbers, GSTINs or vehicle registration numbers would each take about ten lines.

## What is in the repo

Only the redacted document is committed. The audit files created during a run (`mapping.json`, `substitutions.csv`, `audit_candidates.json`) contain the original personal data, so they are not committed. The source PDF is left out for the same reason.
