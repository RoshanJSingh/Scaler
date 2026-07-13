"""PII detectors.

Two layers:
  1. Structured detectors — regex + checksum/library validation for PII with a
     fixed shape (emails, phones, cards, SSNs, IPs, DOBs, PAN, CIN, addresses).
  2. NER detectors — spaCy entities for PII that needs language understanding
     (person names, company names).

Every detector returns a list of Detection spans. To support a new PII type,
write one function returning Detections and add it to STRUCTURED_DETECTORS.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import phonenumbers

# Span priority when detections overlap (higher wins; ADDRESS swallows any
# email/phone/pincode inside it because the whole span gets replaced).
PRIORITY = {
    "ADDRESS": 3,
    "EMAIL": 2, "PHONE": 2, "CREDIT_CARD": 2, "SSN": 2,
    "IP_ADDRESS": 2, "DOB": 2, "IN_PAN": 2, "COMPANY_ID": 2, "WEBSITE": 2,
    "REG_ID": 2,
    "PERSON": 1, "ORGANIZATION": 1,
}


@dataclass
class Detection:
    start: int
    end: int
    entity_type: str
    text: str
    detector: str

    @property
    def priority(self) -> int:
        return PRIORITY.get(self.entity_type, 1)


# --------------------------------------------------------------------------
# Structured detectors
# --------------------------------------------------------------------------

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")


def detect_emails(text: str) -> list[Detection]:
    return [Detection(m.start(), m.end(), "EMAIL", m.group(), "regex")
            for m in EMAIL_RE.finditer(text)]


def detect_phones(text: str) -> list[Detection]:
    """Phone numbers validated by Google's libphonenumber (via phonenumbers).

    The prospectus is Indian, so IN is checked first; US covers the odd
    international contact. Validation (not just pattern shape) keeps 10-digit
    financial figures from being flagged.
    """
    found: list[Detection] = []
    seen_spans: set[tuple[int, int]] = set()
    for region in ("IN", "US"):
        for m in phonenumbers.PhoneNumberMatcher(text, region,
                                                 leniency=phonenumbers.Leniency.VALID):
            span = (m.start, m.end)
            if span not in seen_spans:
                seen_spans.add(span)
                found.append(Detection(m.start, m.end, "PHONE", m.raw_string, "phonenumbers"))
    return found


CARD_RE = re.compile(r"\b(?:\d[ \-]?){13,19}\b")
CARD_IIN_RE = re.compile(r"^(4|5[1-5]|3[47]|6011|65|60|81|35)")  # Visa/MC/Amex/Discover/RuPay/JCB


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def detect_credit_cards(text: str) -> list[Detection]:
    """Card numbers require BOTH a known issuer prefix and a valid Luhn
    checksum — a bare Luhn check alone passes ~10% of random figures in a
    financial document."""
    found = []
    for m in CARD_RE.finditer(text):
        digits = re.sub(r"[ \-]", "", m.group())
        if 13 <= len(digits) <= 19 and CARD_IIN_RE.match(digits) and _luhn_ok(digits):
            found.append(Detection(m.start(), m.end(), "CREDIT_CARD", m.group(), "regex+luhn"))
    return found


SSN_STRICT_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
SSN_CONTEXT_RE = re.compile(r"(?i)(social security|\bssn\b)")


def detect_ssns(text: str) -> list[Detection]:
    found = [Detection(m.start(), m.end(), "SSN", m.group(), "regex")
             for m in SSN_STRICT_RE.finditer(text)]
    # Bare 9-digit runs only count with explicit SSN context nearby.
    for m in re.finditer(r"\b\d{9}\b", text):
        window = text[max(0, m.start() - 60):m.start()]
        if SSN_CONTEXT_RE.search(window):
            found.append(Detection(m.start(), m.end(), "SSN", m.group(), "regex+context"))
    return found


IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
IPV6_RE = re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}\b")


def detect_ips(text: str) -> list[Detection]:
    found = [Detection(m.start(), m.end(), "IP_ADDRESS", m.group(), "regex")
             for m in IPV4_RE.finditer(text)]
    found += [Detection(m.start(), m.end(), "IP_ADDRESS", m.group(), "regex")
              for m in IPV6_RE.finditer(text)]
    return found


MONTHS = (r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|"
          r"Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)")
DATE_PATTERNS = (
    rf"\d{{1,2}}[/\-.]\d{{1,2}}[/\-.]\d{{2,4}}",
    rf"\d{{1,2}}(?:st|nd|rd|th)?\s+{MONTHS}[,.]?\s+\d{{4}}",
    rf"{MONTHS}\s+\d{{1,2}},?\s+\d{{4}}",
)
DATE_RE = re.compile("|".join(f"(?:{p})" for p in DATE_PATTERNS))
DOB_CONTEXT_RE = re.compile(r"(?i)(date\s+of\s+birth|d\.?\s*o\.?\s*b\.?|born\s+on|\bborn\b)")


def detect_dobs(text: str) -> list[Detection]:
    """Only dates with birth context are PII — a prospectus is full of fiscal
    dates that are not. This is a deliberate precision choice."""
    found = []
    for m in DATE_RE.finditer(text):
        window = text[max(0, m.start() - 60):m.start()]
        if DOB_CONTEXT_RE.search(window):
            found.append(Detection(m.start(), m.end(), "DOB", m.group(), "regex+context"))
    return found


PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")


def detect_pans(text: str) -> list[Detection]:
    """Indian PAN (tax ID) — extension beyond the assignment's minimum list,
    since the document is an Indian prospectus."""
    return [Detection(m.start(), m.end(), "IN_PAN", m.group(), "regex")
            for m in PAN_RE.finditer(text)]


CIN_RE = re.compile(r"\b[LU]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}\b")


def detect_cins(text: str) -> list[Detection]:
    """Indian Corporate Identification Numbers — identifiers of the companies
    being redacted, so they go too."""
    return [Detection(m.start(), m.end(), "COMPANY_ID", m.group(), "regex")
            for m in CIN_RE.finditer(text)]


SEBI_REG_RE = re.compile(r"\bIN[A-Z]\d{9}\b")
REG_LABEL_RE = re.compile(
    r"(?i)\b(?:firm\s+)?(?:registration|membership)\s+(?:no\.?|number)\s*[:#]?\s*\n?\s*"
    r"([A-Z]?-?\d{4,8}[A-Z]?(?:/\s*W\d+)?)")
DIN_RE = re.compile(
    r"(?i)\b(?:din\s*[:#]\s*|(?:director|chairman|chairperson)\s+)(\d{7,8}(?:\s\d)?)\b")


def detect_sebi_regs(text: str) -> list[Detection]:
    """Registry numbers that identify a redacted party as surely as its name:
    SEBI registrations (INM...), ICAI firm registrations (105215W), membership
    numbers (M-140388), RoC registration numbers, and director DINs. All are
    one lookup away from the real identity."""
    found = [Detection(m.start(), m.end(), "REG_ID", m.group(), "regex")
             for m in SEBI_REG_RE.finditer(text)]
    for rx in (REG_LABEL_RE, DIN_RE):
        found += [Detection(m.start(1), m.end(1), "REG_ID", m.group(1), "regex+context")
                  for m in rx.finditer(text)]
    return found


# Tolerates "411 005" spacing (even across a line break) and PDF text-layer
# digit lookalikes ("41l 005").
PINCODE_RE = re.compile(r"\b[1-9][0-9lIO]{2}[ \t]*\n?[ \t]*[0-9lIO]{3}\b")
ADDRESS_KEYWORDS_RE = re.compile(
    r"(?i)\b(road|street|marg|lane|floor|building|tower|nagar|plot|sector|house|"
    r"block|apartment|complex|compound|estate|village|district|tehsil|taluka|"
    r"office at|situated at|registered office|address|premises|pin(?:\s*code)?|"
    r"campus|station|chambers|opp\.?|wing)\b"
)


def detect_addresses(text: str) -> list[Detection]:
    """Indian postal addresses, anchored on a 6-digit PIN code with address
    vocabulary nearby (the context requirement stops plain 6-digit financial
    figures matching). The span expands backwards to cover the address lines
    preceding the PIN code."""
    found = []
    for m in PINCODE_RE.finditer(text):
        ctx_start = max(0, m.start() - 160)
        context = text[ctx_start:m.end() + 20]
        if not ADDRESS_KEYWORDS_RE.search(context):
            continue
        # Expand back over up to 3 preceding lines / comma-separated segments.
        start = m.start()
        newlines = 0
        while start > ctx_start:
            ch = text[start - 1]
            if ch == "\n":
                newlines += 1
                if newlines >= 4:
                    break
            if ch in ";|" or (ch == "." and newlines == 0):
                break
            start -= 1
        end = m.end()
        # Absorb the trailing ", Maharashtra, India" style suffix.
        tail = re.match(r"[ \t]*,?[ \t]*(?:\n?[ \t]*[A-Z][a-z]+[ \t]*,?[ \t]*){0,2}"
                        r"\n?[ \t]*India\b", text[end:end + 60])
        if tail:
            end += tail.end()
        span_text = text[start:end].strip()
        start = start + (len(text[start:end]) - len(text[start:end].lstrip()))
        if len(span_text) > 12:  # too short to be a real address line
            found.append(Detection(start, start + len(span_text), "ADDRESS",
                                   span_text, "pincode+context"))
    return found


# Chain words exclude ALL-CAPS connectors: in caps headers a greedy chain like
# "TRUST AND KSH INTERNATIONAL PRIVATE LIMITED" would merge two entities.
CORP_NAME_RE = re.compile(
    r"\b(?:(?!(?:AND|OF|THE|FOR|WITH|TO|IN|ON|AT|UP)\b)[A-Z][\w&.\-]*[ \t\n]+){1,6}"
    r"(?:(?i:private)[ \t\n]+(?i:limited)|(?i:limited)|(?i:llp)|(?i:ltd)\.?)\b")
LEADING_STOPWORDS = {"the", "of", "and", "our", "this", "by", "for", "in", "to",
                     "as", "from", "with", "a", "an", "is", "are", "on", "or",
                     "formerly", "erstwhile", "dear"}
_WORD_RE = re.compile(r"[A-Za-z][\w&.\-]*")


def detect_company_names(text: str) -> list[Detection]:
    """Capitalized word-chains ending in a corporate suffix are company names,
    no NER model needed. Catches names spaCy under-spans or misses entirely
    (quoted former names, ALL-CAPS headers). Public bodies are filtered by the
    same allowlist as the NER path."""
    found = []
    for m in CORP_NAME_RE.finditer(text):
        span, start = m.group(), m.start()
        # Trim leading sentence words ("Formerly Link Intime ..." -> "Link ...").
        while True:
            w = _WORD_RE.match(span)
            if w and w.group().lower().strip(".,&") in LEADING_STOPWORDS:
                cut = w.end() + len(span[w.end():]) - len(span[w.end():].lstrip())
                span, start = span[cut:], start + cut
            else:
                break
        words = span.split()
        if len(words) < 2:  # a bare "Private Limited" is not a name
            continue
        normalized = normalize_entity(span)
        if _is_allowlisted_org(normalized) or _is_table_debris(normalized):
            continue
        found.append(Detection(start, start + len(span.rstrip()), "ORGANIZATION",
                               span.rstrip(), "corp-regex"))
    return found


# A name stays on one line ([ \t] only, so "SEBI Registration No" on the next
# line is never swallowed); the label itself and slash-lists may wrap.
NAME_WITH_INITIAL_RE = re.compile(
    r"\b[A-Z][a-z]{2,}\s+(?:[A-Z]\.\s*){1,2}[A-Z][a-z]{2,}\b")
# Table headers also produce this shape ("Description A. Financial").
INITIAL_NAME_STOP = {"description", "schedule", "section", "chapter", "table",
                     "note", "statement", "form", "regulation", "annexure",
                     "financial", "amount", "total", "particulars"}


def detect_initial_names(text: str) -> list[Detection]:
    """'Rupal K. Sancheti' — the FirstName-initial-Surname shape is strongly
    name-like; NER misses these inside dense tables."""
    found = []
    for m in NAME_WITH_INITIAL_RE.finditer(text):
        words = {w.lower() for w in re.findall(r"[A-Za-z]{2,}", m.group())}
        if words & INITIAL_NAME_STOP or _is_allowlisted_org(normalize_entity(m.group())):
            continue
        found.append(Detection(m.start(), m.end(), "PERSON", m.group(),
                               "initial-pattern"))
    return found


_NAME_GROUP = r"(?:[A-Z][\w.]*[ \t]+){0,3}[A-Z][\w.]+"
LABELED_NAME_RE = re.compile(
    rf"(?i)contact\s+person\s*:?\s*({_NAME_GROUP}(?:[ \t]*/[ \t\n]*{_NAME_GROUP})*)")


def detect_labeled_names(text: str) -> list[Detection]:
    """Names in labeled contact fields ('Contact Person: Cherag Gyara', or a
    slash list 'Eric Bacha/ Sachin Gawade/ Pravin Teli').

    NER models miss unusual names, but the document labels them for us — the
    field label is a stronger signal than the NER model."""
    found = []
    trailing_labels = re.compile(r"(?i)\s+(?:website|e-?mail|telephone|tel|fax)$")
    for m in LABELED_NAME_RE.finditer(text):
        for start_char, name in _split_spans(m.start(1), m.group(1), "/\n"):
            name = trailing_labels.sub("", name)  # "Tushar Wakhele Website"
            if name and not _is_allowlisted_org(normalize_entity(name)):
                found.append(Detection(start_char, start_char + len(name),
                                       "PERSON", name, "labeled-field"))
    return found


URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s,;<>()\[\]{}\"']+")
# Regulator / market-infrastructure sites are public information.
DOMAIN_ALLOWLIST = ("sebi.gov", ".gov.in", "rbi.org", "bseindia", "nseindia",
                    "nsdl", "cdslindia", "amfiindia", "icai.org", "sec.gov",
                    "example.com")


def detect_websites(text: str) -> list[Detection]:
    """Company website URLs identify the company just like its name does."""
    found = []
    for m in URL_RE.finditer(text):
        url = m.group().rstrip(".")
        if any(d in url.lower() for d in DOMAIN_ALLOWLIST):
            continue
        found.append(Detection(m.start(), m.start() + len(url), "WEBSITE", url, "regex"))
    return found


STRUCTURED_DETECTORS = [
    detect_addresses,
    detect_emails,
    detect_phones,
    detect_credit_cards,
    detect_ssns,
    detect_ips,
    detect_dobs,
    detect_pans,
    detect_cins,
    detect_sebi_regs,
    detect_websites,
    detect_company_names,
    detect_labeled_names,
    detect_initial_names,
]


# --------------------------------------------------------------------------
# NER detectors (spaCy)
# --------------------------------------------------------------------------

# Public institutions, market infrastructure, and legal/document boilerplate
# are not PII. Matching is on the normalized (lowercased, article-stripped)
# entity string.
ORG_ALLOWLIST_SUBSTRINGS = (
    "sebi", "securities and exchange board", "reserve bank", "rbi",
    "government", "ministry", "income tax", "gst", "central board",
    "registrar of companies", "roc", "stock exchange", "bse", "nse",
    "nsdl", "cdsl", "ibbi", "irdai", "companies act", "income-tax",
    "exchange board", "supreme court", "high court", "tribunal", "nclt", "parliament",
    "united states", "state government", "central government",
    "institute of chartered accountants", "icai", "amfi", "fema", "ifsc",
    "gaap", "ind as", "ifrs", "scores", "upi", "book running lead manager",
    "self certified syndicate bank", "restated financial", "restated consolidated",
    "securities depository", "depository services", "metal exchange",
    "commodity exchange", "exchange of india", "accountants of india",
    "commerce and industry", "department of commerce",
    "insurance regulatory", "central electricity authority",
    "bureau of indian standards", "export-import bank", "directorate general",
    "department for promotion", "national payments corporation",
    "electrotechnical commission", "pollution control board",
    "sales tax department", "lok sabha", "rajya sabha", "european union",
    "solar energy corporation", "pension fund regulatory",
    "pradhan mantri", "deen dayal",
)
ORG_ALLOWLIST_SUFFIXES = (
    " act", " regulations", " rules", " guidelines", " code", " policy",
    " amendment", " committee", " unit", " facility", " portion", " form", " forms",
    " edition", " editions", " yojana", " scheme", " mission", " abhiyan",
    " pipeline", " clearing house",
)
# Defined offer terms ("Designated Stock Exchange", "Designated Date", ...)
ORG_ALLOWLIST_PREFIXES = ("designated ",)
# National newspapers named in mandatory ad-publication boilerplate. Every IPO
# advertises in these; they identify nothing about the parties.
NEWSPAPERS = {"financial express", "jansatta", "navshakti", "loksatta",
              "free press journal", "business standard", "mint",
              "economic times", "the economic times"}
# Capitalized offer/legal terminology that spaCy mistakes for names.
GENERIC_TERMS = {
    "company", "issuer", "promoter", "promoters", "promoter group",
    "promoter selling shareholders", "selling shareholders", "shareholders",
    "equity shareholders", "board", "board of directors", "group",
    "equity shares", "offer", "offer price", "offer for sale", "fresh issue",
    "ipo", "price band", "cap price", "floor price", "bid", "bidder", "bidders",
    "allotment", "allotted", "allottees", "basis of allotment",
    "asba", "asba account", "asba accounts", "asba form", "asba forms",
    "registrar", "registrar to the offer", "syndicate", "syndicate members",
    "brlm", "brlms", "designated intermediaries", "sponsor bank", "sponsor banks",
    "scsb", "scsbs", "monitoring agency", "anchor investor", "anchor investors",
    "non-institutional investors", "non-institutional bidders",
    "retail individual investors", "retail individual bidders",
    "qualified institutional buyers", "qib", "qibs", "eligible employees",
    "retail individual", "non-institutional",
    "mutual funds", "depository participant", "depositories",
    "key managerial personnel", "senior management", "chartered accountants",
    "draft red herring prospectus", "red herring prospectus", "prospectus",
    "rhp", "drhp", "offer document", "offer documents", "abridged prospectus",
    "general information document", "bid cum application form",
    "memorandum of association", "articles of association",
    "financial statements", "restated financial statements", "fiscal", "fiscals",
    "audit committee", "state", "india", "bank", "banks", "email", "e-mail",
    "willful defaulter", "fugitive economic offender", "working day", "working days",
    "red herring", "private limited", "limited", "ltd", "llp",
    "equity share", "client id", "challan", "demat", "demat account",
    "huf", "ind", "face value", "net proceeds", "gross proceeds",
    "accountants", "commerce",
    # Financial vocabulary spaCy tags as entities in dense tables.
    "capital expenditure", "proposed capital expenditure", "description",
    "ebitda", "ebitda margin", "adjusted ebitda", "ebit", "cagr", "pat",
    "pat cagr", "bank balances", "first bidder", "dp id", "park",
    "underwriters", "instrument", "foundation", "centre", "circuit",
    "allottee", "karta", "nris", "fiis", "fpis", "ocbs", "sms",
    # Column-wrapped table-header fragments ("Amount" -> "Amou").
    "amou", "amo",
}
# States, cities, and languages: standalone geography is not PII (see
# detect_ner_entities docstring), but spaCy often tags these PERSON/ORG.
GEO_LANG_TERMS = {
    "maharashtra", "gujarat", "karnataka", "tamil nadu", "delhi", "mumbai",
    "pune", "india", "indian", "marathi", "hindi", "english", "gujarati",
    "supa", "ahmednagar", "ahilyanagar", "kanjurmarg", "chakan", "khed",
    "taluka khed", "chakan taluka - khed", "supa ahilyanagar",
    # Bare locality suffixes spaCy sometimes tags as names in address debris.
    "nagar", "marg", "chowk", "wadi", "peth", "baner", "shivaji nagar",
    "taluka", "district", "village", "tehsil",
}
# A PERSON span containing any of these words is a mislabel, not a name.
PERSON_DROP_TOKENS = {
    "fiscal", "fiscals", "email", "e-mail", "price", "facility", "unit",
    "branch", "taluka", "district", "village", "tehsil", "account", "form",
    "forms", "limited",
}
# A real surname is rarely followed by these — they mark where a PERSON span
# extension must stop.
PERSON_EXT_STOP = {
    "the", "our", "this", "website", "email", "telephone", "tel", "contact",
    "registration", "registered", "prospectus", "company", "bank", "india",
    "offer", "chartered", "independent", "statutory", "private", "limited",
    "group", "trust", "family", "road", "street", "marg", "house", "floor",
    "building", "chairman", "director", "managing", "executive", "officer",
    "secretary", "wing", "block",
}
# \s{1,3} (not just spaces): the completing surname often sits after a line
# break ("Lalit Muljibhai\nSarvaiya").
PERSON_EXT_RE = re.compile(r"^((?:\s{1,3}[A-Z][a-z]{2,}){1,2})(?=$|[\s,.;:)\]])")
ARTICLE_RE = re.compile(r"(?i)^(?:the|our|this|a|an)\s+")
# Corporate-suffix span extension (see detect_ner_entities).
CORP_SUFFIX_END_RE = re.compile(r"(?i)\b(?:limited|ltd\.?|llp)\s*$")
CORP_SUFFIX_EXT_RE = re.compile(
    r"^((?:\s+[A-Z][\w&.\-]*){0,4}\s+(?:Private\s+Limited|Limited|Ltd\.?|LLP)\b)")


def normalize_entity(text: str) -> str:
    """Shared normalization: collapse whitespace, lowercase, strip articles
    and edge punctuation. Used for allowlisting AND registry/sweep keys."""
    norm = re.sub(r"\s+", " ", text).strip().strip(" ,.;:()[]\"'").lower()
    return ARTICLE_RE.sub("", norm)


def _is_allowlisted_org(normalized: str) -> bool:
    if normalized in GENERIC_TERMS or normalized in GEO_LANG_TERMS \
            or normalized in NEWSPAPERS:
        return True
    if any(s in normalized for s in ORG_ALLOWLIST_SUBSTRINGS):
        return True
    if any(normalized.endswith(s) for s in ORG_ALLOWLIST_SUFFIXES):
        return True
    if any(normalized.startswith(p) for p in ORG_ALLOWLIST_PREFIXES):
        return True
    return False


def _is_table_debris(normalized: str) -> bool:
    """PDF table extraction produces fragments like 'U n pa' that spaCy tags
    as entities. Mostly single-character tokens => debris."""
    tokens = normalized.split()
    if not tokens:
        return True
    singles = sum(1 for t in tokens if len(t) == 1)
    return singles / len(tokens) > 0.4


def _split_spans(start_char: int, text: str, separators: str) -> list[tuple[int, str]]:
    """Split an entity span at separator characters into (offset, piece) parts.

    spaCy merges unrelated lines into one entity in PDF text ('Shanti
    Gopalkrishnan\\nSEBI' as one PERSON) — each line must be validated on its
    own, or an allowlisted regulator rides along inside a person span and gets
    redacted. Same idea for 'name1/ name2' multi-person spans. Recall is safe:
    a real name wrapped across lines still gets caught token-wise by the sweep.
    """
    pieces = []
    cursor = 0
    for piece in re.split(f"[{re.escape(separators)}]", text):
        if piece.strip():
            lead = len(piece) - len(piece.lstrip())
            pieces.append((start_char + cursor + lead, piece.strip()))
        cursor += len(piece) + 1
    return pieces


def detect_ner_entities(doc) -> list[Detection]:
    """PERSON and ORG entities from a spaCy doc.

    Standalone place names (GPE/LOC) are deliberately NOT redacted — 'India'
    or 'Mumbai' alone identifies nobody; addresses are handled by the
    structured address detector.
    """
    found = []
    full_text = doc.text
    for ent in doc.ents:
        if ent.label_ not in ("PERSON", "ORG"):
            continue
        separators = "\n/" if ent.label_ == "PERSON" else "\n"
        for start_char, raw in _split_spans(ent.start_char, ent.text, separators):
            raw = raw.strip()
            label = ent.label_
            # spaCy under-spans company names ("Bhandary" out of "Bhandary
            # Metal Extrusion Private Limited"). If capitalized words leading
            # to a corporate suffix follow immediately, take the full name —
            # and it IS a company, whatever spaCy said.
            if not CORP_SUFFIX_END_RE.search(raw):
                ext = CORP_SUFFIX_EXT_RE.match(full_text[start_char + len(raw):
                                                         start_char + len(raw) + 90])
                if ext:
                    raw = raw + ext.group(1)
                    label = "ORG"
            # Drop a leading article from the span itself so "the Broad Family
            # Trust" and "Broad Family Trust" share one mapping entry.
            article = ARTICLE_RE.match(raw)
            if article:
                start_char += article.end()
                raw = raw[article.end():]
            normalized = normalize_entity(raw)
            if len(normalized) < 3 or _is_table_debris(normalized):
                continue
            # A bare ALL-CAPS token is a financial acronym (EBITDA, CAGR), not
            # a name. Real company acronyms ("KSH") are handled by the sweep
            # via their full-name detections.
            if raw.isupper() and len(raw) <= 6 and " " not in raw.strip():
                continue
            alpha_ratio = sum(c.isalpha() or c.isspace() for c in normalized) / len(normalized)
            if alpha_ratio < 0.7:
                continue
            end_char = start_char + len(raw.rstrip())
            # Public bodies are kept no matter which label spaCy chose —
            # "SEBI" tagged PERSON is still SEBI.
            if _is_allowlisted_org(normalized):
                continue
            if label == "PERSON":
                if any(t in PERSON_DROP_TOKENS
                       for t in re.findall(r"[a-z]+", normalized)):
                    continue
                # Complete under-spanned names: "Lalit Muljibhai" + "Sarvaiya".
                if len(normalized.split()) >= 2:
                    ext = PERSON_EXT_RE.match(full_text[end_char:end_char + 40])
                    if ext and all(w.lower() not in PERSON_EXT_STOP
                                   and w.lower() not in GEO_LANG_TERMS
                                   for w in ext.group(1).split()):
                        raw = raw + ext.group(1)
                        end_char += ext.end(1)
                found.append(Detection(start_char, end_char, "PERSON", raw, "spacy"))
            else:
                found.append(Detection(start_char, end_char, "ORGANIZATION", raw, "spacy"))
    return found


def run_detectors(text: str, doc) -> list[Detection]:
    """All detections for one page (unresolved — overlaps handled by caller)."""
    detections: list[Detection] = []
    for detector in STRUCTURED_DETECTORS:
        detections.extend(detector(text))
    detections.extend(detect_ner_entities(doc))
    return detections
