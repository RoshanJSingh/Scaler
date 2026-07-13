"""Consistent fake-value generation.

The same real entity always maps to the same fake entity, everywhere in the
document ("Rashi Patil" on page 3 and page 90 become the same fake person).
Mapping keys are case/whitespace-normalized; a fixed seed makes runs
reproducible. Faker's `unique` proxy guarantees two different people never
share a fake name.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from faker import Faker

SEED = 20260713

HONORIFICS = {"mr", "mrs", "ms", "dr", "shri", "smt", "prof", "miss", "kum"}

_INITIALS_RE = re.compile(r"^(?:[A-Za-z]\.)+[A-Za-z]?\.?$")
_NAME_TOKEN_RE = re.compile(r"[A-Za-z][\w.]*")
_UPPERCASE = "ABCDEFGHJKLMNPRSTUVWXYZ"

_ORG_SUFFIXES = (
    "private limited", "pvt. ltd.", "pvt ltd", "limited", "ltd.", "ltd",
    "llp", "& co.", "and co.", "inc.", "corp.",
)


class PiiMapper:
    def __init__(self, seed: int = SEED):
        Faker.seed(seed)
        self.fake_in = Faker("en_IN")   # Indian names/addresses fit the document
        self.fake_us = Faker("en_US")   # SSNs, IPs, card numbers
        self.mapping: dict[str, str] = {}  # "TYPE||normalized" -> fake
        # Name-token map: fakes for person names compose from per-token fakes,
        # so "Rajesh Kushal Hegde", "Rajesh Hegde" and a bare "Hegde" all stay
        # consistent with each other.
        self.person_tokens: dict[str, str] = {}
        self._token_parity = 0
        # Real detected name tokens: a generated fake must never coincide with
        # one, or the redacted output looks like a leak (Faker's en_IN pool
        # contains real Indian surnames like "Hegde").
        self.forbidden: set[str] = set()

    # -- public API ---------------------------------------------------------

    def replacement_for(self, entity_type: str, original: str) -> str:
        # Phones are keyed by digits only, so '+91 22 4009 4400' and
        # '+ 91 22 40094400' map to the same fake number.
        norm = (re.sub(r"\D", "", original) if entity_type == "PHONE"
                else self._normalize(original))
        key = f"{entity_type}||{norm}"
        if key not in self.mapping:
            self.mapping[key] = self._generate(entity_type, original)
        return self._match_case(self.mapping[key], original)

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(self.mapping, indent=2, ensure_ascii=False),
                        encoding="utf-8")

    # -- internals ----------------------------------------------------------

    def _clean_draw(self, draw) -> str:
        """Draw a fake value, retrying while it collides with a real name."""
        for _ in range(50):
            candidate = draw()
            if candidate.lower() not in self.forbidden:
                return candidate
        return candidate

    @staticmethod
    def _normalize(text: str) -> str:
        return re.sub(r"\s+", " ", text).strip().lower()

    @staticmethod
    def _match_case(fake: str, original: str) -> str:
        if original.isupper() and any(c.isalpha() for c in original):
            return fake.upper()
        return fake

    def _generate(self, entity_type: str, original: str) -> str:
        generator = getattr(self, f"_gen_{entity_type.lower()}", None)
        if generator is None:
            return f"[{entity_type}-REDACTED]"
        return generator(original)

    def person_token_fake(self, token: str) -> str:
        """Consistent fake for a single name token (or run of initials)."""
        key = token.lower().rstrip(".")
        if key not in self.person_tokens:
            rng = self.fake_in.random
            if _INITIALS_RE.match(token) or len(key) == 1:
                letters = ".".join(rng.choice(_UPPERCASE)
                                   for _ in range(max(1, key.count(".") + 1)))
                fake = letters + "."
            elif self._token_parity % 2 == 0:
                fake = self._clean_draw(lambda: self.fake_in.unique.first_name())
            else:
                fake = self._clean_draw(lambda: self.fake_in.unique.last_name())
            self._token_parity += 1
            self.person_tokens[key] = fake
        return self.person_tokens[key]

    def _gen_person(self, original: str) -> str:
        def repl(m: re.Match) -> str:
            token = m.group()
            if token.lower().rstrip(".") in HONORIFICS:
                return token
            return self.person_token_fake(token)
        return _NAME_TOKEN_RE.sub(repl, original)

    def _gen_organization(self, original: str) -> str:
        # Preserve the corporate suffix so the document still reads naturally.
        normalized = self._normalize(original)
        suffix = next((s for s in _ORG_SUFFIXES if normalized.endswith(s)), None)
        base = (f"{self._clean_draw(lambda: self.fake_in.unique.last_name())} "
                f"{self._clean_draw(self.fake_in.last_name)}")
        if suffix:
            return f"{base} {original.strip()[-len(suffix):]}"
        return base

    def _gen_email(self, original: str) -> str:
        first = self._clean_draw(self.fake_in.first_name).lower()
        last = self._clean_draw(lambda: self.fake_in.unique.last_name()).lower()
        return f"{first}.{last}@example.com"

    def _gen_website(self, original: str) -> str:
        word = self._clean_draw(lambda: self.fake_us.unique.domain_word())
        return f"www.{word}.example.com"

    def _gen_phone(self, original: str) -> str:
        """Format-preserving: keep the country code and every separator,
        randomize the subscriber digits (first digit 6-9, as Indian mobiles)."""
        digit_positions = [i for i, c in enumerate(original) if c.isdigit()]
        keep = 2 if original.lstrip().startswith("+") else 0  # keep e.g. "91"
        out = list(original)
        rng = self.fake_in.random
        for n, pos in enumerate(digit_positions):
            if n < keep:
                continue
            if n == keep:  # leading subscriber digit
                out[pos] = str(rng.randint(6, 9))
            else:
                out[pos] = str(rng.randint(0, 9))
        return "".join(out)

    def _gen_credit_card(self, original: str) -> str:
        number = self.fake_us.credit_card_number()
        if "-" in original:
            number = "-".join(number[i:i + 4] for i in range(0, len(number), 4))
        elif " " in original:
            number = " ".join(number[i:i + 4] for i in range(0, len(number), 4))
        return number

    def _gen_ssn(self, original: str) -> str:
        ssn = self.fake_us.ssn()
        return ssn if "-" in original else ssn.replace("-", "")

    def _gen_ip_address(self, original: str) -> str:
        return self.fake_us.ipv6() if ":" in original else self.fake_us.ipv4()

    def _gen_dob(self, original: str) -> str:
        date = self.fake_in.date_of_birth(minimum_age=25, maximum_age=70)
        sep_match = re.match(r"\d{1,2}([/\-.])\d{1,2}\1\d{2,4}", original.strip())
        if sep_match:
            sep = sep_match.group(1)
            return date.strftime(f"%d{sep}%m{sep}%Y")
        return date.strftime("%B %d, %Y") if original.strip()[0].isalpha() \
            else date.strftime("%d %B %Y")

    def _gen_address(self, original: str) -> str:
        # Faker's en_IN locality pool contains real surnames ("Hegde") — keep
        # drawing until no component collides with a real detected name.
        for _ in range(50):
            street = self.fake_in.street_address()
            city = self.fake_in.city()
            words = re.findall(r"[A-Za-z]{3,}", f"{street} {city}")
            if not any(w.lower() in self.forbidden for w in words):
                break
        try:
            pincode = self.fake_in.postcode()
        except AttributeError:
            pincode = self.fake_in.numerify("5#####")
        address = f"{street}, {city} – {pincode}, India"
        return address.replace("\n", ", ")

    def _gen_in_pan(self, original: str) -> str:
        return self.fake_us.bothify("?????####?", letters="ABCDEFGHJKLMNPRSTUVWXYZ")

    def _gen_company_id(self, original: str) -> str:
        return self.fake_us.bothify("L#####??####???######",
                                    letters="ABCDEFGHJKLMNPRSTUVWXYZ")

    def _gen_reg_id(self, original: str) -> str:
        # Format-preserving: keep letters/punctuation (the registry class,
        # e.g. "INM", "M-", "...W"), randomize every digit.
        rng = self.fake_us.random
        return "".join(str(rng.randint(0, 9)) if c.isdigit() else c
                       for c in original)
