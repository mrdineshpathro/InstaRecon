"""
InstaRecon - personal-information dossier (deep analysis).

Structured extraction of *personally descriptive* information that the
account owner **voluntarily published** in their public biography and
recent public captions:

* full-name patterns ("I'm John Smith")
* age / birth-year / birthday mentions
* location mentions (gazetteer + "based in X" patterns)
* occupation (only with first-person/job context to limit false hits)
* relationship & family markers ("my wife", "mom of 2")
* associated @handles (inner-circle leads)

Every item records its **source** (bio vs caption), mention count,
confidence, and a **sensitivity grade** (high/medium/low) so the report
doubles as an exposure assessment.

Ethics: only regex/NLP over text the account already posts publicly.
Nothing is inferred about private individuals, no data brokers are
queried, and results are heuristic hints - not verified facts.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

log = logging.getLogger("instarecon.pii")

SENSITIVITY_HIGH = "high"
SENSITIVITY_MEDIUM = "medium"
SENSITIVITY_LOW = "low"

# --------------------------------------------------------------------------
# Patterns
# --------------------------------------------------------------------------
# Scoped inline flag keeps the context words case-insensitive while the
# captured name stays strictly Capitalised (avoids "i'm going home").
_NAME_CONTEXT_RE = re.compile(
    r"\b(?i:i'm|i am|im|this is|call me|my name is|name is|it's me)\s+"
    r"([A-Z][a-z]{1,14}(?:\s+[A-Z][a-z]{1,14}){1,3})\b"
)
_AGE_RE = re.compile(
    r"\b(?:age|aged)\s*[:\-]?\s*(\d{1,2})\b"
    r"|\b(\d{1,2})\s*(?:yo|y/o|yrs?\s*old|years?\s*old|year\s*old)\b"
    r"|\bturning\s+(\d{1,2})\b"
    r"|\b(\d{1,2})\s*(?:and|y/o and)\s*(?:single|married)\b",
    re.IGNORECASE,
)
_BIRTH_YEAR_RE = re.compile(
    r"\b(?:born|b\.?\s?o\.?\s?r\.?\s?n\.?)\s+(?:in\s+|:)?\s*"
    r"(19[5-9]\d|20(?:0\d|1\d|2[0-6]))\b",
    re.IGNORECASE,
)
_BIRTHDAY_RE = re.compile(
    r"\b(?:birthday|bday|born on)\s*(?:is|:|-)?\s*"
    r"(\d{1,2}(?:st|nd|rd|th)?\s+"
    r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z.]*)"
    r"|(?:birthday|bday)[^\d]{0,24}(\d{1,2})[/.-](\d{1,2})\b",
    re.IGNORECASE,
)
_OCCUPATION_RE = re.compile(
    r"\b(?:i'm|i am|im|work as|works as|working as|my job is|"
    r"i work (?:as|in)|profession(?:ally)? (?:i am|as)|job title(?: is)?|"
    r"by (?:day|trade|profession))\s+(?:an?\s+)?"
    r"((?:[a-z]+\s+)?"
    r"(?:student|engineer|developer|programmer|designer|doctor|nurse|"
    r"lawyer|teacher|professor|founder|ceo|entrepreneur|manager|"
    r"analyst|chef|artist|musician|writer|author|photographer|model|"
    r"athlete|farmer|pilot|soldier|mechanic|architect|accountant|"
    r"pharmacist|dentist|scientist|researcher|journalist|driver|"
    r"nurse practitioner|barber|tailor|carpenter|electrician|"
    r"retired|freelancer|consultant|streamer|influencer|"
    r"creator|youtuber|vlogger|tiktoker|editor|marketer|"
    r"copywriter))",
    re.IGNORECASE,
)
# Reversed form: "engineer by profession / designer by trade".
_OCCUPATION_SUFFIX_RE = re.compile(
    r"\b(student|engineer|developer|programmer|designer|doctor|nurse|"
    r"lawyer|teacher|professor|founder|ceo|entrepreneur|manager|"
    r"analyst|chef|artist|musician|writer|author|photographer|model|"
    r"athlete|farmer|pilot|soldier|mechanic|architect|accountant|"
    r"pharmacist|dentist|scientist|researcher|journalist|"
    r"freelancer|consultant|streamer|influencer)"
    r"\s+by\s+(?:day|trade|profession)\b",
    re.IGNORECASE,
)
_RELATIONSHIP_RE = re.compile(
    r"\bmy\s+(wife|husband|girlfriend|boyfriend|fiancée|fiancee|"
    r"fiance|partner|spouse|better half)\b"
    r"|\b(married|engaged)\s+to\b"
    r"|\b(?:mom|dad|mother|father|parent)\s+of\s+"
    r"(\d+|two|three|four|five|six|kids?|children|boys?|girls?)\b",
    re.IGNORECASE,
)
# Location: gazetteer matches plus explicit "based in / from / in <City>".
_LOCATION_PHRASE_RE = re.compile(
    r"\b(?:based in|located in|living in|from|in|📍)\s+"
    r"([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})\b"
)
_HANDLE_RE = re.compile(r"(?<![\w.+\-])@([A-Za-z0-9_]{4,32})\b")

# Compact world gazetteer (case-sensitive whole words).  Kept modest on
# purpose - it is a hint generator, not a geocoder.
CITIES: frozenset[str] = frozenset(
    """
    Lagos Abuja Accra Nairobi Kampala Kigala Dar-es-Salaam Addis-Ababa
    Johannesburg Cape-Town Durban Cairo Casablanca Tunis Algiers
    London Manchester Birmingham Glasgow Dublin Edinburgh Paris Lyon
    Marseille Madrid Barcelona Lisbon Porto Rome Milan Naples Berlin
    Hamburg Munich Amsterdam Rotterdam Brussels Vienna Zurich Geneva
    Prague Warsaw Budapest Bucharest Sofia Athens Istanbul Moscow
    Kiev Odessa Stockholm Oslo Copenhagen Helsinki Reykjavik
    New-York Los Angeles Chicago Houston Phoenix Philadelphia
    Dallas San-Diego San-Francisco Seattle Boston Miami Atlanta
    Denver Detroit Portland Las-Vegas Washington-Baltimore
    Toronto Vancouver Montreal Calgary Ottawa Winnipeg Quebec
    Mexico-City Guadalajara Monterrey Havana Panama-City Bogota
    Lima Santiago Buenos-Aires Sao-Paulo Rio-de-Janeiro Brasilia
    Caracas Quito Montevideo Asuncion
    Dubai Abu-Dhabi Doha Riyadh Jeddah Kuwait-City Muscat Bahrain
    Tehran Baghdad Amman Beirut Jerusalem Tel-Aviv
    Karachi Lahore Islamabad Delhi Mumbai Bangalore Bengaluru
    Hyderabad Chennai Kolkata Pune Ahmedabad Colombo Dhaka
    Kathmandu Islamabad Karachi
    Beijing Shanghai Shenzhen Guangzhou Chengdu Hangzhou Taipei
    Hong-Kong Macau Tokyo Osaka Kyoto Seoul Busan
    Singapore Kuala-Lumpur Jakarta Surabaya Manila Bangkok
    Hanoi Ho-Chi-Minh-City Phnom-Penh Vientiane Yangon
    Sydney Melbourne Brisbane Perth Adelaide Auckland Wellington
    Suva Port-Moresby
    """.split()
)

COUNTRIES: frozenset[str] = frozenset(
    """
    Nigeria Ghana Kenya Uganda Tanzania Ethiopia South-Africa Egypt
    Morocco Tunisia Algeria Cameroon Senegal Ivory-Cost Zimbabwe
    Zambia Rwanda Mozambique Morocco
    United-Kingdom England Scotland Wales Ireland France Spain
    Portugal Italy Germany Netherlands Belgium Austria Switzerland
    Denmark Sweden Norway Finland Poland Czech-Republic Slovakia
    Hungary Romania Bulgaria Greece Turkey Ukraine Russia Croatia
    Serbia
    United-States America Canada Mexico Cuba Jamaica Trinidad
    Colombia Peru Chile Argentina Brazil Venezuela Ecuador Bolivia
    Paraguay Uruguay Guatemala Costa-Rica Panama
    Saudi-Arabia UAE Qatar Kuwait Oman Bahrain Yemen Iraq Iran
    Israel Jordan Lebanon Syria
    India Pakistan Bangladesh Sri-L Nepal Bhutan Maldives
    China Japan South-Korea North-Korea Taiwan Mongolia
    Indonesia Malaysia Singapore Thailand Vietnam Philippines
    Cambodia Laos Myanmar Brunei
    Australia New-Zealand Papua-New-Guinea Fiji
    """.split()
)
_GAZETTEER: frozenset[str] = CITIES | COUNTRIES

_SENSITIVITY = {
    "full_name": SENSITIVITY_HIGH,
    "birth_year": SENSITIVITY_HIGH,
    "birthday": SENSITIVITY_MEDIUM,
    "age": SENSITIVITY_MEDIUM,
    "location": SENSITIVITY_MEDIUM,
    "relationship": SENSITIVITY_MEDIUM,
    "occupation": SENSITIVITY_LOW,
    "handle": SENSITIVITY_LOW,
}

_LABELS = {
    "full_name": "Full name",
    "birth_year": "Birth year",
    "birthday": "Birthday",
    "age": "Age",
    "location": "Location",
    "relationship": "Relationship",
    "occupation": "Occupation",
    "handle": "Associated handle",
}


@dataclass
class PIIItem:
    """One extracted personal-information fact."""

    kind: str
    value: str
    sources: list[str] = field(default_factory=list)
    count: int = 1
    confidence: str = "medium"   # high | medium | low
    sensitivity: str = SENSITIVITY_MEDIUM

    @property
    def label(self) -> str:
        return _LABELS.get(self.kind, self.kind)

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "label": self.label,
            "value": self.value,
            "sources": self.sources,
            "count": self.count,
            "confidence": self.confidence,
            "sensitivity": self.sensitivity,
        }


@dataclass
class PIIDossier:
    """Aggregated personal-info results for one profile."""

    items: list[PIIItem] = field(default_factory=list)
    texts_scanned: int = 0

    def by_kind(self, kind: str) -> list[PIIItem]:
        return [i for i in self.items if i.kind == kind]

    @property
    def high_sensitivity_count(self) -> int:
        return sum(1 for i in self.items
                   if i.sensitivity == SENSITIVITY_HIGH)

    @property
    def total_mentions(self) -> int:
        return sum(i.count for i in self.items)

    def as_dict(self) -> dict[str, Any]:
        return {
            "items": [i.as_dict() for i in self.items],
            "item_count": len(self.items),
            "total_mentions": self.total_mentions,
            "high_sensitivity_count": self.high_sensitivity_count,
            "texts_scanned": self.texts_scanned,
        }


class PersonalInfoScanner:
    """Regex-based personal-info extraction over public texts."""

    # Confidence rules ---------------------------------------------------
    _BIO_CONFIDENCE = "high"
    _MULTI_MENTION_CONFIDENCE = "high"
    _DEFAULT_CONFIDENCE = "medium"

    def scan(
        self,
        bio: str,
        captions: Iterable[str],
        self_handle: str = "",
    ) -> PIIDossier:
        """Scan biography + captions; returns the structured dossier."""
        dossier = PIIDossier()
        corpus: list[tuple[str, str]] = [("bio", bio or "")]
        for index, caption in enumerate(captions or [], start=1):
            if caption:
                corpus.append((f"caption#{index}", caption))
        dossier.texts_scanned = len(corpus)
        if not any(text for _src, text in corpus):
            return dossier

        # Accumulate: (kind, normalised value) -> [sources..., raw count]
        found: dict[tuple[str, str], dict[str, Any]] = {}

        def add(kind: str, value: str, source: str,
                confidence: str = "medium") -> None:
            value = " ".join(str(value).split())
            if not value:
                return
            key = (kind, value.lower())
            entry = found.setdefault(
                key, {"value": value, "sources": [], "count": 0,
                      "confidence": confidence}
            )
            entry["count"] += 1
            if source not in entry["sources"]:
                entry["sources"].append(source)
            # Confidence escalates: bio hit or repeat mentions => high.
            if source == "bio" or confidence == "high":
                entry["confidence"] = "high"
            elif entry["count"] >= 2:
                entry["confidence"] = "high"

        self_handle_l = (self_handle or "").lower()

        for source, text in corpus:
            if not text:
                continue
            self._scan_text(text, source, add, self_handle_l)

        for (kind, _), entry in found.items():
            dossier.items.append(
                PIIItem(
                    kind=kind,
                    value=entry["value"],
                    sources=entry["sources"],
                    count=entry["count"],
                    confidence=entry["confidence"],
                    sensitivity=_SENSITIVITY.get(
                        kind, SENSITIVITY_MEDIUM
                    ),
                )
            )

        # Stable, report-friendly ordering: sensitivity, then kind.
        order = {SENSITIVITY_HIGH: 0, SENSITIVITY_MEDIUM: 1,
                 SENSITIVITY_LOW: 2}
        dossier.items.sort(
            key=lambda i: (order.get(i.sensitivity, 3), i.kind, i.value)
        )
        log.info("PII dossier: %d item(s), %d high-sensitivity.",
                 len(dossier.items), dossier.high_sensitivity_count)
        return dossier

    # ------------------------------------------------------------------
    def _scan_text(self, text: str, source: str, add, self_handle: str
                   ) -> None:
        # Full name (requires first-person context + 2 capitalised words)
        for match in _NAME_CONTEXT_RE.finditer(text):
            name = match.group(1)
            if self_handle and name.lower().replace(" ", "") == self_handle:
                continue
            add("full_name", name, source, confidence="high")

        # Age
        for match in _AGE_RE.finditer(text):
            age = next(g for g in match.groups() if g)
            if 10 <= int(age) <= 99:
                add("age", age, source, confidence="high")

        # Birth year / birthday
        for match in _BIRTH_YEAR_RE.finditer(text):
            add("birth_year", match.group(1), source, confidence="high")
        for match in _BIRTHDAY_RE.finditer(text):
            if match.group(1):
                add("birthday", match.group(1).rstrip(".,;:!"),
                    source, confidence="high")
            elif match.group(2) and match.group(3):
                add("birthday", f"{match.group(2)}/{match.group(3)}",
                    source, confidence="high")

        # Occupation (context-guarded, both word orders)
        for match in _OCCUPATION_RE.finditer(text):
            add("occupation", match.group(1).lower(), source)
        for match in _OCCUPATION_SUFFIX_RE.finditer(text):
            add("occupation", match.group(1).lower(), source)

        # Relationship / family markers
        for match in _RELATIONSHIP_RE.finditer(text):
            marker = next(g for g in match.groups() if g)
            if match.group(1):          # my <partner>
                add("relationship", f"partner: {marker.lower()}",
                    source, confidence="high")
            elif match.group(2):         # married/engaged to
                add("relationship", marker.lower(), source,
                    confidence="high")
            else:                        # parent of <n>
                add("relationship", f"parent of {marker.lower()}",
                    source, confidence="high")

        # Locations: gazetteer (case-sensitive) + phrase patterns
        for city in _GAZETTEER:
            if re.search(rf"\b{re.escape(city)}\b", text):
                add("location", city.replace("-", " "), source)
        for match in _LOCATION_PHRASE_RE.finditer(text):
            place = match.group(1)
            # Only accept phrase hits that look like proper nouns and
            # are not generic English ("In The Middle"...).
            if place.split()[0].lower() in _GENERIC_WORDS:
                continue
            add("location", place, source)

        # Associated handles (skip the profile's own handle)
        for match in _HANDLE_RE.finditer(text):
            handle = match.group(1)
            if handle.lower() == self_handle:
                continue
            add("handle", f"@{handle}", source)


# Words that commonly follow prepositions but are not place names.
_GENERIC_WORDS = frozenset(
    """
    the a an my your our their his her this that these those what
    which who whom how why when where all any some no not new good
    great best top right left home town day night time way life
    love check link bio post posts page profile story highlight
    """.split()
)
