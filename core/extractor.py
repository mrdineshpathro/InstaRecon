"""
InstaRecon - advanced regex extraction (deep analysis).

Scans public biography text and recent public post captions for:

* hidden e-mail addresses
* phone numbers in international formats
* cryptocurrency wallet addresses (BTC, ETH, LTC, DOGE, TRX)
* Telegram handles / t.me links and WhatsApp (wa.me) links

Everything is local regex work - no external APIs, no paid services.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Iterable

log = logging.getLogger("instarecon.extractor")


# --------------------------------------------------------------------------
# Compiled patterns
# --------------------------------------------------------------------------
EMAIL_RE = re.compile(
    r"(?<![\w.+\-])"                       # avoid matching mid-token
    r"[a-zA-Z0-9._%+\-]+@"                 # local part
    r"(?:[a-zA-Z0-9\-]+\.)+"               # domain labels
    r"[a-zA-Z]{2,}"                        # TLD
    r"(?![\w\-])"
)

# International phone numbers: loose candidate match (optional '+country',
# any common separator/grouping) - candidates are validated by digit count
# in _clean_phones so formats like "+91 98765 43210" or "(080) 1234-5678"
# both survive while years and counters are filtered out.
PHONE_RE = re.compile(
    r"(?<!\w)"
    r"\+?"
    r"[\d\s().\-]{6,22}"                    # digits with common separators
    r"\d"                                   # must end on a digit
    r"(?:\s*(?:x|ext\.?|extension)\s*\d{1,5})?"  # optional extension
    r"(?!\w)"
)

_BASE58 = r"[a-km-zA-HJ-NP-Z1-9]"          # Bitcoin base58 alphabet
_BTC_RE = re.compile(
    rf"(?<![A-Za-z0-9])(?:bc1[a-z0-9]{{25,59}}|[13]{_BASE58}{{25,34}})"
    rf"(?![A-Za-z0-9])"
)
_ETH_RE = re.compile(r"(?<![A-Za-z0-9])0x[a-fA-F0-9]{40}(?![A-Za-z0-9])")
_LTC_RE = re.compile(
    rf"(?<![A-Za-z0-9])(?:ltc1[a-z0-9]{{25,59}}|[LM]{_BASE58}{{25,34}})"
    rf"(?![A-Za-z0-9])"
)
_DOGE_RE = re.compile(rf"(?<![A-Za-z0-9])D{_BASE58}{{32,34}}(?![A-Za-z0-9])")
_TRX_RE = re.compile(rf"(?<![A-Za-z0-9])T{_BASE58}{{33}}(?![A-Za-z0-9])")

_TELEGRAM_LINK_RE = re.compile(
    r"(?:https?://)?(?:t\.me|telegram\.me)/([A-Za-z0-9_]{4,32})",
    re.IGNORECASE,
)
_WHATSAPP_RE = re.compile(
    r"(?:https?://)?(?:wa\.me/|api\.whatsapp\.com/send/(?:\?|.*?[?&]phone=))"
    r"(\d{6,15})",
    re.IGNORECASE,
)
_WHATSAPP_PHONE_RE = re.compile(
    r"https?://api\.whatsapp\.com/send\?.*?phone=(\d{6,15})",
    re.IGNORECASE,
)
_TELEGRAM_WORD_RE = re.compile(r"telegram", re.IGNORECASE)
# Lookbehind prevents matching handles inside e-mail addresses
# (e.g. collab@example.com must not yield the "handle" "example").
_MENTION_RE = re.compile(r"(?<![\w.+\-])@([A-Za-z0-9_]{4,32})")


def _dedupe(items: Iterable[str]) -> list[str]:
    """Preserve order while removing duplicates (case-insensitive)."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        key = item.lower()
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


@dataclass
class ExtractionResult:
    """Everything harvested from the public texts."""

    emails: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)
    crypto: dict[str, list[str]] = field(default_factory=dict)
    telegram: list[str] = field(default_factory=list)
    whatsapp: list[str] = field(default_factory=list)
    texts_scanned: int = 0
    characters_scanned: int = 0

    @property
    def total_hits(self) -> int:
        return (
            len(self.emails)
            + len(self.phones)
            + sum(len(v) for v in self.crypto.values())
            + len(self.telegram)
            + len(self.whatsapp)
        )

    def as_dict(self) -> dict:
        return {
            "emails": self.emails,
            "phones": self.phones,
            "crypto": self.crypto,
            "telegram": self.telegram,
            "whatsapp": self.whatsapp,
            "texts_scanned": self.texts_scanned,
            "characters_scanned": self.characters_scanned,
            "total_hits": self.total_hits,
        }


class ContactCryptoExtractor:
    """Regex-based contact & cryptocurrency harvester (public text only)."""

    def extract(self, texts: Iterable[str | None]) -> ExtractionResult:
        """Scan every provided text and return the aggregated result."""
        result = ExtractionResult()
        corpus: list[str] = []

        for text in texts:
            if not text:
                continue
            corpus.append(text)
            result.texts_scanned += 1
            result.characters_scanned += len(text)

        joined = "\n".join(corpus)
        if not joined.strip():
            log.info("Extractor: no text to scan.")
            return result

        result.emails = _dedupe(self._clean_emails(joined))
        result.phones = _dedupe(self._clean_phones(joined))

        result.crypto = {
            "BTC": _dedupe(_BTC_RE.findall(joined)),
            "ETH": _dedupe(_ETH_RE.findall(joined)),
            "LTC": _dedupe(_LTC_RE.findall(joined)),
            "DOGE": _dedupe(_DOGE_RE.findall(joined)),
            "TRX": _dedupe(_TRX_RE.findall(joined)),
        }
        result.crypto = {k: v for k, v in result.crypto.items() if v}

        result.telegram = self._extract_telegram(corpus, joined)
        result.whatsapp = _dedupe(
            _WHATSAPP_RE.findall(joined) + _WHATSAPP_PHONE_RE.findall(joined)
        )

        log.info(
            "Extractor: %d hit(s) across %d text(s).",
            result.total_hits,
            result.texts_scanned,
        )
        return result

    # ------------------------------------------------------------------
    @classmethod
    def _clean_emails(cls, text: str) -> list[str]:
        emails = []
        for match in EMAIL_RE.finditer(text):
            email = match.group(0)
            # Reject URLs like info@example.com/path and image names.
            if "/" in email or "\\" in email:
                continue
            emails.append(email)
        return emails

    @classmethod
    def _clean_phones(cls, text: str) -> list[str]:
        """Validate candidate numbers: 8-15 digits when international
        ('+'), 10-15 digits for bare national numbers (E.164 maximum is
        15).  The digit-count gate filters years, post codes and other
        numeric noise picked up by the loose candidate pattern.
        """
        phones: list[str] = []
        for match in PHONE_RE.finditer(text):
            raw = match.group(0).strip()
            has_plus = raw.lstrip().startswith("+")
            # Exclude extension digits (e.g. "x99") from the count.
            main_number = re.split(
                r"\s*(?:x|ext\.?|extension)\s*\d{1,5}\s*$",
                raw, flags=re.IGNORECASE,
            )[0]
            digits = re.sub(r"\D", "", main_number)
            if has_plus and 8 <= len(digits) <= 15:
                phones.append("+" + digits)
            elif not has_plus and 10 <= len(digits) <= 15:
                phones.append(digits)
        return _dedupe(phones)

    @classmethod
    def _extract_telegram(cls, corpus: list[str], joined: str) -> list[str]:
        """Collect t.me links plus @handles that appear near 'telegram'."""
        handles = list(_TELEGRAM_LINK_RE.findall(joined))

        # Context-sensitive @mentions: only when 'telegram' is nearby.
        for text in corpus:
            for word_match in _TELEGRAM_WORD_RE.finditer(text):
                window = text[
                    max(0, word_match.start() - 60):
                    word_match.end() + 60
                ]
                handles.extend(_MENTION_RE.findall(window))
        return _dedupe(handles)
