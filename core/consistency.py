"""
InstaRecon - account integrity checks (deep analysis).

Two offline identity checks:

1. Language consistency - the bio and the captions are language-ID'd
   separately (reusing the persona engine's script/stopword detector).
   A mismatch is common on multilingual accounts, but a sudden shift
   can also indicate a recycled / bought / hijacked handle.

2. Identity markers - textual self-descriptions that change how the
   profile should be read: fan pages, backup/clone accounts, parody
   or roleplay labels, unofficial disclaimers, rebrands.  These are
   reported as markers with evidence, never as accusations.

No network calls, no paid APIs.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any

from core.persona import PersonaAnalyzer

log = logging.getLogger("instarecon.consistency")

# (id, label, severity, regex) - applied to full_name + biography.
_IDENTITY_MARKERS: tuple[tuple[str, str, str, str], ...] = (
    ("identity.fan-page", "Fan page / fan account", "low",
     r"fan\s*(?:page|account|club|\bof\b)|fan\s+of\s+@[A-Za-z0-9._]+"),
    ("identity.backup", "Backup / secondary account", "low",
     r"backup\s+(?:account|profile|id|page|account\s+of)"
     r"|second\s+(?:official\s+)?account|alternate\s+account"),
    ("identity.clone", "Clone / duplicate account", "medium",
     r"\bclone\b|duplicate\s+(?:account|profile)"),
    ("identity.unofficial", "Unofficial account", "medium",
     r"\bunofficial\b"),
    ("identity.parody", "Parody / roleplay account", "info",
     r"\bparody\b|\broleplay\b"),
    ("identity.disclaimer", "Not-affiliated disclaimer", "info",
     r"not\s+(?:affiliated|associated)\s+(?:with|to)"
     r"|this\s+is\s+not\s+the\s+official"),
    ("identity.rebrand", "Renamed / formerly-known-as", "info",
     r"formerly\s+(?:known\s+as|called)|new\s+(?:name|handle)\s+alert"),
    ("identity.takeover", "Account hand-over notice", "info",
     r"taking\s+over\s+(?:this\s+)?account|new\s+(?:owner|admin)\s+of"
     r"|account\s+(?:taken\s+over|transferred)"),
)

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
_BAND_BY_MAX = {0: "NONE", 1: "LOW", 2: "MODERATE", 3: "HIGH"}


@dataclass
class IntegrityReport:
    """Language-consistency + identity-marker result."""

    bio_language: str = "unknown"
    captions_language: str = "unknown"
    language_verdict: str = "insufficient"   # match | different | insufficient
    language_detail: str = ""
    identity_flags: list[dict[str, str]] = field(default_factory=list)
    band: str = "NONE"
    summary: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "language": {
                "bio": self.bio_language,
                "captions": self.captions_language,
                "verdict": self.language_verdict,
                "detail": self.language_detail,
            },
            "identity_flags": self.identity_flags,
            "band": self.band,
            "summary": self.summary,
        }


class IntegrityChecker:
    """Runs the identity/language consistency checks."""

    # ------------------------------------------------------------------
    def check(
        self,
        parsed: dict[str, Any],
        persona: dict[str, Any] | None = None,
    ) -> IntegrityReport:
        report = IntegrityReport()
        self._language(parsed, report)
        self._identity(parsed, report)

        worst = 0
        for flag in report.identity_flags:
            worst = max(worst, _SEVERITY_RANK.get(flag["severity"], 0))
        report.band = _BAND_BY_MAX[worst]

        bits = []
        if report.identity_flags:
            bits.append(
                f"{len(report.identity_flags)} identity marker(s) present"
            )
        else:
            bits.append("no identity markers found")
        if report.language_verdict == "different":
            bits.append("bio/caption languages differ")
        elif report.language_verdict == "match":
            bits.append(f"language consistent ({report.bio_language})")
        else:
            bits.append("language undetermined on one or both sides")
        report.summary = "; ".join(bits) + "."

        log.info(
            "Integrity: language=%s, %d flag(s), band=%s.",
            report.language_verdict, len(report.identity_flags),
            report.band,
        )
        return report

    # ------------------------------------------------------------------
    @staticmethod
    def _language(parsed: dict[str, Any], report: IntegrityReport) -> None:
        bio = (parsed.get("biography") or "").strip()
        captions = " ".join(
            (p.get("caption") or "").strip()
            for p in parsed.get("recent_captions") or []
        ).strip()

        bio_profile = PersonaAnalyzer._detect_language(bio)
        cap_profile = PersonaAnalyzer._detect_language(captions)
        report.bio_language = bio_profile.primary
        report.captions_language = cap_profile.primary

        bio_known = bio_profile.primary != "unknown"
        cap_known = cap_profile.primary != "unknown"
        if bio_known and cap_known:
            if bio_profile.primary == cap_profile.primary:
                report.language_verdict = "match"
                report.language_detail = (
                    f"bio and captions both read as "
                    f"{bio_profile.primary}."
                )
            else:
                report.language_verdict = "different"
                report.language_detail = (
                    f"bio reads as {bio_profile.primary} while captions "
                    f"read as {cap_profile.primary} - could be "
                    f"multilingual, recycled or shifted audience."
                )
                report.identity_flags.append({
                    "id": "identity.language-shift",
                    "label": "Bio/caption language shift",
                    "severity": "info",
                    "evidence": report.language_detail,
                })
        else:
            report.language_verdict = "insufficient"
            report.language_detail = (
                "Not enough words on one or both sides "
                f"(bio={bio_profile.primary}, "
                f"captions={cap_profile.primary})."
            )

    # ------------------------------------------------------------------
    @staticmethod
    def _identity(parsed: dict[str, Any], report: IntegrityReport) -> None:
        haystacks = [
            ("full_name", parsed.get("full_name") or ""),
            ("bio", parsed.get("biography") or ""),
        ]
        compiled = [
            (rid, label, severity, re.compile(pattern, re.IGNORECASE))
            for rid, label, severity, pattern in _IDENTITY_MARKERS
        ]
        for rid, label, severity, pattern in compiled:
            for source, text in haystacks:
                match = pattern.search(text or "")
                if match:
                    fragment = " ".join(
                        text[max(0, match.start() - 30):
                             min(len(text), match.end() + 30)].split()
                    )
                    report.identity_flags.append({
                        "id": rid,
                        "label": label,
                        "severity": severity,
                        "evidence": f"{source}: …{fragment}…",
                    })
                    break
