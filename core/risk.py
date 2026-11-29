"""
InstaRecon - composite account risk score (deep analysis).

A fully local, explainable heuristic that grades how many *inauthentic /
scam-adjacent* signals a public profile exhibits.  No external lookups,
no paid threat feeds - every factor is arithmetic over data the scan
already collected, and every point is reported so the verdict can be
audited.

Scoring (0-100, higher = more suspicious):

* follow-for-follow ratio, degenerate engagement, posting cadence
* verification & published business contact reduce the score
* public contact/crypto leakage and risky bio links add to it
* risky bio keywords (giveaway/airdrop/forex ...) add to it

Bands:  LOW < 25  |  MODERATE 25-59  |  HIGH >= 60

The score is an OSINT *triage aid*, not a verdict on a person - always
corroborate before drawing conclusions.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger("instarecon.risk")

BAND_LOW = "LOW"
BAND_MODERATE = "MODERATE"
BAND_HIGH = "HIGH"

# Risky bio phrases (lower-cased, matched as substrings).  Kept narrow
# to avoid punishing ordinary influencer language.
RISKY_BIO_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (phrase, re.compile(re.escape(phrase), re.IGNORECASE))
    for phrase in (
        "giveaway",
        "airdrop",
        "forex",
        "guaranteed profit",
        "double your",
        "crypto signal",
        "click the link",
        "100% free",
        "send money to",
        "western union",
    )
]


@dataclass
class RiskFactor:
    """One auditable contributor to the score."""

    signal: str
    points: int  # positive = risk, negative = trust

    def as_dict(self) -> dict[str, Any]:
        return {"signal": self.signal, "points": self.points}


@dataclass
class RiskScore:
    """Composite risk result with band, verdict and factor breakdown."""

    score: int = 0
    band: str = BAND_LOW
    verdict: str = ""
    factors: list[RiskFactor] = field(default_factory=list)
    signals_checked: int = 0

    @property
    def band_color(self) -> str:
        return {
            BAND_LOW: "green",
            BAND_MODERATE: "yellow",
            BAND_HIGH: "red",
        }.get(self.band, "white")

    def as_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "band": self.band,
            "verdict": self.verdict,
            "factors": [f.as_dict() for f in self.factors],
            "signals_checked": self.signals_checked,
        }


class RiskCalculator:
    """Derives an explainable 0-100 risk score from scan results."""

    def calculate(
        self,
        parsed: dict[str, Any],
        extraction: dict[str, Any] | None = None,
        metrics: dict[str, Any] | None = None,
        link_scan: list[dict[str, Any]] | None = None,
    ) -> RiskScore:
        extraction = extraction or {}
        metrics = metrics or {}
        link_scan = link_scan or []

        factors: list[RiskFactor] = []
        checked = 0

        # -- audience authenticity ----------------------------------------
        checked += 1
        ratio = float(metrics.get("follow_ratio", 0.0) or 0.0)
        followers = int(parsed.get("followers", 0) or 0)
        following = int(parsed.get("following", 0) or 0)
        if followers == 0 and following >= 20:
            factors.append(RiskFactor(
                f"Following {following:,} with zero followers "
                f"(follow-for-follow extreme)", 25))
        elif ratio >= 2.0:
            factors.append(RiskFactor(
                f"Severe follow-for-follow ratio ({ratio:.2f})", 25))
        elif ratio >= 1.0:
            factors.append(RiskFactor(
                f"High follow ratio ({ratio:.2f})", 15))
        elif ratio >= 0.7:
            factors.append(RiskFactor(
                f"Elevated follow ratio ({ratio:.2f})", 8))

        # -- engagement anomalies -----------------------------------------
        checked += 1
        rate = float(metrics.get("engagement_rate", 0.0) or 0.0)
        sampled = int(metrics.get("posts_sampled", 0) or 0)
        if followers > 0 and sampled > 0:
            if rate < 0.5:
                factors.append(RiskFactor(
                    f"Very low engagement ({rate:.2f}%) - "
                    f"possible fake followers", 20))
            elif rate < 1.0:
                factors.append(RiskFactor(
                    f"Low engagement ({rate:.2f}%)", 10))
            elif rate > 25.0:
                factors.append(RiskFactor(
                    f"Abnormally high engagement ({rate:.2f}%) - "
                    f"engagement-pod signals", 10))
        elif followers > 0 and sampled == 0:
            factors.append(RiskFactor(
                "No sampled posts for engagement baseline", 8))

        # -- content presence / cadence -----------------------------------
        checked += 1
        post_count = int(parsed.get("posts", 0) or 0)
        if post_count == 0:
            factors.append(RiskFactor("Account has zero public posts", 10))

        checked += 1
        avg_days = float(metrics.get("avg_days_between_posts", 0.0) or 0.0)
        if sampled >= 10 and 0 < avg_days < 0.5:
            factors.append(RiskFactor(
                f"Machine-gun posting cadence (every {avg_days:.2f} d) "
                f"- automation signal", 8))

        # -- trust signals (negative points) -------------------------------
        checked += 1
        if parsed.get("is_verified"):
            factors.append(RiskFactor(
                "Platform-verified account (trust signal)", -15))

        checked += 1
        if parsed.get("business_email") or parsed.get("business_phone"):
            factors.append(RiskFactor(
                "Published business contact (accountable entity)",
                -5))

        # -- public exposure / leak signals --------------------------------
        checked += 1
        exposure = 0
        if extraction.get("emails"):
            exposure += 5
            factors.append(RiskFactor(
                f"Public e-mail exposure "
                f"({len(extraction['emails'])} found)", 5))
        if extraction.get("phones"):
            exposure += 8
            factors.append(RiskFactor(
                f"Public phone-number exposure "
                f"({len(extraction['phones'])} found)", 8))
        crypto_count = sum(len(v) for v in
                           (extraction.get("crypto") or {}).values())
        if crypto_count:
            exposure += 15
            factors.append(RiskFactor(
                f"Crypto wallet address(es) in public text "
                f"({crypto_count})", 15))
        if extraction.get("telegram") or extraction.get("whatsapp"):
            exposure += 8
            factors.append(RiskFactor(
                "Off-platform messaging handles (Telegram/WhatsApp)",
                8))
        # Cap the exposure cluster so it cannot dominate alone.
        if exposure > 25:
            excess = exposure - 25
            # reduce the last exposure factor(s) until within cap
            for f in reversed(factors):
                if excess <= 0:
                    break
                if not f.signal.startswith((
                    "Public e-mail", "Public phone", "Crypto wallet",
                    "Off-platform",
                )):
                    continue
                reduction = min(f.points, excess)
                f.points -= reduction
                excess -= reduction

        # -- risky links ----------------------------------------------------
        checked += 1
        link_points = 0
        flag_points = {
            "url-shortener": 10,
            "suspicious-tld": 12,
            "punycode-domain": 15,
            "ip-address-host": 10,
            "insecure-http": 3,
        }
        hit_flags: dict[str, int] = {}
        for item in link_scan:
            for flag in item.get("flags") or []:
                if flag in flag_points:
                    hit_flags[flag] = hit_flags.get(flag, 0) + 1
        for flag, points in sorted(
            hit_flags.items(), key=lambda kv: -flag_points[kv[0]]
        ):
            if link_points >= 25:
                break
            addition = min(flag_points[flag], 25 - link_points)
            link_points += addition
            factors.append(RiskFactor(
                f"Risky bio link flag '{flag}'", addition))

        # -- risky bio keywords ---------------------------------------------
        checked += 1
        bio = str(parsed.get("biography", "") or "")
        matched = [
            phrase for phrase, pattern in RISKY_BIO_PATTERNS
            if pattern.search(bio)
        ][:3]
        for phrase in matched:
            factors.append(RiskFactor(
                f"Risky bio phrase: “{phrase.lower()}”", 5))

        # -- finalise ---------------------------------------------------------
        # Drop factors neutralised by the exposure cap.
        factors = [f for f in factors if f.points != 0]
        raw = sum(f.points for f in factors)
        score = max(0, min(100, raw))
        band = (
            BAND_HIGH if score >= 60
            else BAND_MODERATE if score >= 25
            else BAND_LOW
        )
        verdict = {
            BAND_LOW: "Appears consistent with an authentic account.",
            BAND_MODERATE: (
                "Several anomaly signals present - manual review "
                "recommended."
            ),
            BAND_HIGH: (
                "Strong inauthentic / scam-adjacent indicators - "
                "treat with caution and corroborate."
            ),
        }[band]

        # Most impactful factors first (trust signals may be negative).
        factors.sort(key=lambda f: (-abs(f.points), f.signal))

        result = RiskScore(
            score=score,
            band=band,
            verdict=verdict,
            factors=factors,
            signals_checked=checked,
        )
        log.info("Risk score for @%s: %d (%s).",
                 parsed.get("username", "?"), score, band)
        return result
