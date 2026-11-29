"""
InstaRecon - persona & geo intelligence (deep analysis).

Local, deterministic analysis of the account's public posts that turns
timestamps and text into *heuristic* geographic/persona signals:

* **Location frequency** - which places the owner mentions most
  (reuses the pii gazetteer + phrase patterns)
* **Language profile** - stopword/script based language ID across 14
  languages, with a confidence margin (no external translation APIs)
* **Timezone fit** - shifts every post's UTC timestamp across candidate
  UTC offsets (-12:00 .. +14:00, half-hour steps) and scores how much
  of the posting activity lands inside a plausible waking window
  (06:00-23:59 local).  Best-fitting offsets are reported with an
  activity histogram.

All outputs are *hints derived from public posts* - people travel,
schedule posts, and cross-post from other tools, so results must never
be presented as verified facts (the UI says so explicitly).
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from core.pii import _GAZETTEER, _LOCATION_PHRASE_RE, _GENERIC_WORDS

log = logging.getLogger("instarecon.persona")

# --------------------------------------------------------------------------
# Language detection (offline)
# --------------------------------------------------------------------------
_SCRIPT_LANGUAGES: list[tuple[str, re.Pattern[str]]] = [
    ("Hindi", re.compile(r"[ऀ-ॿ]")),
    ("Arabic", re.compile(r"[؀-ۿ]")),
    ("Russian", re.compile(r"[Ѐ-ӿ]")),
    ("Chinese", re.compile(r"[一-鿿]")),
    ("Japanese", re.compile(r"[぀-ヿ]")),
    ("Korean", re.compile(r"[가-힯]")),
]

_STOPWORDS: dict[str, frozenset[str]] = {
    "English": frozenset(
        """the and you that for with this have from are was were will
        would there their what about which when your been has had not
        but they all can one out do get like just know time people
        into good some could them see other than then now look only
        come its over think also back after use two how our work
        first well way even new want because any these give day most
        us a an in on at to of is it be am i we he she his her
        here no or if very under before while being does did done
        who whom why""".split()
    ),
    "Spanish": frozenset(
        """que de la el en y a los del se las por un para con no una
        su al lo como mas pero sus le ya o este si porque esta entre
        cuando muy sin sobre tambien me hasta hay donde quien desde
        todo nos durante todos uno les ni contra otros ese eso ante
        ellos e esto mi antes algunos qué unos yo otro otras otra
        él tanto esa estos mucho quienes nada muchos cual poco ella
        estar estas algunas algo nosotros""".split()
    ),
    "French": frozenset(
        """le la les des une un et en de du que qui dans ce il ne pas
        je nous vous ils avec pour sur se pas plus par tout cette
        sont comme mais ou quoi dont moi tes sont été être faire cela
        cette entre après aussi leur lui avez ont très bien sans
        encore tous ceux notre votre leurs quelque""".split()
    ),
    "German": frozenset(
        """der die das und ist nicht mit ein eine auf für den von zu
        sich auch noch im dem aus er hat dass sie ist an werden bei
        einer um sind nach wie über einer oder aber vor zur bis mehr
        durch man sein wird schon wenn habe seine mark ihre dann
        unter wir soll ich kein""".split()
    ),
    "Portuguese": frozenset(
        """de a o que e do da em um para com não os uma os as por
        mais as como mas ao ele das à seu sua ou quando muito nos
        já está eu também só pelo pela até isso ela entre era depois
        sem mesmo aos seus quem nas me esse eles você essa num nem
        nós na""".split()
    ),
    "Italian": frozenset(
        """il lo la i gli le di del della dei delle un uno una e o ma
        che per con non si sono io tu lui lei noi voi loro mi ti ci
        vi più anche dopo questo quella come quando dove perché
        tutto questa ogni suo mia""".split()
    ),
    "Dutch": frozenset(
        """de het een van en in is op te dat die voor met niet aan
        er om had aan bij maar wat toen of had ook naar wel dan
        uit meer diep deze""".split()
    ),
    "Turkish": frozenset(
        """bir ve bu için ile gibi ama çok daha en sonra göre on
        değil mi ne şu da de ki ya da""".split()
    ),
    "Indonesian": frozenset(
        """yang dan di ke dari untuk dengan ini itu tidak ada pada
        akan saya juga karena aku kamu mereka kita adalah dapat
        seperti dalam saat sudah lebih""".split()
    ),
    "Hindi": frozenset(
        """के की को है और में से पर एक यह था कि नहीं भी तो या अपने
        वह अब तक बहुत किया गया इस लिए अगर हुआ वह उसे तो""".split()
    ),
    "Arabic": frozenset(
        """في من على إلى عن مع هذا هذه ذلك كما أيضا أو لكن قد كل
        عندما حيث بين دون قبل بعد""".split()
    ),
    "Russian": frozenset(
        """и в не на я что он с а это то все она так его но да ты к
        у же вы за бы по только ее мне было вот от меня о из ему
        теперь когда даже ну ли если уже или ни быть был него до
        вас нибудь опять уж вам ведь там потом себя ничего ей может
        они тут где есть надо ней для мы тебя их чем была сам чтоб
        без будто чего раз тоже себе под будет ж тогда кто этот того
        потому этого какой совсем ним здесь этом один почти мой тем
        чтобы нее сейчас были куда зачем всех никогда можно при
        наконец два другой хоть после над больше тот через эти нас
        про всего них какая много разве три эту моя впрочем хорошо
        свою этой перед иногда лучше чуть том нельзя такой им более
    """.split()
    ),
}

# Fallback language detection for Latin-script text without stopword
# hits: rare-letter fingerprints (very rough, only used as tiebreak).
_PRIMARY_WORDS_MIN = 8  # below this we report "unknown"


@dataclass
class LanguageProfile:
    primary: str = "unknown"
    confidence: float = 0.0
    distribution: list[tuple[str, float]] = field(default_factory=list)
    words_analysed: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "primary": self.primary,
            "confidence": round(self.confidence, 3),
            "distribution": [
                {"language": lang, "share": round(share, 3)}
                for lang, share in self.distribution
            ],
            "words_analysed": self.words_analysed,
        }


# --------------------------------------------------------------------------
# Timezone fitting
# --------------------------------------------------------------------------
_WAKING_START = 6    # local hour (inclusive)
_WAKING_END = 24     # local hour (exclusive)
_MIN_POSTS_FOR_TZ = 6
_HALF_HOURS: list[float] = [
    round(-12 + 0.5 * i, 1) for i in range(0, 53)  # -12.0 .. +14.0
]

# Representative cities per UTC offset (display aid only).
_OFFSET_LABELS: dict[float, str] = {
    -8.0: "UTC-8 (Los Angeles/Vancouver)",
    -7.0: "UTC-7 (Denver/Phoenix)",
    -6.0: "UTC-6 (Chicago/Mexico City)",
    -5.0: "UTC-5 (New York/Toronto)",
    -4.0: "UTC-4 (Halifax/Santiago)",
    -3.0: "UTC-3 (Sao Paulo/Buenos Aires)",
    0.0: "UTC±0 (London/Lisbon/Accra)",
    1.0: "UTC+1 (Lagos/Berlin/Paris)",
    2.0: "UTC+2 (Cairo/Athens/Johannesburg)",
    3.0: "UTC+3 (Moscow/Istanbul/Nairobi)",
    3.5: "UTC+3:30 (Tehran)",
    4.0: "UTC+4 (Dubai/Baku)",
    4.5: "UTC+4:30 (Kabul)",
    5.0: "UTC+5 (Karachi/Tashkent)",
    5.5: "UTC+5:30 (Delhi/Mumbai/Bangalore)",
    5.75: "UTC+5:45 (Kathmandu)",
    6.0: "UTC+6 (Dhaka/Almaty)",
    7.0: "UTC+7 (Bangkok/Jakarta)",
    8.0: "UTC+8 (Beijing/Singapore/Perth)",
    9.0: "UTC+9 (Tokyo/Seoul)",
    9.5: "UTC+9:30 (Adelaide/Darwin)",
    10.0: "UTC+10 (Sydney/Melbourne)",
    11.0: "UTC+11 (Noumea/Vladivostok)",
    12.0: "UTC+12 (Auckland/Fiji)",
}


@dataclass
class TimezoneFit:
    offset: float
    fit: float                 # 0..1 share of posts inside waking window
    label: str = ""
    local_start: int = 0       # earliest waking-window activity hour
    local_end: int = 0         # latest activity hour (local)

    @property
    def fit_pct(self) -> float:
        """Waking-window fit as a percentage (0-100)."""
        return round(self.fit * 100, 1)

    @property
    def local_activity(self) -> str:
        """Local-hour span of observed posting activity, e.g. '08-20'."""
        return f"{self.local_start:02d}-{self.local_end:02d}"

    @property
    def offset_label(self) -> str:
        if self.label:
            return self.label
        sign = "+" if self.offset >= 0 else "-"
        abs_off = abs(self.offset)
        hours = int(abs_off)
        minutes = int(round((abs_off - hours) * 60))
        return f"UTC{sign}{hours:02d}:{minutes:02d}"

    @property
    def offset_text(self) -> str:
        sign = "+" if self.offset >= 0 else "-"
        abs_off = abs(self.offset)
        hours = int(abs_off)
        minutes = int(round((abs_off - hours) * 60))
        return f"UTC{sign}{hours:02d}:{minutes:02d}"

    def as_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "offset_text": self.offset_text,
            "label": self.label or self.offset_label,
            "fit": round(self.fit, 3),
            "fit_pct": round(self.fit * 100, 1),
            "local_activity": f"{self.local_start:02d}-{self.local_end:02d}",
        }


@dataclass
class PersonaProfile:
    """Combined geo/language/timezone intelligence result."""

    locations: list[tuple[str, int]] = field(default_factory=list)
    language: LanguageProfile = field(default_factory=LanguageProfile)
    timezone_fits: list[TimezoneFit] = field(default_factory=list)
    activity_histogram_utc: list[int] = field(
        default_factory=lambda: [0] * 24
    )
    posts_analysed: int = 0
    note: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "locations": [
                {"place": place, "count": count}
                for place, count in self.locations
            ],
            "language": self.language.as_dict(),
            "timezone_fits": [t.as_dict() for t in self.timezone_fits],
            "activity_histogram_utc": self.activity_histogram_utc,
            "posts_analysed": self.posts_analysed,
            "note": self.note,
        }


class PersonaAnalyzer:
    """Offline persona/geo analysis over public posts."""

    # ------------------------------------------------------------------
    def analyze(
        self,
        captions: list[dict[str, Any]],
        bio: str = "",
    ) -> PersonaProfile:
        texts = [str(c.get("caption") or "") for c in captions or []]
        profile = PersonaProfile()
        profile.posts_analysed = sum(
            1 for c in captions or [] if float(c.get("timestamp") or 0) > 0
        )

        # 1. Locations (bio + captions) -----------------------------------
        profile.locations = self._locations(
            [bio or ""] + texts
        )

        # 2. Language ------------------------------------------------------
        profile.language = self._detect_language(
            " ".join(t for t in texts if t)
        )

        # 3. Timezone fit ---------------------------------------------------
        fits, hist, note = self._timezone_fits(captions or [])
        profile.timezone_fits = fits
        profile.activity_histogram_utc = hist
        profile.note = note

        log.info(
            "Persona: %d location(s), language=%s, %d TZ candidate(s), "
            "%d posts.",
            len(profile.locations), profile.language.primary,
            len(fits), profile.posts_analysed,
        )
        return profile

    # ------------------------------------------------------------------
    @staticmethod
    def _locations(texts: list[str]) -> list[tuple[str, int]]:
        """Frequency-ranked places across all texts."""
        counter: Counter[str] = Counter()
        for text in texts:
            if not text:
                continue
            seen_in_text: set[str] = set()
            for city in _GAZETTEER:
                if re.search(rf"\b{re.escape(city)}\b", text):
                    place = city.replace("-", " ")
                    if place not in seen_in_text:
                        counter[place] += 1
                        seen_in_text.add(place)
            for match in _LOCATION_PHRASE_RE.finditer(text):
                place = " ".join(match.group(1).split())
                if place.split()[0].lower() in _GENERIC_WORDS:
                    continue
                if place not in seen_in_text:
                    counter[place] += 1
                    seen_in_text.add(place)
        return counter.most_common(8)

    # ------------------------------------------------------------------
    @classmethod
    def _detect_language(cls, text: str) -> LanguageProfile:
        """Script-first, stopword-second language identification."""
        profile = LanguageProfile()
        stripped = text.strip()
        if not stripped:
            return profile

        # Script-based languages are unambiguous - decide first.
        for name, pattern in _SCRIPT_LANGUAGES:
            hits = len(pattern.findall(stripped))
            if hits >= 5:
                profile.primary = name
                profile.confidence = min(0.99, 0.6 + hits / 200)
                profile.distribution = [(name, 1.0)]
                profile.words_analysed = len(stripped.split())
                return profile

        words = re.findall(r"[a-zA-Zà-öø-ÿ']+", stripped.lower())
        profile.words_analysed = len(words)
        if len(words) < _PRIMARY_WORDS_MIN:
            profile.primary = "unknown"
            return profile

        scores: dict[str, int] = {}
        for lang, stops in _STOPWORDS.items():
            hits = sum(1 for w in words if w in stops)
            if hits:
                scores[lang] = hits
        if not scores:
            profile.primary = "unknown"
            return profile

        ranked = sorted(scores.items(), key=lambda kv: -kv[1])
        primary, top_hits = ranked[0]
        second_hits = ranked[1][1] if len(ranked) > 1 else 0
        profile.primary = primary
        # Confidence = dominance of the winner over the runner-up.
        profile.confidence = max(
            0.5, min(0.99, top_hits / (top_hits + second_hits + 1) + 0.4)
        )
        total = sum(scores.values()) or 1
        profile.distribution = [
            (lang, hits / total) for lang, hits in ranked[:4]
        ]
        return profile

    # ------------------------------------------------------------------
    @classmethod
    def _timezone_fits(
        cls, captions: list[dict[str, Any]]
    ) -> tuple[list[TimezoneFit], list[int], str]:
        """Score candidate UTC offsets against a waking-window model."""
        hours: list[int] = []
        for caption in captions:
            ts = float(caption.get("timestamp") or 0)
            if ts <= 0:
                continue
            try:
                dt = datetime.fromtimestamp(ts, tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                continue
            hours.append(dt.hour)

        histogram = [0] * 24
        for h in hours:
            histogram[h] += 1

        if len(hours) < _MIN_POSTS_FOR_TZ:
            return [], histogram, (
                f"Not enough timestamped posts "
                f"({len(hours)}/{_MIN_POSTS_FOR_TZ}) for timezone "
                "estimation."
            )

        fits: list[TimezoneFit] = []
        for offset in _HALF_HOURS:
            waking = 0
            local_hours: list[int] = []
            for h in hours:
                local = int((h + offset) % 24)
                local_hours.append(local)
                if _WAKING_START <= local < _WAKING_END:
                    waking += 1
            fit = waking / len(hours)
            # Activity span (local) for the display column.
            local_hours.sort()
            fits.append(
                TimezoneFit(
                    offset=offset,
                    fit=fit,
                    label=_OFFSET_LABELS.get(offset, ""),
                    local_start=local_hours[0],
                    local_end=local_hours[-1],
                )
            )

        # Primary key: waking-window fit.  Perfect ties are common
        # (any offset keeping all posts inside 06-24 works), so break
        # them with a gentle circadian prior: real human activity tends
        # to centre around 13:00-15:00 local.
        def _center(f: TimezoneFit) -> float:
            return (f.local_start + f.local_end) / 2

        fits.sort(
            key=lambda f: (-f.fit, abs(_center(f) - 14.0), f.offset)
        )
        # Keep the best fit plus neighbours that are clearly competitive
        # (within 5 points) but at least 1h apart for readability.
        top: list[TimezoneFit] = [fits[0]]
        for candidate in fits[1:]:
            if len(top) >= 3:
                break
            if fits[0].fit - candidate.fit > 0.05:
                continue
            if any(abs(candidate.offset - t.offset) < 1.0 for t in top):
                continue
            top.append(candidate)

        note = (
            f"Based on {len(hours)} public post timestamps; heuristic "
            "only - travel and scheduled posts can skew this."
        )
        return top, histogram, note
