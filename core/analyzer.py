"""
InstaRecon - local NLP & topic analysis (deep analysis).

Analyses the most recent public post captions entirely offline:

* top-10 most frequent non-stopwords (lightweight "topic modeling")
* sentiment polarity per caption and overall (TextBlob, with a built-in
  lexicon fallback so the module works even without NLTK corpora)
* most used emojis

No paid AI APIs are involved - only ``collections.Counter``, ``re``,
optional ``nltk`` stopwords and ``textblob``.
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

log = logging.getLogger("instarecon.analyzer")

# --------------------------------------------------------------------------
# Built-in stopword list (offline-first: no NLTK download required).
# NLTK's English stopword set is merged in automatically when available.
# --------------------------------------------------------------------------
STOPWORDS: frozenset[str] = frozenset(
    """
    a about above after again against all am an and any are aren't as at be
    because been before being below between both but by can can't cannot
    could couldn't did didn't do does doesn't doing don't down during each
    few for from further had hadn't has hasn't have haven't having he he'd
    he'll he's her here here's hers herself him himself his how how's i i'd
    i'll i'm i've if in into is isn't it it's its itself just let's me more
    most mustn't my myself no nor not of off on once only or other ought our
    ours ourselves out over own same shan't she she'd she'll she's should
    shouldn't so some such than that that's the their theirs them themselves
    then there there's these they they'd they'll they're they've this those
    through to too under until up very was wasn't we we'd we'll we're we've
    were weren't what what's when when's where where's which while who who's
    whom why why's with won't would wouldn't you you'd you'll you're you've
    your yours yourself yourselves get got go going gone make made like just
    really also one two see know want use using used new time day lot much
    still even back right now well thing things guys hey yeah yes
    """.split()
)


def _nltk_stopwords() -> frozenset[str]:
    """Best-effort merge of NLTK's English stopwords when installed."""
    try:
        from nltk.corpus import stopwords  # type: ignore

        return frozenset(stopwords.words("english"))
    except Exception:
        return frozenset()


# Variation selector / ZWJ joiners belong to the preceding emoji.
_VS16 = "\ufe0f"
_ZWJ = "\u200d"


def _split_emoji_run(run: str) -> list[str]:
    """Split a greedy emoji run into individual emoji tokens.

    ``"😍🔥"`` becomes ``["😍", "🔥"]`` while compound sequences such as
    family emojis (joined with ZWJ) or ``❤️`` (base + VS16) stay intact.
    """
    tokens: list[str] = []
    pending_join = False
    for char in run:
        if char == _VS16:
            if tokens:
                tokens[-1] += char
        elif char == _ZWJ:
            if tokens:
                tokens[-1] += char
            pending_join = True
        elif pending_join and tokens:
            tokens[-1] += char
            pending_join = False
        else:
            tokens.append(char)
    return tokens


# --------------------------------------------------------------------------
# Tokenisation / emoji patterns
# --------------------------------------------------------------------------
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z']+|\d+(?:\.\d+)?")

EMOJI_RE = re.compile(
    "["
    "\U0001F1E6-\U0001F1FF"   # flags
    "\U0001F300-\U0001F5FF"   # misc symbols & pictographs
    "\U0001F600-\U0001F64F"   # emoticons
    "\U0001F680-\U0001F6FF"   # transport & map
    "\U0001F700-\U0001F77F"
    "\U0001F780-\U0001F7FF"
    "\U0001F800-\U0001F8FF"
    "\U0001F900-\U0001F9FF"   # supplemental symbols
    "\U0001FA00-\U0001FA6F"
    "\U0001FA70-\U0001FAFF"
    "\u2600-\u26FF"           # misc symbols
    "\u2700-\u27BF"           # dingbats
    "\u2B00-\u2BFF"
    "\uFE0F"                  # variation selector
    "\u200D"                  # ZWJ
    "]+",
    flags=re.UNICODE,
)

# Simple offline lexicon used only if TextBlob is unavailable.
_POSITIVE = frozenset(
    "good great awesome amazing love loved loving excellent perfect "
    "beautiful happy joy nice cool best fantastic wonderful fun enjoy "
    "enjoyed thanks thank grateful blessed fire lit winning win success "
    "proud inspiring brilliant superb".split()
)
_NEGATIVE = frozenset(
    "bad terrible awful hate hated poor worst sad angry broken disgusting "
    "boring annoying fail failed failure scam ugly painful problem issues "
    "sorry regret disappointing depressing nasty".split()
)

POSITIVE_LABEL = "Positive"
NEGATIVE_LABEL = "Negative"
NEUTRAL_LABEL = "Neutral"
# |polarity| >= band => non-neutral.  TextBlob skews conservative on
# short captions, so a gentle 0.05 band keeps mild positivity readable.
_SENTIMENT_BAND = 0.05


@dataclass
class CaptionAnalysis:
    """Aggregated NLP results over the scanned captions."""

    caption_count: int = 0
    top_terms: list[tuple[str, int]] = field(default_factory=list)
    avg_polarity: float = 0.0
    sentiment_label: str = NEUTRAL_LABEL
    sentiment_counts: dict[str, int] = field(default_factory=dict)
    top_emojis: list[tuple[str, int]] = field(default_factory=list)
    total_words: int = 0
    unique_words: int = 0

    @property
    def positive_pct(self) -> float:
        return self._pct(POSITIVE_LABEL)

    @property
    def neutral_pct(self) -> float:
        return self._pct(NEUTRAL_LABEL)

    @property
    def negative_pct(self) -> float:
        return self._pct(NEGATIVE_LABEL)

    def _pct(self, label: str) -> float:
        total = sum(self.sentiment_counts.values()) or 1
        return 100.0 * self.sentiment_counts.get(label, 0) / total

    @staticmethod
    def classify(polarity: float) -> str:
        if polarity >= _SENTIMENT_BAND:
            return POSITIVE_LABEL
        if polarity <= -_SENTIMENT_BAND:
            return NEGATIVE_LABEL
        return NEUTRAL_LABEL

    def as_dict(self) -> dict:
        return {
            "caption_count": self.caption_count,
            "top_terms": self.top_terms,
            "avg_polarity": round(self.avg_polarity, 4),
            "sentiment_label": self.sentiment_label,
            "sentiment_counts": self.sentiment_counts,
            "positive_pct": round(self.positive_pct, 1),
            "neutral_pct": round(self.neutral_pct, 1),
            "negative_pct": round(self.negative_pct, 1),
            "top_emojis": self.top_emojis,
            "total_words": self.total_words,
            "unique_words": self.unique_words,
        }


class LocalCaptionAnalyzer:
    """Offline topic / sentiment / emoji analysis of public captions."""

    def __init__(self, top_n: int = 10) -> None:
        self.top_n = top_n
        # Merge built-in stopwords with NLTK's set when available.
        self.stopwords: frozenset[str] = STOPWORDS | _nltk_stopwords()

    # ------------------------------------------------------------------
    def analyze(self, captions: Iterable[str | None]) -> CaptionAnalysis:
        """Run the full local NLP pass over the provided captions."""
        texts = [c.strip() for c in captions if c and c.strip()]
        result = CaptionAnalysis(caption_count=len(texts))
        if not texts:
            log.info("Analyzer: no captions to analyse.")
            return result

        word_counter: Counter[str] = Counter()
        emoji_counter: Counter[str] = Counter()
        polarities: list[float] = []
        sentiment_counts: Counter[str] = Counter()

        for text in texts:
            # -- topics ---------------------------------------------------
            for token in _WORD_RE.findall(text.lower()):
                if token in self.stopwords or token.isdigit():
                    continue
                if len(token) < 2:
                    continue
                word_counter[token] += 1

            # -- emojis ---------------------------------------------------
            for run in EMOJI_RE.findall(text):
                emoji_counter.update(_split_emoji_run(run))

            # -- sentiment ------------------------------------------------
            polarity = self._polarity(text)
            polarities.append(polarity)
            sentiment_counts[CaptionAnalysis.classify(polarity)] += 1

        result.top_terms = word_counter.most_common(self.top_n)
        result.top_emojis = [
            (emo, count)
            for emo, count in emoji_counter.most_common(10)
            if emo not in ("\u200d", "\ufe0f")  # skip pure modifiers
        ][:10]
        result.total_words = sum(word_counter.values())
        result.unique_words = len(word_counter)

        if polarities:
            result.avg_polarity = sum(polarities) / len(polarities)
        result.sentiment_label = CaptionAnalysis.classify(
            result.avg_polarity
        )
        result.sentiment_counts = dict(sentiment_counts)

        log.info(
            "Analyzer: %d caption(s), top term '%s', sentiment %s.",
            result.caption_count,
            result.top_terms[0][0] if result.top_terms else "-",
            result.sentiment_label,
        )
        return result

    # ------------------------------------------------------------------
    @staticmethod
    def _polarity(text: str) -> float:
        """Return sentiment polarity in [-1, 1].

        Uses TextBlob's local lexicon (no network, no paid API).  Falls
        back to a tiny built-in positive/negative lexicon if TextBlob is
        missing or errors out.
        """
        try:
            from textblob import TextBlob  # type: ignore

            return float(TextBlob(text).sentiment.polarity)
        except Exception:
            words = set(_WORD_RE.findall(text.lower()))
            score = len(words & _POSITIVE) - len(words & _NEGATIVE)
            span = max(len(words), 1)
            return max(-1.0, min(1.0, score / span * 2))
