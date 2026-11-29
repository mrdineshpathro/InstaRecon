"""
InstaRecon - mention inner-circle network (deep analysis).

Extracts every @handle from the public bio + captions, drops the
profile's own username, and ranks who the account actually talks to:

* core      - mentioned on 3+ texts (the inner circle)
* regular   - mentioned on 2 texts
* one-off   - mentioned once

Each entry carries its sources, mention count, last-seen timestamp and
a short context snippet so the relationship can be judged by a human.
Purely lexical - this is a text-mention graph, not a verified social
graph.  No network calls.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

log = logging.getLogger("instarecon.mentions")

# Same lookbehind as the extractor: don't catch e-mails or URLs.
_HANDLE_RE = re.compile(r"(?<![\w.+\-])@([A-Za-z0-9._]{2,30})")

_TIER_CORE = "core"
_TIER_REGULAR = "regular"
_TIER_ONE_OFF = "one-off"
_NOTE = (
    "Lexical @mentions from public bio/captions only - a text-mention "
    "circle, not a verified social graph."
)


@dataclass
class HandleMention:
    """One mentioned handle with evidence."""

    handle: str
    count: int
    sources: list[str] = field(default_factory=list)
    tier: str = _TIER_ONE_OFF
    last_seen: str = ""
    context: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "count": self.count,
            "sources": self.sources,
            "tier": self.tier,
            "last_seen": self.last_seen,
            "context": self.context,
        }


@dataclass
class MentionReport:
    """Inner-circle mention result."""

    handles: list[HandleMention] = field(default_factory=list)
    unique: int = 0
    total: int = 0
    core_count: int = 0
    note: str = _NOTE

    def as_dict(self) -> dict[str, Any]:
        return {
            "handles": [h.as_dict() for h in self.handles],
            "unique": self.unique,
            "total": self.total,
            "core_count": self.core_count,
            "note": self.note,
        }


class MentionNetwork:
    """Builds the inner-circle @mention ranking."""

    # ------------------------------------------------------------------
    def analyse(
        self,
        parsed: dict[str, Any],
        limit: int = 40,
    ) -> MentionReport:
        self_handle = str(parsed.get("username") or "").lower()

        # (source_label, text) over bio + captions, newest first.
        texts: list[tuple[str, str, float]] = []
        bio = parsed.get("biography") or ""
        if bio.strip():
            texts.append(("bio", bio, 0.0))
        for index, post in enumerate(parsed.get("recent_captions") or []):
            caption = post.get("caption") or ""
            if caption.strip():
                texts.append(
                    (f"caption#{index + 1}", caption,
                     float(post.get("timestamp") or 0.0))
                )

        seen: dict[str, HandleMention] = {}
        total = 0
        for source, text, timestamp in texts:
            for match in _HANDLE_RE.finditer(text):
                handle = match.group(1).lower()
                if handle == self_handle or handle.startswith("."):
                    continue
                total += 1
                mention = seen.get(handle)
                if mention is None:
                    mention = HandleMention(handle=handle, count=0)
                    seen[handle] = mention
                mention.count += 1
                if source not in mention.sources:
                    mention.sources.append(source)
                if timestamp > 0:
                    when = datetime.fromtimestamp(
                        timestamp, tz=timezone.utc
                    ).strftime("%Y-%m-%d")
                    if when > mention.last_seen:
                        mention.last_seen = when
                        mention.context = self._context(text, match)
                elif not mention.context:
                    mention.context = self._context(text, match)

        report = MentionReport(total=total)
        ranked = sorted(
            seen.values(),
            key=lambda m: (-m.count, m.handle),
        )[:limit]
        for mention in ranked:
            mention.tier = (
                _TIER_CORE if mention.count >= 3
                else _TIER_REGULAR if mention.count == 2
                else _TIER_ONE_OFF
            )
        report.handles = ranked
        report.unique = len(seen)
        report.core_count = sum(
            1 for m in ranked if m.tier == _TIER_CORE
        )

        log.info(
            "Mentions: %d unique handle(s), %d mention(s), %d in the core.",
            report.unique, report.total, report.core_count,
        )
        return report

    # ------------------------------------------------------------------
    @staticmethod
    def _context(text: str, match: re.Match[str], pad: int = 34) -> str:
        lo = max(0, match.start() - pad)
        hi = min(len(text), match.end() + pad)
        fragment = " ".join(text[lo:hi].split())
        if lo > 0:
            fragment = "…" + fragment
        if hi < len(text):
            fragment = fragment + "…"
        return fragment[:110]
