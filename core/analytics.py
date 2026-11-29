"""
InstaRecon - content analytics (deep analysis).

Pure offline analysis over the fetched public post list:

* Posting heatmap  - day-of-week x hour-of-week grid (UTC) with peak
  slots, night-shift share and weekend share.
* Engagement timeline - per-post like/comment series with rolling
  trend (rising / steady / falling), spike detection and a
  consistency index (coefficient of variation of likes).
* Hashtag performance - frequency plus like-lift of every hashtag that
  appears on 2+ posts (posts with the tag vs. posts without it).

No network calls, no paid APIs.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from core.indicators import SPAM_TAGS

log = logging.getLogger("instarecon.analytics")

DAY_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_TREND_UP = 15.0    # % growth needed to call it "rising"
_TREND_DOWN = -15.0  # % drop needed to call it "falling"
_SPIKE_FACTOR = 5.0  # top post must beat median likes by this factor
_MIN_HASHTAG_POSTS = 2
_NOTE = (
    "Computed locally from the fetched public posts (UTC buckets); "
    "small samples make trends indicative only."
)


@dataclass
class ContentReport:
    """Structured content-analytics result."""

    posts_analysed: int = 0
    # grid[weekday][hour] - weekday 0 = Monday (UTC).
    heatmap: list[list[int]] = field(
        default_factory=lambda: [[0] * 24 for _ in range(7)]
    )
    best_slots: list[dict[str, Any]] = field(default_factory=list)
    night_share: float = 0.0
    weekend_share: float = 0.0
    peak_day: str = ""
    peak_hour: int = -1

    engagement: dict[str, Any] = field(default_factory=dict)
    hashtags: list[dict[str, Any]] = field(default_factory=list)
    spam_tags: list[str] = field(default_factory=list)
    note: str = _NOTE

    def as_dict(self) -> dict[str, Any]:
        return {
            "posts_analysed": self.posts_analysed,
            "heatmap": {
                "days": list(DAY_NAMES),
                "grid": self.heatmap,
                "best_slots": self.best_slots,
                "peak_day": self.peak_day,
                "peak_hour": self.peak_hour,
                "night_share": round(self.night_share, 3),
                "weekend_share": round(self.weekend_share, 3),
            },
            "engagement": self.engagement,
            "hashtags": self.hashtags,
            "spam_tags": self.spam_tags,
            "note": self.note,
        }


class ContentAnalytics:
    """Computes heatmap, engagement trend and hashtag lift."""

    # ------------------------------------------------------------------
    def analyse(
        self,
        parsed: dict[str, Any],
    ) -> ContentReport:
        posts = [
            p for p in (parsed.get("recent_captions") or [])
            if float(p.get("timestamp") or 0) > 0
        ]
        report = ContentReport(posts_analysed=len(posts))
        if not posts:
            report.note = "No timestamped posts in the sample - analytics skipped."
            return report

        self._heatmap(posts, report)
        self._engagement(posts, parsed, report)
        self._hashtags(posts, report)

        log.info(
            "Content analytics: %d posts, peak %s %02d:00, %d hashtag(s).",
            report.posts_analysed, report.peak_day or "?",
            report.peak_hour if report.peak_hour >= 0 else 0,
            len(report.hashtags),
        )
        return report

    # ------------------------------------------------------------------
    @staticmethod
    def _heatmap(posts: list[dict[str, Any]], report: ContentReport) -> None:
        for post in posts:
            moment = datetime.fromtimestamp(
                float(post["timestamp"]), tz=timezone.utc
            )
            report.heatmap[moment.weekday()][moment.hour] += 1

        # Peak day / hour by total volume.
        day_totals = [sum(row) for row in report.heatmap]
        peak_day_index = max(range(7), key=lambda d: day_totals[d])
        hour_totals = [
            sum(report.heatmap[d][h] for d in range(7)) for h in range(24)
        ]
        report.peak_day = DAY_NAMES[peak_day_index]
        report.peak_hour = max(range(24), key=lambda h: hour_totals[h])

        # Top-3 individual cells (day, hour) with at least one post.
        cells: list[tuple[int, int, int]] = []
        for day in range(7):
            for hour in range(24):
                count = report.heatmap[day][hour]
                if count:
                    cells.append((count, day, hour))
        cells.sort(key=lambda c: (-c[0], c[1], c[2]))
        report.best_slots = [
            {
                "day": DAY_NAMES[day],
                "day_index": day,
                "hour": hour,
                "count": count,
            }
            for count, day, hour in cells[:3]
        ]

        total = len(posts)
        night = sum(
            1 for p in posts
            if datetime.fromtimestamp(
                float(p["timestamp"]), tz=timezone.utc
            ).hour in range(0, 6)
        )
        weekend = sum(
            1 for p in posts
            if datetime.fromtimestamp(
                float(p["timestamp"]), tz=timezone.utc
            ).weekday() >= 5
        )
        report.night_share = night / total
        report.weekend_share = weekend / total

    # ------------------------------------------------------------------
    @staticmethod
    def _engagement(
        posts: list[dict[str, Any]],
        parsed: dict[str, Any],
        report: ContentReport,
    ) -> None:
        ordered = sorted(posts, key=lambda p: float(p["timestamp"]))
        likes = [int(p.get("likes") or 0) for p in ordered]
        comments = [int(p.get("comments") or 0) for p in ordered]
        n = len(ordered)
        avg_likes = sum(likes) / n
        avg_comments = sum(comments) / n
        sorted_likes = sorted(likes)
        median_likes = sorted_likes[n // 2]

        # Trend: older half vs. newer half mean likes.
        half = max(n // 2, 1)
        older = likes[:half] if n > 1 else likes
        newer = likes[-half:] if n > 1 else likes
        older_mean = sum(older) / len(older)
        newer_mean = sum(newer) / len(newer)
        if older_mean > 0:
            trend_pct = (newer_mean - older_mean) / older_mean * 100.0
        else:
            trend_pct = 100.0 if newer_mean > 0 else 0.0
        if n < 4:
            trend = "insufficient"
        elif trend_pct >= _TREND_UP:
            trend = "rising"
        elif trend_pct <= _TREND_DOWN:
            trend = "falling"
        else:
            trend = "steady"

        # Spike detection.
        spike: dict[str, Any] | None = None
        if n >= 5 and median_likes > 0:
            top = max(likes)
            if top >= _SPIKE_FACTOR * median_likes:
                index = likes.index(top)
                moment = datetime.fromtimestamp(
                    float(ordered[index]["timestamp"]), tz=timezone.utc
                )
                spike = {
                    "date": moment.strftime("%Y-%m-%d"),
                    "likes": top,
                    "ratio": round(top / median_likes, 1),
                }

        # Consistency: coefficient of variation of likes.
        if n >= 5 and avg_likes > 0:
            variance = sum(
                (x - avg_likes) ** 2 for x in likes
            ) / (n - 1)
            cv = (variance ** 0.5) / avg_likes
            if cv < 0.3:
                consistency = "consistent"
            elif cv < 0.7:
                consistency = "variable"
            else:
                consistency = "erratic"
        else:
            cv = 0.0
            consistency = "insufficient"

        followers = int(parsed.get("followers") or 0)
        engagement_rate = (
            (avg_likes + avg_comments) / followers * 100.0
            if followers > 0 else 0.0
        )

        # Compact series for exports/panels (newest 60 points).
        series = []
        for post in ordered[-60:]:
            moment = datetime.fromtimestamp(
                float(post["timestamp"]), tz=timezone.utc
            )
            series.append({
                "date": moment.strftime("%Y-%m-%d"),
                "likes": int(post.get("likes") or 0),
                "comments": int(post.get("comments") or 0),
            })

        report.engagement = {
            "avg_likes": round(avg_likes, 1),
            "avg_comments": round(avg_comments, 1),
            "median_likes": median_likes,
            "trend": trend,
            "trend_pct": round(trend_pct, 1),
            "spike": spike,
            "consistency": consistency,
            "consistency_cv": round(cv, 3),
            "engagement_rate": round(engagement_rate, 3),
            "followers": followers,
            "series": series,
        }

    # ------------------------------------------------------------------
    @staticmethod
    def _hashtags(posts: list[dict[str, Any]], report: ContentReport) -> None:
        with_tag: dict[str, list[int]] = {}
        overall: list[int] = []

        for post in posts:
            likes = int(post.get("likes") or 0)
            overall.append(likes)
            tags = {str(t).lower() for t in post.get("hashtags") or []}
            for tag in tags:
                with_tag.setdefault(tag, []).append(likes)

        overall_avg = sum(overall) / len(overall) if overall else 0.0

        rows: list[dict[str, Any]] = []
        for tag, tag_likes in with_tag.items():
            if len(tag_likes) < _MIN_HASHTAG_POSTS:
                continue
            without = [
                likes for likes, post in zip(overall, posts)
                if tag not in {str(t).lower()
                               for t in post.get("hashtags") or []}
            ]
            avg_with = sum(tag_likes) / len(tag_likes)
            avg_without = (
                sum(without) / len(without) if without else overall_avg
            )
            if avg_without > 0:
                lift = (avg_with - avg_without) / avg_without * 100.0
            else:
                lift = None
            rows.append({
                "tag": tag,
                "posts": len(tag_likes),
                "avg_likes": round(avg_with, 1),
                "avg_likes_without": round(avg_without, 1),
                "lift_pct": None if lift is None else round(lift, 1),
            })

        rows.sort(
            key=lambda r: (
                -r["posts"],
                -(r["lift_pct"] if r["lift_pct"] is not None else -999),
                r["tag"],
            )
        )
        report.hashtags = rows[:12]

        all_tags: set[str] = set()
        for post in posts:
            all_tags.update(str(t).lower() for t in post.get("hashtags") or [])
        report.spam_tags = sorted(all_tags & SPAM_TAGS)
