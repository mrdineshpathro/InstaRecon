"""
InstaRecon - account health & growth estimation (deep analysis).

Pure arithmetic over PUBLIC profile numbers - no external calls:

* Engagement rate  = (avg likes + avg comments) / followers * 100
* Follow ratio     = following / followers  (high values hint at
                     follow-for-follow / bot-like behaviour)
* Post frequency   = average days between the last N posts
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Iterable

log = logging.getLogger("instarecon.metrics")


@dataclass
class AccountMetrics:
    """Computed account-health metrics with human-readable verdicts."""

    followers: int = 0
    following: int = 0
    posts_sampled: int = 0

    avg_likes: float = 0.0
    avg_comments: float = 0.0
    engagement_rate: float = 0.0
    follow_ratio: float = 0.0
    avg_days_between_posts: float = 0.0
    days_since_last_post: float = -1.0

    engagement_verdict: str = ""
    follow_verdict: str = ""
    frequency_verdict: str = ""
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "followers": self.followers,
            "following": self.following,
            "posts_sampled": self.posts_sampled,
            "avg_likes": round(self.avg_likes, 2),
            "avg_comments": round(self.avg_comments, 2),
            "engagement_rate": round(self.engagement_rate, 3),
            "follow_ratio": round(self.follow_ratio, 4),
            "avg_days_between_posts": round(self.avg_days_between_posts, 2),
            "days_since_last_post": round(self.days_since_last_post, 2),
            "engagement_verdict": self.engagement_verdict,
            "follow_verdict": self.follow_verdict,
            "frequency_verdict": self.frequency_verdict,
            "notes": self.notes,
        }


class MetricsCalculator:
    """Calculates engagement, follow ratio and posting cadence."""

    def __init__(self, post_sample_limit: int = 10) -> None:
        self.post_sample_limit = post_sample_limit

    # ------------------------------------------------------------------
    def calculate(
        self,
        followers: int,
        following: int,
        posts: Iterable[Any],
    ) -> AccountMetrics:
        """Compute metrics from plain post dicts (or instaloader Posts).

        Each post needs ``likes``, ``comments`` and ``timestamp``
        (epoch seconds) keys/attributes.
        """
        metrics = AccountMetrics(followers=followers, following=following)
        sample = self._collect_posts(posts)
        metrics.posts_sampled = len(sample)

        if not sample:
            log.info("Metrics: no posts available for sampling.")
            metrics.engagement_verdict = "Insufficient data"
            metrics.follow_verdict = self._follow_verdict(metrics)
            metrics.frequency_verdict = "Insufficient data"
            return metrics

        # -- engagement ---------------------------------------------------
        likes = [self._field(p, "likes", 0) for p in sample]
        comments = [self._field(p, "comments", 0) for p in sample]
        metrics.avg_likes = sum(likes) / len(likes)
        metrics.avg_comments = sum(comments) / len(comments)

        if followers > 0:
            metrics.engagement_rate = (
                (metrics.avg_likes + metrics.avg_comments)
                / followers
                * 100.0
            )
        else:
            metrics.engagement_rate = 0.0
            metrics.notes.append(
                "Engagement rate undefined - account has 0 followers."
            )
        metrics.engagement_verdict = self._engagement_verdict(
            metrics.engagement_rate, followers
        )

        # -- follow ratio --------------------------------------------------
        if followers > 0:
            metrics.follow_ratio = following / followers
        else:
            metrics.follow_ratio = float(following) if following else 0.0
            if following > 0:
                metrics.notes.append(
                    "Follow ratio undefined (0 followers); "
                    "raw following count shown instead."
                )
        metrics.follow_verdict = self._follow_verdict(metrics)

        # -- post frequency -------------------------------------------------
        timestamps = sorted(
            self._field(p, "timestamp", 0.0) for p in sample
        )
        timestamps = [t for t in timestamps if t > 0]
        if len(timestamps) >= 2:
            span_days = (timestamps[-1] - timestamps[0]) / 86400.0
            intervals = len(timestamps) - 1
            metrics.avg_days_between_posts = span_days / intervals
            metrics.frequency_verdict = self._frequency_verdict(
                metrics.avg_days_between_posts
            )
        else:
            metrics.frequency_verdict = "Insufficient data"

        log.info(
            "Metrics: engagement=%.2f%%, follow_ratio=%.3f, "
            "cadence=%.1fd (%d posts).",
            metrics.engagement_rate,
            metrics.follow_ratio,
            metrics.avg_days_between_posts,
            metrics.posts_sampled,
        )
        return metrics

    # ------------------------------------------------------------------
    def _collect_posts(self, posts: Iterable[Any]) -> list[Any]:
        """Take the newest ``post_sample_limit`` posts with engagement."""
        collected = list(posts)[: self.post_sample_limit]
        return collected

    @staticmethod
    def _field(post: Any, name: str, default: Any) -> Any:
        if isinstance(post, dict):
            value = post.get(name, default)
        else:
            value = getattr(post, name, default)
        try:
            return value if value is not None else default
        except TypeError:
            return default

    # -- verdict helpers ---------------------------------------------------
    @staticmethod
    def _engagement_verdict(rate: float, followers: int) -> str:
        if followers <= 0:
            return "N/A (no followers)"
        if rate >= 5.0:
            return "Excellent - highly engaged audience"
        if rate >= 3.0:
            return "Very good engagement"
        if rate >= 1.0:
            return "Average engagement"
        if rate >= 0.5:
            return "Low engagement"
        return "Very low engagement"

    @staticmethod
    def _follow_verdict(metrics: AccountMetrics) -> str:
        ratio = metrics.follow_ratio
        if metrics.followers <= 0 and metrics.following > 0:
            return "Following with zero followers - suspicious pattern"
        if ratio >= 2.0:
            return (
                "Severe follow-for-follow pattern "
                "(following >> followers)"
            )
        if ratio >= 1.0:
            return "High follow ratio - possible follow-for-follow"
        if ratio >= 0.5:
            return "Moderate follow ratio"
        return "Healthy follow ratio"

    @staticmethod
    def _frequency_verdict(avg_days: float) -> str:
        if avg_days <= 0:
            return "Multiple posts in a single burst"
        if avg_days < 1:
            return "Very high posting frequency (multiple posts/day)"
        if avg_days <= 2:
            return "High posting frequency"
        if avg_days <= 7:
            return "Regular posting cadence"
        if avg_days <= 14:
            return "Moderate posting cadence"
        return "Low posting frequency"
