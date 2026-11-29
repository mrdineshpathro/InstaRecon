"""
InstaRecon - watchlist change monitoring (baseline snapshots & diffs).

Every completed scan stores a **baseline snapshot** of the tracked
profile-level fields in ``reports/<username>/baseline.json``.  The next
scan automatically compares current state against that baseline and
renders a change report (follower deltas, bio edits, verification
changes, hashtag churn, ...).

Modes:

* normal run   - diff against baseline, show report, then update baseline
* ``--check``  - diff only, NEVER write the baseline (idempotent polling);
                 exits with code **3** when changes are detected so
                 scripts/cron jobs can branch on it

Ethics: only fields already collected from the PUBLIC profile are
stored - no extra Instagram requests are made by this module.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from config import BASELINE_FILENAME, REPORT_DIR

log = logging.getLogger("instarecon.watchlist")

# (key, human label) - fields tracked across runs.
TRACKED_FIELDS: list[tuple[str, str]] = [
    ("full_name", "Full Name"),
    ("biography", "Bio"),
    ("followers", "Followers"),
    ("following", "Following"),
    ("posts", "Posts"),
    ("is_verified", "Verified"),
    ("is_private", "Privacy"),
    ("is_business_account", "Business"),
    ("category", "Category"),
    ("profile_pic_url", "Profile Pic"),
    ("business_email", "Biz Email"),
    ("business_phone", "Biz Phone"),
    ("external_url", "External URL"),
]


@dataclass
class ChangeRecord:
    """A single field-level difference between baseline and current."""

    field: str
    label: str
    before: Any
    after: Any
    delta: Optional[int] = None  # numeric deltas (followers, posts, ...)

    def as_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "label": self.label,
            "before": self.before,
            "after": self.after,
            "delta": self.delta,
        }


@dataclass
class ChangeReport:
    """Result of comparing a stored baseline with the current scan."""

    baseline_at: str = ""
    checked_at: str = ""
    changes: list[ChangeRecord] = field(default_factory=list)
    hashtags_added: list[str] = field(default_factory=list)
    hashtags_removed: list[str] = field(default_factory=list)
    first_run: bool = False

    @property
    def changed(self) -> bool:
        return bool(self.changes or self.hashtags_added
                    or self.hashtags_removed)

    @property
    def total_changes(self) -> int:
        return (
            len(self.changes)
            + len(self.hashtags_added)
            + len(self.hashtags_removed)
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "baseline_at": self.baseline_at,
            "checked_at": self.checked_at,
            "first_run": self.first_run,
            "changed": self.changed,
            "total_changes": self.total_changes,
            "changes": [c.as_dict() for c in self.changes],
            "hashtags_added": self.hashtags_added,
            "hashtags_removed": self.hashtags_removed,
        }


class Watchlist:
    """Load, compare and store per-username baseline snapshots."""

    def __init__(self, base_dir: Path | str = REPORT_DIR) -> None:
        self.base_dir = Path(base_dir)

    # ------------------------------------------------------------------
    def path_for(self, username: str) -> Path:
        return self.base_dir / username.lower() / BASELINE_FILENAME

    def load(self, username: str) -> Optional[dict[str, Any]]:
        """Return the stored baseline dict, or ``None`` if absent."""
        path = self.path_for(username)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("baseline is not a JSON object")
            return data
        except (OSError, ValueError) as exc:
            log.warning("Baseline for @%s unreadable: %s", username, exc)
            return None

    def save(self, username: str, parsed: dict[str, Any]) -> Path:
        """Persist the tracked subset of a parsed profile as baseline."""
        snapshot: dict[str, Any] = {
            "username": parsed.get("username", username),
            "saved_at": datetime.now(timezone.utc).isoformat(),
        }
        for key, _label in TRACKED_FIELDS:
            snapshot[key] = parsed.get(key)
        snapshot["hashtags"] = list(parsed.get("hashtags") or [])

        path = self.path_for(username)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(snapshot, indent=2, ensure_ascii=False,
                       default=str),
            encoding="utf-8",
        )
        log.info("Baseline saved -> %s", path)
        return path

    # ------------------------------------------------------------------
    def diff(
        self,
        previous: dict[str, Any],
        current: dict[str, Any],
    ) -> ChangeReport:
        """Compare a stored baseline against the current parsed profile."""
        report = ChangeReport(
            baseline_at=str(previous.get("saved_at", "")),
            checked_at=datetime.now(timezone.utc).isoformat(),
        )

        for key, label in TRACKED_FIELDS:
            before = previous.get(key)
            after = current.get(key)
            if before == after:
                continue
            delta: Optional[int] = None
            if isinstance(before, (int, float)) and isinstance(
                after, (int, float)
            ):
                delta = int(after) - int(before)
            # Treat empty string / None as equivalent for optional fields.
            if _blank(before) and _blank(after):
                continue
            report.changes.append(
                ChangeRecord(
                    field=key, label=label, before=before, after=after,
                    delta=delta,
                )
            )

        old_tags = set(previous.get("hashtags") or [])
        new_tags = set(current.get("hashtags") or [])
        report.hashtags_added = sorted(new_tags - old_tags)
        report.hashtags_removed = sorted(old_tags - new_tags)

        log.info(
            "Change check for @%s: %d field change(s), +%d/-%d hashtags.",
            current.get("username", "?"),
            len(report.changes),
            len(report.hashtags_added),
            len(report.hashtags_removed),
        )
        return report

    @staticmethod
    def first_run_report() -> ChangeReport:
        """Placeholder report used when no baseline exists yet."""
        return ChangeReport(
            first_run=True,
            checked_at=datetime.now(timezone.utc).isoformat(),
        )


def _blank(value: Any) -> bool:
    return value is None or value == "" or value == []
