"""
InstaRecon - bulk multi-target scanning.

Scans a list of usernames sequentially with polite delays, recording a
per-target outcome (ok / private / not-found / error) and writing an
aggregate summary next to the other reports:

    reports/_bulk/summary.json
    reports/_bulk/summary.csv
    reports/_bulk/summary.txt

Ethics: every target goes through the same public-data-only fetch path
as a single scan - private accounts halt *that target only* and are
recorded as "private"; the run continues with the rest.  No target is
ever bypassed, probed or rate-limit-evaded.
"""

from __future__ import annotations

import csv
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from config import BULK_DELAY, BULK_MAX_TARGETS, BULK_SUMMARY_DIR

log = logging.getLogger("instarecon.bulk")

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._]{1,30}$")

STATUS_OK = "ok"
STATUS_PRIVATE = "private"
STATUS_NOT_FOUND = "not-found"
STATUS_ERROR = "error"
STATUS_INVALID = "invalid"


# --------------------------------------------------------------------------
# Target parsing
# --------------------------------------------------------------------------
def parse_targets(source: str) -> tuple[list[str], list[str]]:
    """Split a bulk source (file text or CLI arg) into valid/invalid names.

    Accepts one username per line, ``#`` comments, and comma/space
    separated lists.  Usernames are lower-cased and de-duplicated while
    preserving first-seen order.
    """
    valid: list[str] = []
    invalid: list[str] = []
    seen: set[str] = set()
    # Strip '#...' comments line-wise, then split on whitespace/commas.
    lines = source.replace("\r", "\n").split("\n")
    cleaned = " ".join(line.split("#", 1)[0] for line in lines)
    for chunk in re.split(r"[\s,;]+", cleaned):
        token = chunk.strip().lstrip("@").rstrip("/")
        if not token:
            continue
        name = token.lower()
        if not _USERNAME_RE.match(name):
            invalid.append(token)
            continue
        if name not in seen:
            seen.add(name)
            valid.append(name)
    return valid, invalid


# --------------------------------------------------------------------------
# Result records
# --------------------------------------------------------------------------
@dataclass
class BulkItem:
    """Outcome of one target inside a bulk run."""

    username: str
    status: str = STATUS_OK
    code: int = 0
    message: str = ""
    followers: int = 0
    following: int = 0
    posts: int = 0
    risk_band: str = ""
    indicators_band: str = ""
    deep: bool = False
    export_dir: str = ""
    duration_s: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "username": self.username,
            "status": self.status,
            "code": self.code,
            "message": self.message,
            "followers": self.followers,
            "following": self.following,
            "posts": self.posts,
            "risk_band": self.risk_band,
            "indicators_band": self.indicators_band,
            "deep": self.deep,
            "export_dir": self.export_dir,
            "duration_s": round(self.duration_s, 2),
        }


@dataclass
class BulkReport:
    """Aggregate outcome of a whole bulk run."""

    items: list[BulkItem] = field(default_factory=list)
    deep: bool = False
    started_at: str = ""
    finished_at: str = ""

    # -- counters -------------------------------------------------------
    def count(self, status: str) -> int:
        return sum(1 for i in self.items if i.status == status)

    @property
    def total(self) -> int:
        return len(self.items)

    @property
    def ok(self) -> int:
        return self.count(STATUS_OK)

    @property
    def private(self) -> int:
        return self.count(STATUS_PRIVATE)

    @property
    def not_found(self) -> int:
        return self.count(STATUS_NOT_FOUND)

    @property
    def errors(self) -> int:
        return self.count(STATUS_ERROR)

    def exit_code(self) -> int:
        """0 when every target completed; 1 if any hard failure."""
        return 1 if (self.not_found or self.errors) else 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "deep": self.deep,
            "totals": {
                "targets": self.total,
                "ok": self.ok,
                "private": self.private,
                "not_found": self.not_found,
                "errors": self.errors,
            },
            "results": [i.as_dict() for i in self.items],
        }

    # -- summary writers ------------------------------------------------
    def write_summaries(
        self, base_dir: Path | str | None = None
    ) -> dict[str, Path]:
        """Write summary.json / summary.csv / summary.txt; return paths."""
        out_dir = Path(base_dir) if base_dir else BULK_SUMMARY_DIR
        out_dir.mkdir(parents=True, exist_ok=True)
        paths = {
            "json": out_dir / "summary.json",
            "csv": out_dir / "summary.csv",
            "txt": out_dir / "summary.txt",
        }

        payload = self.as_dict()
        paths["json"].write_text(
            json.dumps(payload, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )

        fields = [
            "username", "status", "code", "followers", "following",
            "posts", "risk_band", "indicators_band", "deep",
            "export_dir", "duration_s", "message",
        ]
        with open(paths["csv"], "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields)
            writer.writeheader()
            for item in self.items:
                row = item.as_dict()
                writer.writerow({k: row.get(k, "") for k in fields})

        lines = [
            "=" * 58,
            "        INSTARECON BULK SCAN SUMMARY".center(58),
            "=" * 58,
            f" Started : {self.started_at}",
            f" Finished: {self.finished_at}",
            f" Mode    : {'deep' if self.deep else 'base'}",
            f" Targets : {self.total}  ok={self.ok}  "
            f"private={self.private}  not-found={self.not_found}  "
            f"errors={self.errors}",
            "-" * 58,
        ]
        for item in self.items:
            lines.append(
                f" [{item.status:>9}] @{item.username:<24} "
                f"followers={item.followers:<9} posts={item.posts:<6} "
                f"{item.risk_band or item.indicators_band or ''}"
            )
            if item.message:
                lines.append(f"             {item.message}")
        lines.append("=" * 58)
        lines.append(
            " Private targets are recorded, never bypassed. "
            "Public data only."
        )
        paths["txt"].write_text("\n".join(lines) + "\n", encoding="utf-8")

        log.info("Bulk summaries written to %s", out_dir)
        return paths


# --------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------
# Signature of the per-target scan function supplied by main.py:
#   scan_fn(username, deep) -> BulkItem
ScanFn = Callable[[str, bool], BulkItem]


class BulkScanner:
    """Runs one scan function over many targets with polite pacing."""

    def __init__(
        self,
        scan_fn: ScanFn,
        delay: float = BULK_DELAY,
        max_targets: int = BULK_MAX_TARGETS,
    ) -> None:
        self.scan_fn = scan_fn
        self.delay = delay
        self.max_targets = max_targets

    # ------------------------------------------------------------------
    def run(
        self,
        usernames: list[str],
        deep: bool = False,
        progress_cb: Callable[[int, int, BulkItem], None] | None = None,
    ) -> BulkReport:
        """Scan every target in order; pacing sleep happens between them."""
        import time

        report = BulkReport(
            deep=deep,
            started_at=datetime.now(timezone.utc).isoformat(),
        )
        if len(usernames) > self.max_targets:
            raise ValueError(
                f"Too many targets ({len(usernames)}); "
                f"limit is {self.max_targets} per run."
            )

        for index, username in enumerate(usernames):
            if index > 0 and self.delay > 0:
                time.sleep(self.delay)
            started = time.monotonic()
            try:
                item = self.scan_fn(username, deep)
            except Exception as exc:  # never let one target kill the run
                log.exception("Bulk target @%s crashed", username)
                item = BulkItem(
                    username=username,
                    status=STATUS_ERROR,
                    code=1,
                    message=str(exc),
                )
            item.duration_s = time.monotonic() - started
            report.items.append(item)
            if progress_cb:
                progress_cb(index + 1, len(usernames), item)

        report.finished_at = datetime.now(timezone.utc).isoformat()
        log.info(
            "Bulk run finished: %d target(s), ok=%d private=%d "
            "not-found=%d errors=%d.",
            report.total, report.ok, report.private,
            report.not_found, report.errors,
        )
        return report
