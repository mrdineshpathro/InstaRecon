"""
InstaRecon - similar-accounts discovery (deep analysis).

Uses instaloader's public ``Profile.get_similar_accounts()`` endpoint -
the same "Suggested for you" neighbourhood Instagram itself renders on
a public profile page - to map the target's niche neighbourhood.

Ethics & access notes:

* The endpoint is only available to a **logged-in** viewer; the tool
  therefore requires the user's own session cookie
  (``INSTAGRAM_SESSIONID`` in ``.env``).  Without it the module returns
  an empty result with an explanatory note - it never attempts to log
  in with credentials or bypass the requirement.
* Only PUBLIC target profiles are ever queried, and only public fields
  (username, name, follower counts, bio, verification) are recorded.

This module is pure data-structuring; all network I/O lives in
``core/fetcher.py``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Iterable

log = logging.getLogger("instarecon.similar")

NOTE_NO_SESSION = (
    "Similar accounts require your own session cookie "
    "(set INSTAGRAM_SESSIONID in .env) - Instagram shows this list "
    "only to logged-in viewers of public profiles."
)
NOTE_EMPTY = (
    "No similar accounts returned - the profile may have no "
    "suggestions, or Instagram rejected the session."
)


@dataclass
class SimilarAccount:
    """One suggested / similar public account."""

    username: str
    full_name: str = ""
    followers: int = 0
    following: int = 0
    is_verified: bool = False
    is_private: bool = False
    biography: str = ""
    url: str = ""

    @property
    def bio_snippet(self) -> str:
        """One-line, width-clamped biography preview."""
        width = 70
        text = " ".join((self.biography or "").split())
        return text if len(text) <= width else text[: width - 1] + "…"

    def as_dict(self) -> dict[str, Any]:
        return {
            "username": self.username,
            "full_name": self.full_name,
            "followers": self.followers,
            "following": self.following,
            "is_verified": self.is_verified,
            "is_private": self.is_private,
            "biography": self.biography,
            "url": self.url,
        }


@dataclass
class SimilarAccountsResult:
    """Container for the discovery pass (accounts + status note)."""

    accounts: list[SimilarAccount] = field(default_factory=list)
    note: str = ""

    @property
    def count(self) -> int:
        return len(self.accounts)

    def as_dict(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "note": self.note,
            "accounts": [a.as_dict() for a in self.accounts],
        }


class SimilarAccountsFinder:
    """Structures raw instaloader Profiles into :class:`SimilarAccount`."""

    @classmethod
    def from_profiles(
        cls,
        profiles: Iterable[Any],
        limit: int = 10,
        note: str = "",
    ) -> SimilarAccountsResult:
        """Convert up to ``limit`` raw Profile objects (order preserved).

        Instagram returns these in its own affinity order, which is
        itself OSINT signal - so we deliberately do NOT re-sort.
        """
        result = SimilarAccountsResult(note=note)
        for profile in profiles:
            if len(result.accounts) >= limit:
                break
            try:
                username = str(getattr(profile, "username", "") or "")
                if not username:
                    continue
                result.accounts.append(
                    SimilarAccount(
                        username=username,
                        full_name=str(
                            getattr(profile, "full_name", "") or ""
                        ),
                        followers=int(
                            getattr(profile, "followers", 0) or 0
                        ),
                        following=int(
                            getattr(profile, "followees", 0) or 0
                        ),
                        is_verified=bool(
                            getattr(profile, "is_verified", False)
                        ),
                        is_private=bool(
                            getattr(profile, "is_private", False)
                        ),
                        biography=str(
                            getattr(profile, "biography", "") or ""
                        ),
                        url=f"https://www.instagram.com/{username}/",
                    )
                )
            except Exception:  # pragma: no cover - defensive per-profile
                log.warning("Skipping malformed similar profile.",
                            exc_info=True)
        log.info("Structured %d similar account(s).", result.count)
        return result
