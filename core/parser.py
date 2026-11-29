"""
InstaRecon - data parser / normaliser.

Converts raw ``instaloader`` objects (Profile, Post) into plain,
JSON-friendly dictionaries consumed by the display and export layers.
Nothing in this module performs network I/O.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

log = logging.getLogger("instarecon.parser")

# Regex helpers -------------------------------------------------------------
HASHTAG_RE = re.compile(r"#(\w+)")
URL_RE = re.compile(r"https?://[^\s<>()\"']+")
EMAIL_RE = re.compile(
    r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"
)
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s\-.]?)?"
    r"(?:\(\d{1,4}\)[\s\-.]?|\d{1,4}[\s\-.])"
    r"\d{3,4}[\s\-.]?\d{3,4}(?:\s?(?:x|ext\.?)\s?\d{1,5})?(?!\w)"
)


class DataParser:
    """Normalises instaloader objects into structured dictionaries."""

    # ------------------------------------------------------------------
    # Public helpers
    # ------------------------------------------------------------------
    @classmethod
    def parse_profile(
        cls,
        profile: Any,
        posts: Optional[Iterable[Any]] = None,
    ) -> dict[str, Any]:
        """Build the canonical profile dictionary (public data only)."""
        posts = list(posts or [])

        captions = [p.caption or "" for p in posts]
        hashtags = cls.extract_hashtags(
            " ".join(captions) + " " + (profile.biography or "")
        )
        bio_links = cls.extract_bio_links(
            profile.biography or "", profile.external_url
        )
        business_email, business_phone = cls._business_contact(profile)

        parsed: dict[str, Any] = {
            "username": profile.username,
            "full_name": (profile.full_name or "").strip(),
            "biography": (profile.biography or "").strip(),
            "profile_pic_url": str(profile.profile_pic_url or ""),
            "account_url": f"https://www.instagram.com/{profile.username}/",
            "is_private": bool(profile.is_private),
            "is_verified": bool(profile.is_verified),
            "is_business_account": bool(profile.is_business_account),
            "category": (profile.business_category_name or "") or "",
            "followers": int(profile.followers or 0),
            "following": int(profile.followees or 0),
            "posts": int(profile.mediacount or 0),
            "external_url": (profile.external_url or "").strip(),
            "bio_links": bio_links,
            "hashtags": hashtags,
            "business_email": business_email,
            "business_phone": business_phone,
            "recent_captions": [cls.parse_post(p) for p in posts],
            "recent_post_count": len(posts),
            "fetched_at": datetime.now(timezone.utc).isoformat(),
        }
        log.info("Parsed profile data for @%s.", parsed["username"])
        return parsed

    @classmethod
    def parse_post(cls, post: Any) -> dict[str, Any]:
        """Convert a single instaloader Post into a plain dictionary."""
        caption = (post.caption or "").strip()
        date = getattr(post, "date", None)
        return {
            "url": str(getattr(post, "url", "") or ""),
            "shortcode": str(getattr(post, "shortcode", "") or ""),
            "caption": caption,
            "hashtags": cls.extract_hashtags(caption),
            "likes": int(getattr(post, "likes", 0) or 0),
            "comments": int(getattr(post, "comments", 0) or 0),
            "is_video": bool(getattr(post, "is_video", False)),
            "date": date.isoformat() if isinstance(date, datetime) else "",
            "timestamp": date.timestamp() if isinstance(date, datetime)
            else 0.0,
        }

    # ------------------------------------------------------------------
    # Text helpers (also used by the extractor module)
    # ------------------------------------------------------------------
    @staticmethod
    def extract_hashtags(text: str) -> list[str]:
        """Return de-duplicated hashtags (without '#'), order preserved."""
        seen: set[str] = set()
        tags: list[str] = []
        for match in HASHTAG_RE.findall(text or ""):
            tag = match.lower()
            if tag and tag not in seen:
                seen.add(tag)
                tags.append(tag)
        return tags

    @staticmethod
    def extract_bio_links(bio: str, external_url: str = "") -> list[str]:
        """Collect http(s) links from the bio plus the external URL."""
        links: list[str] = []
        for url in URL_RE.findall(bio or ""):
            url = url.rstrip(".,);")
            if url not in links:
                links.append(url)
        if external_url and external_url.strip():
            ext = external_url.strip()
            if ext not in links:
                links.insert(0, ext)
        return links

    @classmethod
    def _business_contact(cls, profile: Any) -> tuple[str, str]:
        """Read the *explicitly published* business contact fields.

        Instagram exposes ``public_email`` / ``public_phone_number`` only
        for business/creator accounts that chose to publish them.  We read
        them defensively; anything absent stays empty.  Additionally a
        conservative regex pass over the bio catches contact details the
        account owner wrote there voluntarily.
        """
        email = cls._safe_metadata(profile, "public_email") or ""
        phone = cls._safe_metadata(profile, "public_phone_number") or ""

        bio = profile.biography or ""
        if not email:
            found = EMAIL_RE.search(bio)
            if found:
                email = found.group(0)
        if not phone:
            found = PHONE_RE.search(bio)
            if found:
                phone = found.group(0).strip()
        return email.strip(), phone.strip()

    @staticmethod
    def _safe_metadata(profile: Any, key: str) -> Optional[str]:
        """Best-effort read of an optional profile metadata key."""
        try:
            value = profile._metadata(key)  # noqa: SLF001 - instaloader API
            return value if isinstance(value, str) else None
        except Exception:
            return None
