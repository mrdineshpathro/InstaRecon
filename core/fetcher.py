"""
InstaRecon - Instagram data retrieval layer.

Built on top of `instaloader`, a library that respects Instagram's rate
limits.  This module is the ONLY place that talks to Instagram and it
hard-codes the project's ethical contract:

* Private accounts are detected instantly and a :class:`PrivateAccountError`
  is raised - no follower lists, no posts, nothing else is ever requested.
* HTTP 429 (Too Many Requests) and transient connection errors are handled
  with exponential back-off; after :data:`config.MAX_RETRIES` a clear
  :class:`RateLimitError` tells the user to wait or supply a session
  cookie via ``.env``.
* Politeness delays (:data:`config.REQUEST_DELAY`) are inserted between
  paginated requests.
"""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Any, Callable, Optional, TypeVar

import instaloader
import requests
from instaloader.exceptions import (
    ConnectionException,
    InstaloaderException,
    LoginRequiredException,
    ProfileNotExistsException,
    QueryReturnedNotFoundException,
    TooManyRequestsException,
)

from config import (
    BACKOFF_BASE,
    MAX_RETRIES,
    POST_FETCH_DELAY,
    REQUEST_DELAY,
    SESSION_COOKIE_ENV,
    USER_AGENT,
)

log = logging.getLogger("instarecon.fetcher")

T = TypeVar("T")


# --------------------------------------------------------------------------
# Domain errors (consumed by main.py)
# --------------------------------------------------------------------------
class InstaReconError(Exception):
    """Base class for all InstaRecon errors."""


class PrivateAccountError(InstaReconError):
    """Raised the moment a private profile is detected - hard stop."""


class AccountNotFound(InstaReconError):
    """Raised when the requested username does not exist."""


class RateLimitError(InstaReconError):
    """Raised after back-off retries are exhausted (HTTP 429)."""


class FetchError(InstaReconError):
    """Raised for any other unrecoverable retrieval failure."""


# --------------------------------------------------------------------------
# Fetcher
# --------------------------------------------------------------------------
class InstaFetcher:
    """Rate-limit-aware, ethics-enforcing Instagram public data fetcher."""

    def __init__(
        self,
        delay: float = REQUEST_DELAY,
        max_retries: int = MAX_RETRIES,
        backoff_base: float = BACKOFF_BASE,
    ) -> None:
        self.delay = delay
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.loader = self._build_loader()
        self._session_attached = self._attach_session_cookie()
        log.info(
            "InstaFetcher initialised (delay=%.1fs, retries=%d, session=%s)",
            delay,
            max_retries,
            "yes" if self._session_attached else "no",
        )

    # -- construction ------------------------------------------------------
    @staticmethod
    def _build_loader() -> instaloader.Instaloader:
        """Create an instaloader instance configured for metadata-only use."""
        return instaloader.Instaloader(
            download_pictures=False,
            download_videos=False,
            download_video_thumbnails=False,
            download_geotags=False,
            download_comments=False,
            save_metadata=False,
            compress_json=False,
            quiet=True,
            user_agent=USER_AGENT,
        )

    def _attach_session_cookie(self) -> bool:
        """Optionally load the user's own session from the environment.

        A valid session cookie (a) dramatically reduces rate limiting and
        (b) enables Similar-Accounts discovery, which Instagram exposes
        only to logged-in viewers of public profiles.  The cookie is read
        from ``.env`` (git-ignored) and never logged.

        Supported keys: ``INSTAGRAM_SESSIONID`` (required),
        ``INSTAGRAM_CSRFTOKEN`` (optional, GET requests work without it),
        ``INSTAGRAM_SESSION_USERNAME`` (optional label for the session).
        """
        from config import SESSION_CSRFTOKEN_ENV, SESSION_USERNAME_ENV

        session_id = os.getenv(SESSION_COOKIE_ENV, "").strip()
        if not session_id:
            log.info("No %s set - running anonymous (more rate limited).",
                     SESSION_COOKIE_ENV)
            return False
        try:
            cookies: dict[str, str] = {"sessionid": session_id}
            csrf = os.getenv(SESSION_CSRFTOKEN_ENV, "").strip()
            # instaloader's load_session() requires the key to exist;
            # our flows only issue GET requests, so a placeholder value
            # is sufficient when the user did not supply a CSRF cookie.
            cookies["csrftoken"] = csrf or "instarecon"
            ds_user_id = os.getenv("INSTAGRAM_DS_USER_ID", "").strip()
            if ds_user_id:
                cookies["ds_user_id"] = ds_user_id
            owner = (
                os.getenv(SESSION_USERNAME_ENV, "").strip()
                or "instarecon_session"
            )
            # load_session() builds a clean requests.Session from the
            # cookie dict and marks the context as logged-in, which is
            # what Profile.get_similar_accounts() requires.
            self.loader.context.load_session(owner, cookies)
            log.info("Session loaded from %s (logged-in mode).",
                     SESSION_COOKIE_ENV)
            return True
        except Exception:  # pragma: no cover - defensive
            log.warning("Falling back to raw cookie attach.",
                        exc_info=True)
            try:
                self.loader.context._session.cookies.set(  # noqa: SLF001
                    "sessionid", session_id, domain=".instagram.com"
                )
                return True
            except Exception:
                log.warning("Failed to attach session cookie.",
                            exc_info=True)
                return False

    # -- generic retry / back-off ------------------------------------------
    def _with_backoff(self, label: str, func: Callable[[], T]) -> T:
        """Run ``func`` retrying on 429 / transient network failures."""
        attempt = 0
        while True:
            try:
                return func()
            except TooManyRequestsException as exc:
                attempt += 1
                if attempt > self.max_retries:
                    log.error("Rate limit persists after %d retries: %s",
                              self.max_retries, label)
                    raise RateLimitError(
                        "Instagram returned HTTP 429 (Too Many Requests) "
                        f"while {label}. Wait a few minutes, then retry, or "
                        f"add {SESSION_COOKIE_ENV}=<your session id> to .env "
                        "to reduce rate limiting."
                    ) from exc
                wait = self.backoff_base * (2 ** (attempt - 1))
                log.warning("429 on '%s' - back-off %.0fs (attempt %d/%d).",
                            label, wait, attempt, self.max_retries)
                time.sleep(wait)
            except ConnectionException as exc:
                attempt += 1
                if attempt > self.max_retries:
                    raise FetchError(
                        f"Network error while {label}: {exc}"
                    ) from exc
                wait = self.backoff_base * (2 ** (attempt - 1))
                log.warning("Connection error on '%s' - retry in %.0fs.",
                            label, wait)
                time.sleep(wait)

    # -- public API --------------------------------------------------------
    @staticmethod
    def normalise_username(username: str) -> str:
        """Strip whitespace, leading '@' and trailing slashes."""
        cleaned = username.strip().lstrip("@").rstrip("/")
        return cleaned

    def fetch_profile(self, username: str) -> instaloader.Profile:
        """Fetch a PUBLIC profile.

        Raises:
            ValueError: empty username.
            AccountNotFound: username does not exist.
            PrivateAccountError: account is private (ethical hard stop).
            RateLimitError: back-off retries exhausted.
        """
        username = self.normalise_username(username)
        if not username:
            raise ValueError("Username must not be empty.")

        log.info("Looking up @%s ...", username)

        def _lookup() -> instaloader.Profile:
            return instaloader.Profile.from_username(
                self.loader.context, username
            )

        try:
            profile = self._with_backoff(f"looking up @{username}", _lookup)
        except (ProfileNotExistsException, QueryReturnedNotFoundException):
            raise AccountNotFound(
                f"Username '@{username}' does not exist on Instagram."
            ) from None

        # ------------------------------------------------------------------
        # ETHICS ENFORCEMENT - first thing we check, before any post data
        # is requested.  We never fetch followers, posts or media for a
        # private account and we never attempt to bypass this check.
        # ------------------------------------------------------------------
        if profile.is_private:
            log.warning("Private account detected - halting collection: @%s",
                        username)
            raise PrivateAccountError(username)

        log.info("Public profile resolved for @%s (uid=%s).",
                 username, profile.userid)
        return profile

    def fetch_recent_posts(
        self,
        profile: instaloader.Profile,
        limit: int,
        delay: Optional[float] = None,
    ) -> list[instaloader.Post]:
        """Return up to ``limit`` most-recent posts of a PUBLIC profile.

        A politeness delay is inserted between pages so we stay well
        inside Instagram's rate limits.
        """
        if profile.is_private:  # belt & braces - never bypass
            raise PrivateAccountError(profile.username)

        delay = POST_FETCH_DELAY if delay is None else delay
        posts: list[instaloader.Post] = []
        log.info("Fetching up to %d recent posts for @%s ...",
                 limit, profile.username)

        iterator = profile.get_posts()
        while len(posts) < limit:
            try:
                post = self._with_backoff(
                    f"fetching post {len(posts) + 1} of "
                    f"@{profile.username}",
                    lambda it=iterator: next(it),
                )
            except StopIteration:
                break
            except (LoginRequiredException, InstaloaderException):
                # Profile became inaccessible mid-iteration (e.g. made
                # private) - return what we already collected.
                log.warning("Post iteration stopped early for @%s.",
                            profile.username)
                break
            posts.append(post)
            if len(posts) < limit:
                time.sleep(delay)

        log.info("Collected %d posts for @%s.", len(posts), profile.username)
        return posts

    def download_image(self, url: str, dest_dir: Path,
                       filename: str) -> Optional[Path]:
        """Download a public image (profile pic / post image) to disk.

        Returns the written path, or ``None`` when the download fails.
        Only public CDN URLs supplied by Instagram are requested.
        """
        if not url:
            return None
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / filename
        try:
            resp = requests.get(
                url,
                headers={"User-Agent": USER_AGENT},
                timeout=20,
                stream=True,
            )
            resp.raise_for_status()
            with open(dest, "wb") as fh:
                for chunk in resp.iter_content(chunk_size=64 * 1024):
                    if chunk:
                        fh.write(chunk)
            log.info("Downloaded image -> %s", dest)
            return dest
        except requests.RequestException as exc:
            log.warning("Image download failed (%s): %s", url[:80], exc)
            return None

    def polite_sleep(self, seconds: Optional[float] = None) -> None:
        """Sleep for the configured politeness delay."""
        time.sleep(self.delay if seconds is None else seconds)

    @property
    def has_session(self) -> bool:
        """True when a session cookie from ``.env`` was attached."""
        return self._session_attached

    @property
    def is_logged_in(self) -> bool:
        """True when instaloader considers the context logged-in."""
        return bool(getattr(self.loader.context, "username", None))

    def fetch_similar_profiles(
        self,
        profile: instaloader.Profile,
        limit: int = 10,
    ) -> list[instaloader.Profile]:
        """Return up to ``limit`` suggested accounts for a PUBLIC profile.

        This mirrors Instagram's own "Suggested for you" list and is only
        available to a logged-in viewer; without a session cookie we
        return an empty list (no credential guessing, no bypass).

        Raises:
            RateLimitError: back-off retries exhausted on HTTP 429.
        """
        if profile.is_private:  # never query suggestions for private ones
            raise PrivateAccountError(profile.username)

        if not self.is_logged_in:
            log.info("Similar accounts skipped - no session cookie "
                     "(INSTAGRAM_SESSIONID).")
            return []

        def _collect() -> list[instaloader.Profile]:
            collected: list[instaloader.Profile] = []
            iterator = profile.get_similar_accounts()
            while len(collected) < limit:
                try:
                    collected.append(next(iterator))
                except StopIteration:
                    break
            return collected

        try:
            found = self._with_backoff(
                f"similar accounts for @{profile.username}", _collect
            )
        except RateLimitError:
            raise  # let the CLI show the 429 advice and stop cleanly
        except (LoginRequiredException, InstaloaderException,
                FetchError) as exc:
            # Session rejected, endpoint changed, or network trouble -
            # degrade gracefully instead of failing the whole deep run.
            log.warning("Similar accounts unavailable: %s", exc)
            return []

        # Never include the target itself in its own neighbourhood.
        found = [p for p in found
                 if p.username.lower() != profile.username.lower()]
        log.info("Fetched %d similar account(s) for @%s.",
                 len(found), profile.username)
        return found[:limit]


def fetch_post_image_urls(
    posts: list[Any], limit: int
) -> list[tuple[str, str]]:
    """Return ``[(post_url, image_url), ...]`` for the newest image posts.

    Videos and carousels without a display URL are skipped so the EXIF
    module only ever inspects static images.
    """
    results: list[tuple[str, str]] = []
    for post in posts:
        if len(results) >= limit:
            break
        if getattr(post, "is_video", False):
            continue
        image_url = getattr(post, "display_url", None)
        if image_url:
            results.append((getattr(post, "url", ""), image_url))
    return results
