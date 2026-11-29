"""
InstaRecon - cross-platform username OSINT bridge (deep analysis).

Checks whether the *exact* username exists on other major platforms by
sending HTTP HEAD requests (falling back to GET) at public profile URLs:

* GitHub     - github.com/<user>
* Twitter/X  - x.com/<user>
* TikTok     - tiktok.com/@<user>
* Pinterest   - pinterest.com/<user>

Rules & limitations (documented honestly in the README):

* A ``200 OK`` response is treated as "likely exists"; ``404`` as
  "not found"; anything else (403, timeouts, challenges) as "unknown".
* This is a passive, unauthenticated probe of PUBLIC pages only - no
  accounts are created, no credentials are used, nothing is bypassed.
* Results are heuristic: some platforms rate-limit or challenge data
  centres, so "unknown" must never be read as "definitely absent".
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Optional

import requests

from config import OSINT_DELAY, OSINT_PLATFORMS, OSINT_TIMEOUT, USER_AGENT

log = logging.getLogger("instarecon.osint")

FOUND = "FOUND"
NOT_FOUND = "NOT FOUND"
UNKNOWN = "UNKNOWN"


@dataclass
class PlatformResult:
    """Outcome of one platform probe."""

    platform: str
    url: str
    status: str          # FOUND / NOT FOUND / UNKNOWN
    http_status: Optional[int] = None
    detail: str = ""

    @property
    def found(self) -> bool:
        return self.status == FOUND

    def as_dict(self) -> dict:
        return {
            "platform": self.platform,
            "url": self.url,
            "status": self.status,
            "http_status": self.http_status,
            "detail": self.detail,
            "found": self.found,
        }


class CrossPlatformOSINT:
    """Passive username footprint checker (public HTTP only)."""

    def __init__(
        self,
        platforms: Optional[dict[str, str]] = None,
        timeout: float = OSINT_TIMEOUT,
        delay: float = OSINT_DELAY,
    ) -> None:
        self.platforms = platforms or OSINT_PLATFORMS
        self.timeout = timeout
        self.delay = delay
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
            }
        )

    # ------------------------------------------------------------------
    def check(self, username: str, progress_cb=None) -> list[PlatformResult]:
        """Probe every configured platform for ``username``."""
        username = username.strip().lstrip("@")
        results: list[PlatformResult] = []

        for name, template in self.platforms.items():
            url = template.format(username=username)
            result = self._probe(name, url)
            results.append(result)
            log.info("OSINT %s -> %s (%s)", name, result.status,
                     result.http_status)
            if progress_cb:
                progress_cb(result)
            time.sleep(self.delay)

        found = sum(1 for r in results if r.found)
        log.info("Footprint: %d/%d platforms matched for @%s.",
                 found, len(results), username)
        return results

    # ------------------------------------------------------------------
    def _probe(self, name: str, url: str) -> PlatformResult:
        """Single HEAD probe with GET fallback."""
        status, http_status, detail = self._request(url)
        return PlatformResult(
            platform=name,
            url=url,
            status=status,
            http_status=http_status,
            detail=detail,
        )

    def _request(self, url: str) -> tuple[str, Optional[int], str]:
        try:
            resp = self.session.head(
                url, allow_redirects=True, timeout=self.timeout
            )
            # Some CDNs reject HEAD outright - fall back to GET.
            if resp.status_code in (403, 405, 501):
                resp = self.session.get(
                    url,
                    allow_redirects=True,
                    timeout=self.timeout,
                    stream=True,
                )
                resp.close()
            return self._classify(resp.status_code)
        except requests.RequestException as exc:
            return UNKNOWN, None, f"request failed: {exc.__class__.__name__}"

    @staticmethod
    def _classify(code: int) -> tuple[str, Optional[int], str]:
        if code == 200:
            return FOUND, code, "200 OK"
        if code in (404, 410):
            return NOT_FOUND, code, f"HTTP {code}"
        if code in (301, 302, 307, 308):
            # Redirected somewhere unexpected (e.g. login) - inconclusive.
            return UNKNOWN, code, f"redirected (HTTP {code})"
        return UNKNOWN, code, f"HTTP {code} (inconclusive)"

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> "CrossPlatformOSINT":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
