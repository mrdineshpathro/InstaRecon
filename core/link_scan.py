"""
InstaRecon - bio-link scanner (deep analysis).

Passively probes every link the target *voluntarily published* in their
public biography (plus the external-URL field) and reports link-reputation
OSINT:

* HTTP status (HEAD, with GET fallback for servers that reject HEAD)
* final URL after redirects + redirect count
* page ``<title>`` (first bytes of a streamed GET, HTML only)
* response time and content type
* risk flags: insecure HTTP, URL shorteners, bare-IP hosts, punycode
  (homograph) domains, cross-domain redirects, many redirects,
  suspicious TLDs, HTTP/connection errors

Ethics: only the account's own published links are fetched, one plain
unauthenticated request each, with politeness delays.  Nothing is
submitted anywhere - no form posts, no credential handling.
"""

from __future__ import annotations

import html as html_mod
import ipaddress
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import urlparse

import requests

from config import LINK_SCAN_DELAY, LINK_SCAN_LIMIT, LINK_SCAN_TIMEOUT, USER_AGENT

log = logging.getLogger("instarecon.linkscan")

# Hosts that exist only to wrap other URLs (often used to hide origins).
SHORTENER_HOSTS = frozenset(
    {
        "bit.ly", "t.co", "tinyurl.com", "goo.gl", "is.gd", "ow.ly",
        "buff.ly", "cutt.ly", "cutt.us", "rebrand.ly", "shorturl.at",
        "rb.gy", "v.gd", "t.me", "s.id", "bl.ink", "soo.gd", "trib.al",
        "lnkd.in", "amzn.to", "youtu.be", "vm.tiktok.com",
    }
)

# TLDs frequently abused for throwaway/malicious pages.
SUSPICIOUS_TLDS = frozenset(
    {"zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "click",
     "xyz", "loan", "work", "country", "stream"}
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_MAX_TITLE_BYTES = 64 * 1024
_TITLE_LEN = 90


@dataclass
class LinkScanResult:
    """Outcome of probing a single published link."""

    url: str
    status: Optional[int] = None
    final_url: str = ""
    redirects: int = 0
    title: str = ""
    content_type: str = ""
    elapsed_ms: int = 0
    flags: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 400

    @property
    def status_label(self) -> str:
        if self.error and self.status is None:
            return "ERROR"
        return str(self.status) if self.status is not None else "—"

    def as_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "status": self.status,
            "status_label": self.status_label,
            "final_url": self.final_url,
            "redirects": self.redirects,
            "title": self.title,
            "content_type": self.content_type,
            "elapsed_ms": self.elapsed_ms,
            "flags": self.flags,
            "error": self.error,
            "ok": self.ok,
        }


class BioLinkScanner:
    """Probe published bio links for status, destination and risk flags."""

    def __init__(
        self,
        timeout: float = LINK_SCAN_TIMEOUT,
        delay: float = LINK_SCAN_DELAY,
        limit: int = LINK_SCAN_LIMIT,
    ) -> None:
        self.timeout = timeout
        self.delay = delay
        self.limit = limit
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
            }
        )

    # ------------------------------------------------------------------
    def scan(
        self,
        links: list[str],
        progress_cb: Optional[Callable[[], None]] = None,
    ) -> list[LinkScanResult]:
        """Probe each unique http(s) link, respecting politeness delays."""
        results: list[LinkScanResult] = []
        seen: set[str] = set()

        for raw in links:
            if len(results) >= self.limit:
                break
            url = (raw or "").strip()
            if not url or url in seen:
                continue
            if not url.lower().startswith(("http://", "https://")):
                continue
            seen.add(url)

            result = self._probe(url)
            results.append(result)
            log.info("Link scan %s -> %s %s",
                     url[:60], result.status_label, result.flags)
            if progress_cb:
                progress_cb()
            time.sleep(self.delay)

        return results

    # ------------------------------------------------------------------
    def _probe(self, url: str) -> LinkScanResult:
        result = LinkScanResult(url=url)
        start = time.monotonic()

        try:
            # 1. HEAD to learn status / redirects cheaply ---------------
            resp = self.session.head(
                url, allow_redirects=True, timeout=self.timeout
            )
            if resp.status_code in (403, 405, 501):
                # Many CDNs reject HEAD - retry with a streamed GET.
                resp = self.session.get(
                    url, allow_redirects=True, timeout=self.timeout,
                    stream=True,
                )
                self._read_title(result, resp)
                resp.close()
            result.status = resp.status_code
            result.final_url = str(resp.url or url)
            result.redirects = max(len(resp.history), 0)
            result.content_type = str(
                resp.headers.get("Content-Type", "")
            ).split(";")[0].strip()
        except requests.RequestException as exc:
            result.error = f"{exc.__class__.__name__}: {exc}"
        finally:
            result.elapsed_ms = int((time.monotonic() - start) * 1000)

        # 2. GET for the page title when HEAD didn't give us one --------
        if not result.title and result.ok:
            self._fetch_title(result)

        result.flags = self._classify(result)
        return result

    # ------------------------------------------------------------------
    def _fetch_title(self, result: LinkScanResult) -> None:
        """Stream a small GET to capture the HTML <title>."""
        try:
            resp = self.session.get(
                result.final_url or result.url,
                allow_redirects=True,
                timeout=self.timeout,
                stream=True,
            )
            try:
                result.status = resp.status_code
                result.final_url = str(resp.url or result.final_url)
                result.redirects = max(len(resp.history), result.redirects)
                result.content_type = str(
                    resp.headers.get("Content-Type", "")
                ).split(";")[0].strip()
                self._read_title(result, resp)
            finally:
                resp.close()
        except requests.RequestException as exc:
            if not result.error:
                result.error = f"{exc.__class__.__name__}: {exc}"

    @staticmethod
    def _read_title(result: LinkScanResult, resp: requests.Response) -> None:
        """Decode the first chunk of a streamed response for <title>."""
        ctype = str(resp.headers.get("Content-Type", "")).lower()
        if "html" not in ctype and "xml" not in ctype:
            return
        try:
            chunk = b""
            for piece in resp.iter_content(chunk_size=8192):
                chunk += piece
                if len(chunk) >= _MAX_TITLE_BYTES:
                    break
            text = chunk[:_MAX_TITLE_BYTES].decode(
                "utf-8", errors="replace"
            )
            match = _TITLE_RE.search(text)
            if match:
                title = html_mod.unescape(match.group(1))
                title = " ".join(title.split())
                result.title = title[:_TITLE_LEN]
        except Exception:  # pragma: no cover - title is best-effort
            log.debug("Title extraction failed for %s", result.url,
                      exc_info=True)

    # ------------------------------------------------------------------
    @classmethod
    def _classify(cls, result: LinkScanResult) -> list[str]:
        """Attach human-readable risk flags to a finished probe."""
        flags: list[str] = []
        try:
            original = urlparse(result.url)
            final = urlparse(result.final_url or result.url)
        except ValueError:
            return ["malformed-url"]

        # Errors -------------------------------------------------------
        if result.error and result.status is None:
            flags.append("connection-error")
        elif result.status is not None and result.status >= 400:
            flags.append("http-error")

        # Scheme -------------------------------------------------------
        if original.scheme == "http":
            flags.append("insecure-http")

        host = (original.hostname or "").lower().rstrip(".")
        final_host = (final.hostname or "").lower().rstrip(".")

        # Bare IP hosts ------------------------------------------------
        if cls._is_ip(host):
            flags.append("ip-address-host")

        # Punycode / homograph domains ---------------------------------
        if "xn--" in host or "xn--" in final_host:
            flags.append("punycode-domain")

        # Shorteners ---------------------------------------------------
        if cls._matches_host(host, SHORTENER_HOSTS) or cls._matches_host(
            final_host, SHORTENER_HOSTS
        ):
            flags.append("url-shortener")

        # Suspicious TLD ----------------------------------------------
        for candidate in (host, final_host):
            if "." in candidate:
                tld = candidate.rsplit(".", 1)[-1]
                if tld in SUSPICIOUS_TLDS:
                    flags.append("suspicious-tld")
                    break

        # Redirect behaviour -------------------------------------------
        if result.redirects >= 4:
            flags.append("many-redirects")
        if cls._registrable(host) != cls._registrable(final_host):
            flags.append("cross-domain-redirect")

        # Dedupe, keep stable order ------------------------------------
        seen: set[str] = set()
        ordered: list[str] = []
        for flag in flags:
            if flag not in seen:
                seen.add(flag)
                ordered.append(flag)
        return ordered

    # ------------------------------------------------------------------
    @staticmethod
    def _is_ip(host: str) -> bool:
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    @staticmethod
    def _matches_host(host: str, candidates: frozenset[str]) -> bool:
        if not host:
            return False
        if host in candidates:
            return True
        # Subdomains: cdn.bit.ly -> bit.ly
        parts = host.split(".")
        return any(
            ".".join(parts[i:]) in candidates
            for i in range(1, max(len(parts) - 1, 1) + 1)
        )

    @staticmethod
    def _registrable(host: str) -> str:
        """Rough registrable-domain comparison (strips www. and ports)."""
        host = host.lower().split(":")[0]
        if host.startswith("www."):
            host = host[4:]
        return host

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> "BioLinkScanner":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
