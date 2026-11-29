"""
InstaRecon - Central configuration module.

Holds every tunable used across the application: paths, rate-limit
politeness settings, user agents, deep-analysis limits, developer
branding links and the hard-coded ethical constraints that the rest of
the codebase must obey.

Only PUBLIC Instagram data is ever requested.  No code in this project
attempts to bypass privacy settings, guess credentials, or access DMs.
"""

from __future__ import annotations

from pathlib import Path

from dotenv import load_dotenv

# --------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"
REPORT_DIR = BASE_DIR / "reports"
ASSETS_DIR = BASE_DIR / "assets"
LOG_FILE = LOG_DIR / "instarecon.log"
QR_IMAGE = ASSETS_DIR / "bmc_qr.png"
LOGO_IMAGE = ASSETS_DIR / "logo.svg"

# Load optional local secrets (.env) - e.g. INSTAGRAM_SESSIONID
load_dotenv(BASE_DIR / ".env")

# Ensure runtime directories always exist.
LOG_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

# --------------------------------------------------------------------------
# Application identity
# --------------------------------------------------------------------------
APP_NAME = "InstaRecon"
VERSION = "1.0.0"
TAGLINE = "Instagram Public Profile Intelligence"
ETHICAL_TAGLINE = "Ethical OSINT"
AUTHOR = "Dinesh Pathro"

# Developer / support links (used by ui/footer.py and README)
GITHUB_URL = "https://github.com/mrdineshpathro"
INSTAGRAM_URL = "https://www.instagram.com/mr_dineshpatro"
BMC_URL = "https://buymeacoffee.com/mrdineshpathro"

# --------------------------------------------------------------------------
# Ethics - strictly enforced in code (see core/fetcher.py & main.py)
# --------------------------------------------------------------------------
ETHICS_WARNING = "For educational / ethical OSINT use only."
PRIVATE_ACCOUNT_WARNING = (
    "PRIVATE ACCOUNT DETECTED. Data collection halted immediately. "
    "InstaRecon will NOT bypass privacy settings, guess credentials, "
    "or access non-public content."
)

# --------------------------------------------------------------------------
# HTTP / rate-limiting policy
# --------------------------------------------------------------------------
# Politeness delay between paginated Instagram requests (seconds).
REQUEST_DELAY = 2.0
# Politeness delay between individual post fetches (seconds).
POST_FETCH_DELAY = 1.2
# Politeness delay between cross-platform OSINT probes (seconds).
OSINT_DELAY = 0.75
OSINT_TIMEOUT = 8.0

# Exponential back-off for HTTP 429 / connection errors.
MAX_RETRIES = 3
BACKOFF_BASE = 5.0  # seconds; waits are 5s, 10s, 20s ...

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)

# Optional session cookie - read from .env to reduce rate limiting.
# NEVER commit real cookies; .env is git-ignored.
# INSTAGRAM_SESSIONID  - required for Similar-Accounts discovery (the
#                       "Suggested for you" list is shown only to
#                       logged-in viewers of public profiles).
# INSTAGRAM_CSRFTOKEN  - optional companion cookie (GET requests work
#                       without it, but supplying it is more faithful).
# INSTAGRAM_SESSION_USERNAME - optional: your own IG username; only used
#                       to label the loaded session internally.
SESSION_COOKIE_ENV = "INSTAGRAM_SESSIONID"
SESSION_CSRFTOKEN_ENV = "INSTAGRAM_CSRFTOKEN"
SESSION_USERNAME_ENV = "INSTAGRAM_SESSION_USERNAME"

# --------------------------------------------------------------------------
# Deep-analysis (--deep-analysis / -d) limits
# --------------------------------------------------------------------------
DEEP_CAPTION_LIMIT = 50   # analyse the most recent N captions
DEEP_IMAGE_LIMIT = 5      # download & inspect the most recent N images
BASE_CAPTION_LIMIT = 10   # captions collected during a normal scan
MEDIA_WORKDIR_NAME = "media"

# --------------------------------------------------------------------------
# Similar-accounts discovery (core/similar.py) - deep analysis
SIMILAR_ACCOUNTS_LIMIT = 10

# Bio-link scanner (core/link_scan.py) - deep analysis
LINK_SCAN_LIMIT = 15
LINK_SCAN_TIMEOUT = 8.0
LINK_SCAN_DELAY = 0.5

# Cross-platform username footprint (core/osint_bridge.py)
# Heuristic: HTTP 200 on the public profile URL => username likely exists.
# --------------------------------------------------------------------------
OSINT_PLATFORMS: dict[str, str] = {
    "GitHub": "https://github.com/{username}",
    "Twitter / X": "https://x.com/{username}",
    "TikTok": "https://www.tiktok.com/@{username}",
    "Pinterest": "https://www.pinterest.com/{username}/",
}

# --------------------------------------------------------------------------
# Threat-indicator engine (core/indicators.py) - deep analysis
# Every rule is local (regex or arithmetic); weights feed a 0-100 score.
# --------------------------------------------------------------------------
INDICATOR_SEVERITY_WEIGHTS = {
    "info": 1,
    "low": 2,
    "medium": 5,
    "high": 10,
    "critical": 20,
}
INDICATOR_SCORE_CAP = 100

# Content analytics (core/analytics.py): below this many timestamped
# posts the heatmap/trend panels still render but trends are indicative.
ANALYTICS_MIN_POSTS = 4

# Mention inner-circle network (core/mentions.py)
MENTION_RANKING_LIMIT = 40

# Account integrity (core/consistency.py) - language ID reuse threshold
# lives in core/persona.py; nothing extra to tune here.

# --------------------------------------------------------------------------
# Bulk multi-target mode (core/bulk.py)
# Polite, sequential, public-data-only - private targets halt only
# themselves and are recorded in the summary.
# --------------------------------------------------------------------------
BULK_MAX_TARGETS = 50      # hard cap per run
BULK_DELAY = 2.0           # seconds between consecutive targets
BULK_SUMMARY_DIR = REPORT_DIR / "_bulk"

# --------------------------------------------------------------------------
# Report formatting
# --------------------------------------------------------------------------
REPORT_WIDTH = 58  # used by the plain-text report exporter

# Change monitoring (core/watchlist.py): per-username baseline snapshot
# stored next to the other reports and diffed on the next scan.
BASELINE_FILENAME = "baseline.json"
