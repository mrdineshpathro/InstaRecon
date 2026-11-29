"""
InstaRecon core package.

Layered, single-responsibility modules:

* fetcher         - raw Instagram retrieval (instaloader, back-off, ethics)
* parser          - normalises raw objects into plain dictionaries
* exporter        - JSON / CSV / TXT / HTML report writing
* html_report     - self-contained offline HTML renderer
* extractor       - regex based contact & crypto harvesting (deep)
* analyzer        - local NLP: topics, sentiment, emojis (deep)
* media_analyzer  - image downloads + EXIF forensics (deep)
* metrics         - engagement / follow-ratio / post frequency (deep)
* similar         - similar-accounts neighbourhood (deep, session needed)
* link_scan       - bio-link reputation scanner (deep)
* pii             - personal-info dossier from public texts (deep)
* persona         - geo/language/timezone persona intelligence (deep)
* watchlist       - baseline snapshots + change monitoring (all scans)
* risk            - composite account risk score (deep)
* osint_bridge    - cross-platform username footprint (deep)
* indicators      - threat-indicator rule engine, 50k+ local rules (deep)
* rulepacks       - seed-pack expansion -> data-driven detection rules
* analytics       - posting heatmap / engagement trend / hashtag lift (deep)
* mentions        - @mention inner-circle network (deep)
* consistency     - language + identity integrity checks (deep)
* bulk            - polite multi-target scanning + summaries
"""

from core.fetcher import (
    AccountNotFound,
    InstaFetcher,
    PrivateAccountError,
    RateLimitError,
)
from core.parser import DataParser
from core.exporter import Exporter
from core.html_report import render_html
from core.extractor import ContactCryptoExtractor
from core.analyzer import LocalCaptionAnalyzer
from core.media_analyzer import MediaForensics
from core.metrics import MetricsCalculator
from core.similar import SimilarAccount, SimilarAccountsFinder
from core.link_scan import BioLinkScanner, LinkScanResult
from core.pii import PIIDossier, PersonalInfoScanner
from core.persona import PersonaAnalyzer, PersonaProfile
from core.watchlist import ChangeReport, Watchlist
from core.risk import RiskCalculator, RiskScore
from core.osint_bridge import CrossPlatformOSINT
from core.indicators import IndicatorEngine, RULE_COUNT
from core.rulepacks import DataRule, get_data_rules, pack_counts
from core.analytics import ContentAnalytics, ContentReport
from core.mentions import MentionNetwork, MentionReport
from core.consistency import IntegrityChecker, IntegrityReport
from core.bulk import BulkItem, BulkReport, BulkScanner, parse_targets

__all__ = [
    "AccountNotFound",
    "InstaFetcher",
    "PrivateAccountError",
    "RateLimitError",
    "DataParser",
    "Exporter",
    "render_html",
    "ContactCryptoExtractor",
    "LocalCaptionAnalyzer",
    "MediaForensics",
    "MetricsCalculator",
    "SimilarAccount",
    "SimilarAccountsFinder",
    "BioLinkScanner",
    "LinkScanResult",
    "PIIDossier",
    "PersonalInfoScanner",
    "PersonaAnalyzer",
    "PersonaProfile",
    "ChangeReport",
    "Watchlist",
    "RiskCalculator",
    "RiskScore",
    "CrossPlatformOSINT",
    "IndicatorEngine",
    "RULE_COUNT",
    "DataRule",
    "get_data_rules",
    "pack_counts",
    "ContentAnalytics",
    "ContentReport",
    "MentionNetwork",
    "MentionReport",
    "IntegrityChecker",
    "IntegrityReport",
    "BulkItem",
    "BulkReport",
    "BulkScanner",
    "parse_targets",
]
