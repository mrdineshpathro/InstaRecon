#!/usr/bin/env python3
"""
InstaRecon - Instagram Public Profile Intelligence Tool.

Entry point: argument parsing, orchestration of the fetch -> parse ->
(analysis) -> display -> export pipeline.

Usage examples::

    python main.py                       # interactive prompt
    python main.py example_user          # base scan
    python main.py example_user -d       # deep analysis (14 modules)
    python main.py --bulk a,b,c          # bulk multi-target scan
    python main.py --bulk-file list.txt  # bulk from a file
    python main.py --about               # banner + footer + QR
    python main.py --donate              # Buy Me a Coffee QR
    python main.py example_user --show-qr

Ethics: only PUBLIC data is ever requested.  Private accounts halt the
tool immediately - no bypass, no guessing, no exceptions.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.prompt import Prompt

from config import (
    APP_NAME,
    BASE_CAPTION_LIMIT,
    BULK_MAX_TARGETS,
    BULK_SUMMARY_DIR,
    DEEP_CAPTION_LIMIT,
    DEEP_IMAGE_LIMIT,
    LINK_SCAN_LIMIT,
    LOG_FILE,
    MENTION_RANKING_LIMIT,
    OSINT_PLATFORMS,
    REPORT_DIR,
    SIMILAR_ACCOUNTS_LIMIT,
    VERSION,
)
from core.analytics import ContentAnalytics
from core.analyzer import LocalCaptionAnalyzer
from core.bulk import (
    BulkItem,
    BulkScanner,
    parse_targets,
)
from core.consistency import IntegrityChecker
from core.exporter import Exporter
from core.extractor import ContactCryptoExtractor
from core.fetcher import (
    AccountNotFound,
    InstaFetcher,
    PrivateAccountError,
    RateLimitError,
    FetchError,
    fetch_post_image_urls,
)
from core.indicators import IndicatorEngine
from core.link_scan import BioLinkScanner
from core.media_analyzer import MediaForensics
from core.mentions import MentionNetwork
from core.metrics import MetricsCalculator
from core.osint_bridge import CrossPlatformOSINT
from core.parser import DataParser
from core.persona import PersonaAnalyzer
from core.pii import PersonalInfoScanner
from core.risk import RiskCalculator
from core.similar import NOTE_EMPTY, NOTE_NO_SESSION, SimilarAccountsFinder
from core.watchlist import Watchlist
from ui.display import DisplayManager

log = logging.getLogger("instarecon")


# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------
def setup_logging() -> None:
    """Configure rotating-free file logging into logs/instarecon.log."""
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        filename=LOG_FILE,
        encoding="utf-8",
    )
    # Keep noisy third-party loggers out of our file.
    for noisy in ("urllib3", "matplotlib", "PIL"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _excepthook(exc_type, exc, tb) -> None:  # noqa: ANN001
    logging.getLogger("instarecon").critical(
        "Unhandled exception", exc_info=(exc_type, exc, tb)
    )
    sys.__excepthook__(exc_type, exc, tb)


# --------------------------------------------------------------------------
# Argument parsing
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            f"{APP_NAME} v{VERSION} - Instagram Public Profile "
            "Intelligence (public data only, ethical OSINT)."
        ),
        epilog=(
            "Ethics: private accounts are never accessed. "
            "For educational / ethical OSINT use only."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "username",
        nargs="?",
        help="Instagram username to scan (prompted when omitted)",
    )
    parser.add_argument(
        "-d",
        "--deep-analysis",
        action="store_true",
        help="run the advanced modules: regex extraction, NLP, EXIF, "
             "metrics and cross-platform OSINT",
    )
    parser.add_argument(
        "-a",
        "--about",
        action="store_true",
        help="print the banner, developer links and QR code, then exit",
    )
    parser.add_argument(
        "--donate",
        action="store_true",
        help="print the Buy Me a Coffee QR code and exit",
    )
    parser.add_argument(
        "-c",
        "--check",
        action="store_true",
        help="compare against the saved baseline and exit with code 3 "
             "if changes were found; never updates the baseline "
             "(ideal for cron/polling)",
    )
    bulk_group = parser.add_argument_group("bulk scanning")
    bulk_group.add_argument(
        "--bulk",
        metavar="USERS",
        help="comma/space-separated usernames to scan sequentially "
             f"(max {BULK_MAX_TARGETS} per run, polite delays)",
    )
    bulk_group.add_argument(
        "--bulk-file",
        metavar="FILE",
        help="file with one username per line (# comments allowed); "
             "writes reports/_bulk/summary.{json,csv,txt}",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="write the complete indicator-rule catalog "
             "(50k+ auditable rules) to reports/rules_catalog.txt "
             "and exit",
    )
    parser.add_argument(
        "--show-qr",
        action="store_true",
        help="append the Buy Me a Coffee QR code to the report output",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{APP_NAME} {VERSION}",
    )
    return parser


# --------------------------------------------------------------------------
# Main workflow
# --------------------------------------------------------------------------
def run_profile_scan(
    username: str,
    deep: bool,
    display: DisplayManager,
    *,
    update_baseline: bool = True,
    check_mode: bool = False,
) -> dict[str, Any]:
    """Fetch, analyse, report and export one username.

    Shared by single scans (:func:`cmd_scan`) and bulk runs
    (:func:`cmd_bulk`).  Returns an outcome dict::

        {"username", "status", "code", "message", "parsed", "deep",
         "paths", "changes", "previous_baseline", "has_changes"}

    ``status`` is one of ok / private / not-found / error.  ETHICS:
    a private account halts this target immediately - nothing else is
    collected for it - and never triggers a bypass.
    """
    outcome: dict[str, Any] = {
        "username": username,
        "status": "ok",
        "code": 0,
        "message": "",
        "parsed": None,
        "deep": None,
        "paths": {},
        "changes": None,
        "previous_baseline": None,
        "has_changes": False,
    }

    # -- session ------------------------------------------------------------
    display.step("Initializing session...")
    fetcher = InstaFetcher()

    display.step("Checking username validity...")
    try:
        with display.spinner(f"Fetching public data for @{username}..."):
            profile = fetcher.fetch_profile(username)
    except PrivateAccountError:
        # ETHICS: instant halt - nothing else is collected.
        display.private_warning(username)
        log.info("Scan of @%s halted (private).", username)
        outcome.update(
            status="private", code=2,
            message="Private account - halted.",
        )
        return outcome
    except AccountNotFound as exc:
        display.error(str(exc))
        outcome.update(status="not-found", code=1, message=str(exc))
        return outcome
    except RateLimitError as exc:
        display.error(str(exc))
        display.info("Tip: create a .env file with "
                     "INSTAGRAM_SESSIONID=<cookie> to reduce limits.")
        outcome.update(status="error", code=1, message=str(exc))
        return outcome
    except ValueError as exc:
        display.error(str(exc))
        outcome.update(status="error", code=1, message=str(exc))
        return outcome
    except FetchError as exc:
        display.error(f"Fetch failed: {exc}")
        outcome.update(
            status="error", code=1, message=f"Fetch failed: {exc}",
        )
        return outcome

    # -- posts --------------------------------------------------------------
    limit = DEEP_CAPTION_LIMIT if deep else BASE_CAPTION_LIMIT
    display.step(
        f"Fetching recent posts (up to {limit}) with polite delays..."
    )
    try:
        with display.spinner("Downloading public posts..."):
            posts = fetcher.fetch_recent_posts(profile, limit=limit)
    except RateLimitError as exc:
        display.error(str(exc))
        outcome.update(status="error", code=1, message=str(exc))
        return outcome

    # -- parse --------------------------------------------------------------
    display.step("Extracting metadata...")
    parsed = DataParser.parse_profile(profile, posts)

    # For deep analysis, prefetch the post image URLs (public CDN links)
    # while the instaloader objects are still at hand.
    post_images: list[tuple[str, str]] = []
    if deep:
        post_images = fetch_post_image_urls(posts, DEEP_IMAGE_LIMIT)

    # -- base report --------------------------------------------------------
    display.profile_report(parsed)

    # -- change monitoring (baseline diff) ----------------------------------
    watchlist = Watchlist()
    previous_baseline = watchlist.load(parsed["username"])
    outcome["previous_baseline"] = previous_baseline
    changes = None
    if previous_baseline is not None:
        changes = watchlist.diff(previous_baseline, parsed)
        parsed["change_monitor"] = changes.as_dict()
        display.change_monitor_report(changes)
    else:
        display.change_monitor_report(
            Watchlist.first_run_report()
        )
    outcome["changes"] = changes

    # -- deep analysis ------------------------------------------------------
    if deep:
        display.divider()
        display.step("Running deep analysis (local, no paid APIs)...")
        report_dir = REPORT_DIR / parsed["username"].lower()
        deep_data: dict[str, Any] = {}

        try:
            # ``deep_data`` is filled in place so any module that already
            # finished keeps its results when a later module fails.
            _run_deep(
                display, fetcher, profile, parsed, post_images,
                report_dir, deep_data,
            )
        except PrivateAccountError:
            display.private_warning(parsed["username"])
            outcome.update(
                status="private", code=2,
                message="Private account - halted.",
            )
            return outcome
        except RateLimitError as exc:
            display.error(f"Deep analysis interrupted: {exc}")
            display.warn("Partial results will still be exported.")
        except Exception as exc:  # keep going with partial data
            log.exception("Deep analysis failed")
            display.warn(f"Deep analysis error ({exc}); "
                         "exporting what was collected.")

        if deep_data:
            parsed["deep_analysis"] = deep_data
            _render_deep(display, deep_data)
            outcome["deep"] = deep_data

    # -- export -------------------------------------------------------------
    display.step("Generating reports...")
    paths = Exporter().export(parsed["username"], parsed)
    display.export_summary(paths)
    outcome["paths"] = paths
    outcome["parsed"] = parsed

    # -- baseline bookkeeping ----------------------------------------------
    # --check mode never writes the baseline (idempotent polling) and
    # signals detected changes via exit code 3 for scripting.
    if check_mode:
        if previous_baseline is None:
            display.info("--check: no baseline exists yet - run a normal "
                         "scan first to create one.")
        elif changes is not None and changes.changed:
            outcome["has_changes"] = True
            display.warn(
                f"--check: {changes.total_changes} change(s) detected "
                "since baseline (baseline NOT updated)."
            )
        else:
            display.success("--check: no changes since baseline.")
    elif update_baseline:
        saved = watchlist.save(parsed["username"], parsed)
        if previous_baseline is None:
            display.success(f"Baseline created: {saved.name} "
                            "(future scans will diff against it).")

    return outcome


def cmd_scan(args: argparse.Namespace, display: DisplayManager) -> int:
    """Run a (base or deep) single profile scan and export the reports."""
    # -- banner & prompt ---------------------------------------------------
    display.banner()

    username = (args.username or "").strip()
    if not username:
        username = Prompt.ask(
            "[bold magenta][?][/bold magenta] Enter Instagram Username"
        ).strip()
    if not username:
        display.error("No username provided.")
        return 1

    outcome = run_profile_scan(
        username,
        bool(args.deep_analysis),
        display,
        check_mode=bool(args.check),
    )
    if outcome["code"] != 0:
        return int(outcome["code"])

    # -- optional QR / footer ----------------------------------------------
    if args.show_qr:
        display.qr()
    display.ethics_notice()
    display.footer()
    return 3 if outcome.get("has_changes") else 0


def cmd_bulk(args: argparse.Namespace, display: DisplayManager) -> int:
    """Scan many targets sequentially; write aggregate summaries."""
    if args.check:
        display.error("--check applies to single scans, not --bulk.")
        return 1
    if args.username:
        display.error(
            "Pass either a username or --bulk/--bulk-file, not both."
        )
        return 1

    # -- gather targets ----------------------------------------------------
    if args.bulk_file:
        path = Path(args.bulk_file)
        if not path.is_file():
            display.error(f"Bulk file not found: {path}")
            return 1
        source = path.read_text(encoding="utf-8", errors="replace")
    else:
        source = args.bulk or ""

    valid, invalid = parse_targets(source)
    if not valid:
        display.error("No valid usernames found in the bulk input.")
        return 1
    if len(valid) > BULK_MAX_TARGETS:
        display.error(
            f"Too many targets ({len(valid)}); "
            f"limit is {BULK_MAX_TARGETS} per run."
        )
        return 1

    # -- run ---------------------------------------------------------------
    display.banner()
    for bad in invalid:
        display.warn(f"Skipping invalid username: {bad}")
    deep = bool(args.deep_analysis)
    display.step(
        f"Bulk scan: {len(valid)} target(s), "
        f"{'deep' if deep else 'base'} mode, "
        "polite sequential delays."
    )

    def _scan_one(username: str, run_deep: bool) -> BulkItem:
        outcome = run_profile_scan(username, run_deep, display)
        parsed = outcome.get("parsed") or {}
        deep_data = outcome.get("deep") or {}
        risk = deep_data.get("risk_score") or {}
        indicators = deep_data.get("indicators") or {}
        paths = outcome.get("paths") or {}
        export_dir = (
            str(paths["json"].parent) if "json" in paths else ""
        )
        return BulkItem(
            username=username,
            status=str(outcome["status"]),
            code=int(outcome["code"]),
            message=str(outcome["message"]),
            followers=int(parsed.get("followers") or 0),
            following=int(parsed.get("following") or 0),
            posts=int(parsed.get("posts") or 0),
            risk_band=str(risk.get("band", "")),
            indicators_band=str(indicators.get("band", "")),
            deep=run_deep,
            export_dir=export_dir,
        )

    def _progress(done: int, total: int, item: BulkItem) -> None:
        display.info(f"[{done}/{total}] @{item.username} → {item.status}")

    scanner = BulkScanner(_scan_one)
    try:
        report = scanner.run(valid, deep=deep, progress_cb=_progress)
    except ValueError as exc:
        display.error(str(exc))
        return 1

    # -- aggregate summary --------------------------------------------------
    display.divider()
    summary_paths = report.write_summaries(BULK_SUMMARY_DIR)
    display.bulk_summary(report, summary_paths)
    display.ethics_notice()
    display.footer()
    return report.exit_code()


def _run_deep(
    display: DisplayManager,
    fetcher: InstaFetcher,
    profile: Any,
    parsed: dict[str, Any],
    post_images: list[tuple[str, str]],
    report_dir: Path,
    deep: dict[str, Any],
) -> dict[str, Any]:
    """Run all fourteen deep modules under one progress bar.

    Results are written directly into ``deep`` so that partial progress
    survives if a later module raises.
    """
    recent = parsed.get("recent_captions", [])

    with display.deep_progress() as progress:
        # 1. Regex extraction ---------------------------------------------
        task = progress.add_task("Regex extraction", total=1)
        texts = [parsed.get("biography", "")] + [
            c.get("caption", "") for c in recent
        ]
        deep["extraction"] = ContactCryptoExtractor().extract(texts).as_dict()
        progress.advance(task)

        # 2. Local NLP -----------------------------------------------------
        task = progress.add_task("NLP topic / sentiment analysis", total=1)
        deep["nlp"] = LocalCaptionAnalyzer().analyze(
            c.get("caption", "") for c in recent
        ).as_dict()
        progress.advance(task)

        # 3. Personal-info dossier (public text patterns) ------------------
        task = progress.add_task("Personal-info dossier", total=1)
        deep["personal_info"] = PersonalInfoScanner().scan(
            bio=parsed.get("biography", ""),
            captions=[c.get("caption", "") for c in recent],
            self_handle=parsed.get("username", ""),
        ).as_dict()
        progress.advance(task)

        # 4. Media EXIF ----------------------------------------------------
        total_images = len(post_images) + 1  # + profile picture
        task = progress.add_task(
            "EXIF forensics (downloading images)",
            total=max(total_images, 1),
        )
        forensics = MediaForensics(report_dir, max_images=DEEP_IMAGE_LIMIT)
        records = forensics.collect(
            parsed.get("profile_pic_url", ""),
            post_images,
            progress_cb=lambda: progress.advance(task),
        )
        progress.update(task, completed=progress.tasks[task].total)
        deep["exif"] = [r.as_dict() for r in records]

        # 5. Account metrics -----------------------------------------------
        task = progress.add_task("Account health metrics", total=1)
        deep["metrics"] = MetricsCalculator().calculate(
            followers=parsed.get("followers", 0),
            following=parsed.get("following", 0),
            posts=recent,
        ).as_dict()
        progress.advance(task)

        # 6. Similar-accounts discovery (needs session cookie) -------------
        task = progress.add_task(
            "Similar-accounts discovery",
            total=max(SIMILAR_ACCOUNTS_LIMIT, 1),
        )
        similar_raw = fetcher.fetch_similar_profiles(
            profile, limit=SIMILAR_ACCOUNTS_LIMIT
        )
        if similar_raw:
            similar = SimilarAccountsFinder.from_profiles(
                similar_raw, limit=SIMILAR_ACCOUNTS_LIMIT
            )
        else:
            note = (
                NOTE_NO_SESSION if not fetcher.has_session else NOTE_EMPTY
            )
            similar = SimilarAccountsFinder.from_profiles(
                [], limit=SIMILAR_ACCOUNTS_LIMIT, note=note
            )
        deep["similar_accounts"] = similar.as_dict()
        progress.update(task, completed=progress.tasks[task].total)

        # 7. Bio-link scanner ----------------------------------------------
        bio_links = list(parsed.get("bio_links") or [])
        task = progress.add_task(
            "Bio-link scan",
            total=max(min(len(bio_links), LINK_SCAN_LIMIT), 1),
        )
        with BioLinkScanner(limit=LINK_SCAN_LIMIT) as scanner:
            deep["link_scan"] = [
                r.as_dict()
                for r in scanner.scan(
                    bio_links,
                    progress_cb=lambda: progress.advance(task),
                )
            ]
        progress.update(task, completed=progress.tasks[task].total)

        # 8. Persona & geo intelligence (local) ----------------------------
        task = progress.add_task("Persona & geo intelligence", total=1)
        deep["persona"] = PersonaAnalyzer().analyze(
            captions=recent,
            bio=parsed.get("biography", ""),
        ).as_dict()
        progress.advance(task)

        # 9. Composite risk score (local, derived from phases 1/5/7) ------
        task = progress.add_task("Account risk score", total=1)
        deep["risk_score"] = RiskCalculator().calculate(
            parsed=parsed,
            extraction=deep.get("extraction"),
            metrics=deep.get("metrics"),
            link_scan=deep.get("link_scan"),
        ).as_dict()
        progress.advance(task)

        # 10. Cross-platform OSINT -----------------------------------------
        task = progress.add_task(
            "Cross-platform username footprint",
            total=len(OSINT_PLATFORMS),
        )
        with CrossPlatformOSINT() as bridge:
            footprint = bridge.check(
                parsed.get("username", ""),
                progress_cb=lambda _r: progress.advance(task),
            )
        progress.update(task, completed=progress.tasks[task].total)
        deep["footprint"] = [r.as_dict() for r in footprint]

        # 11. Threat-indicator engine (all prior phases as context) --------
        task = progress.add_task("Threat-indicator engine", total=1)
        deep["indicators"] = IndicatorEngine().evaluate(parsed, deep)
        progress.advance(task)

        # 12. Content analytics (heatmap / trend / hashtags) ---------------
        task = progress.add_task("Content analytics", total=1)
        deep["content_analytics"] = ContentAnalytics().analyse(
            parsed
        ).as_dict()
        progress.advance(task)

        # 13. Mention inner-circle network ---------------------------------
        task = progress.add_task("Mention network", total=1)
        deep["mentions"] = MentionNetwork().analyse(
            parsed, limit=MENTION_RANKING_LIMIT
        ).as_dict()
        progress.advance(task)

        # 14. Account integrity (language + identity markers) --------------
        task = progress.add_task("Account integrity checks", total=1)
        deep["integrity"] = IntegrityChecker().check(
            parsed, persona=deep.get("persona")
        ).as_dict()
        progress.advance(task)

    return deep


def _render_deep(display: DisplayManager, deep: dict[str, Any]) -> None:
    """Render every deep-analysis panel in order."""
    if deep.get("extraction"):
        display.extraction_report(deep["extraction"])
    if deep.get("nlp"):
        display.nlp_report(deep["nlp"])
    if deep.get("personal_info"):
        display.pii_report(deep["personal_info"])
    if deep.get("exif"):
        display.exif_report(deep["exif"])
    if deep.get("metrics"):
        display.metrics_report(deep["metrics"])
    if deep.get("similar_accounts"):
        display.similar_report(deep["similar_accounts"])
    if deep.get("link_scan"):
        display.link_scan_report(deep["link_scan"])
    if deep.get("persona"):
        display.persona_report(deep["persona"])
    if deep.get("risk_score"):
        display.risk_score_report(deep["risk_score"])
    if deep.get("footprint"):
        display.footprint_report(deep["footprint"])
    if deep.get("indicators"):
        display.indicators_report(deep["indicators"])
    if deep.get("content_analytics"):
        display.analytics_report(deep["content_analytics"])
    if deep.get("mentions"):
        display.mentions_report(deep["mentions"])
    if deep.get("integrity"):
        display.integrity_report(deep["integrity"])


def cmd_list_rules(display: DisplayManager) -> int:
    """Write the complete indicator-rule catalog for auditing."""
    display.banner()
    display.step("Building indicator-rule catalog (local)...")
    engine = IndicatorEngine()
    rows = engine.catalog_rows()
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / "rules_catalog.txt"
    lines = ["id\tseverity\tcategory\tpack\tname"]
    lines.extend("\t".join(row) for row in rows)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    display.success(f"{len(rows):,} rules written to {path}")
    for pack, count in sorted(
        engine.inventory_packs.items(), key=lambda kv: -kv[1]
    ):
        display.info(f"  pack {pack}: {count:,} rule(s)")
    display.footer()
    return 0


def cmd_about(display: DisplayManager) -> int:
    """Banner + developer links + QR, then exit."""
    display.banner()
    display.footer()
    display.qr()
    return 0


def cmd_donate(display: DisplayManager) -> int:
    """Buy Me a Coffee QR only, then exit."""
    display.app_header()
    display.info("Support the development of InstaRecon:")
    display.qr()
    display.footer(compact=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    setup_logging()
    sys.excepthook = _excepthook
    log.info("CLI invoked with args: %s", vars(args))

    display = DisplayManager(Console())

    try:
        if args.about:
            return cmd_about(display)
        if args.donate:
            return cmd_donate(display)
        if args.list_rules:
            return cmd_list_rules(display)
        if args.bulk or args.bulk_file:
            return cmd_bulk(args, display)
        return cmd_scan(args, display)
    except KeyboardInterrupt:
        display.warn("\nInterrupted by user.")
        return 130
    except Exception as exc:  # last-resort guard
        log.exception("Fatal error")
        display.error(f"Fatal error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
