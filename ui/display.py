"""
InstaRecon - Rich terminal presentation layer.

One class (:class:`DisplayManager`) renders every section of the CLI:
step logs, the base profile report, and - during ``--deep-analysis`` -
the extraction, NLP, EXIF, metrics and cross-platform footprint tables.
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from rich.console import Console, Group
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from config import APP_NAME, ETHICS_WARNING, PRIVATE_ACCOUNT_WARNING, VERSION
from ui.banner import render_banner
from ui.footer import render_footer, render_qr

# Flags that deserve maximum attention in the link-scan table.
_HIGH_RISK_FLAGS = frozenset(
    {"url-shortener", "punycode-domain", "ip-address-host",
     "connection-error", "http-error", "suspicious-tld"}
)


def _esc_markup(value: str) -> str:
    """Escape characters that would break rich markup in links."""
    return str(value).replace("[", "\\[").replace("]", "\\]")


def _fmt_value(value: Any) -> str:
    """Format baseline-diff values for the change-monitor table."""
    if value is None or value == "":
        return "[dim]—[/]"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (int, float)):
        return f"{value:,}"
    text = str(value)
    flat = " ".join(text.split())
    if len(flat) > 64:
        flat = flat[:63] + "…"
    return flat


class DisplayManager:
    """All rich-based rendering for InstaRecon lives here."""

    def __init__(self, console: Console | None = None) -> None:
        self.console = console or Console()

    # ------------------------------------------------------------------
    # Generic chrome
    # ------------------------------------------------------------------
    def banner(self) -> None:
        render_banner(self.console)

    def footer(self, compact: bool = False) -> None:
        render_footer(self.console, compact=compact)

    def qr(self, width: int = 46) -> None:
        render_qr(self.console, width=width)

    def step(self, message: str) -> None:
        self.console.print(f"[bold cyan][*][/] {message}")

    def success(self, message: str) -> None:
        self.console.print(f"[bold green][+][/] {message}")

    def warn(self, message: str) -> None:
        self.console.print(f"[bold yellow][!][/] {message}")

    def error(self, message: str) -> None:
        self.console.print(f"[bold red][-][/] {message}")

    def info(self, message: str) -> None:
        self.console.print(f"[dim][·][/] {message}")

    @contextmanager
    def spinner(self, message: str) -> Iterator[None]:
        """Show a spinner while the enclosed block runs."""
        with self.console.status(
            f"[bold magenta]{message}[/]", spinner="dots"
        ) as status:
            try:
                yield status
            finally:
                status.stop()

    @contextmanager
    def deep_progress(self) -> Iterator[Progress]:
        """Progress bar UI for the five deep-analysis phases."""
        progress = Progress(
            SpinnerColumn(),
            TextColumn("[bold magenta]{task.description}"),
            BarColumn(bar_width=28),
            TextColumn("[cyan]{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=self.console,
            transient=True,
        )
        with progress:
            yield progress

    # ------------------------------------------------------------------
    # Privacy enforcement
    # ------------------------------------------------------------------
    def private_warning(self, username: str) -> None:
        """Strict, unmissable halt notice for private accounts."""
        body = Text(justify="center")
        body.append(f"@{username}\n\n", style="bold white")
        body.append(PRIVATE_ACCOUNT_WARNING + "\n\n", style="bold red")
        body.append(
            "No posts, followers, contact details or media were fetched.\n",
            style="yellow",
        )
        body.append(
            "Ethical OSINT respects privacy boundaries.",
            style="italic bright_white",
        )
        self.console.print(
            Panel(
                body,
                title="[bold red]⛔ PRIVATE ACCOUNT - HALTED[/]",
                title_align="center",
                border_style="red",
                padding=(1, 2),
            )
        )

    # ------------------------------------------------------------------
    # Base report
    # ------------------------------------------------------------------
    def profile_report(self, data: dict[str, Any]) -> None:
        """Render the main PROFILE REPORT panel."""
        table = Table(
            box=None,
            show_header=False,
            show_edge=False,
            padding=(0, 1),
            expand=True,
        )
        table.add_column("Key", style="bold magenta", width=13, no_wrap=True)
        table.add_column("Value", style="white")

        privacy = (
            "[bold red]Private[/]"
            if data.get("is_private")
            else "[bold green]Public[/]"
        )
        verified = "Yes" if data.get("is_verified") else "No"
        business = "Yes" if data.get("is_business_account") else "No"
        account_url = str(data.get("account_url") or "-")

        rows: list[tuple[str, str]] = [
            ("Username", str(data.get("username", "-"))),
            ("Full Name", str(data.get("full_name") or "-")),
            ("Bio", str(data.get("biography") or "-")),
            ("URL", f"[link={account_url}]{account_url}[/link]"),
            ("Privacy", privacy),
            ("Verified", verified),
            ("Business", business),
            ("Category", str(data.get("category") or "-")),
            ("Followers", f"{int(data.get('followers', 0)):,}"),
            ("Following", f"{int(data.get('following', 0)):,}"),
            ("Posts", f"{int(data.get('posts', 0)):,}"),
            ("Biz Email", str(data.get("business_email") or "-")),
            ("Biz Phone", str(data.get("business_phone") or "-")),
        ]

        links = data.get("bio_links") or []
        if links:
            rows.append(("Links", "\n".join(
                f"[link={u}]{u}[/link]" for u in links
            )))
        tags = data.get("hashtags") or []
        if tags:
            preview = " ".join(f"#{t}" for t in tags[:12])
            if len(tags) > 12:
                preview += f" … (+{len(tags) - 12})"
            rows.append(("Hashtags", preview))

        captions = data.get("recent_captions") or []
        if captions:
            shown = captions[:3]
            preview_lines = []
            for i, post in enumerate(shown, start=1):
                caption = (post.get("caption") or "").strip()
                if len(caption) > 90:
                    caption = caption[:87] + "..."
                caption = caption or "(no caption)"
                preview_lines.append(
                    f"{i}. {caption}  [dim](♥ {post.get('likes', 0):,} · "
                    f"💬 {post.get('comments', 0):,})[/]"
                )
            rows.append(("Recent", "\n".join(preview_lines)))

        for label, value in rows:
            table.add_row(label, value)

        self.console.print()
        self.console.print(
            Panel(
                table,
                title="[bold magenta]PROFILE REPORT[/]",
                title_align="center",
                border_style="magenta",
                subtitle=f"[dim]{data.get('fetched_at', '')}[/]",
            )
        )

    # ------------------------------------------------------------------
    # Deep-analysis sections
    # ------------------------------------------------------------------
    def extraction_report(self, extraction: Any) -> None:
        """Contacts & crypto harvest (core.extractor.ExtractionResult)."""
        data = extraction.as_dict() if hasattr(extraction, "as_dict") \
            else extraction

        table = Table(
            box=None,
            show_edge=False,
            header_style="bold bright_magenta",
            expand=True,
        )
        table.add_column("Type", style="bold cyan", width=14)
        table.add_column("Value", style="white")

        added = False

        def add(kind: str, value: str) -> None:
            nonlocal added
            added = True
            table.add_row(kind, value)

        for email in data.get("emails", []):
            add("📧 Email", f"[link=mailto:{email}]{email}[/link]")
        for phone in data.get("phones", []):
            add("📞 Phone", phone)
        for chain, addrs in (data.get("crypto") or {}).items():
            for addr in addrs:
                add(f"🪙 {chain}", addr)
        for handle in data.get("telegram", []):
            add("✈ Telegram", f"[link=https://t.me/{handle}]"
                              f"t.me/{handle}[/link]")
        for number in data.get("whatsapp", []):
            add("💬 WhatsApp", f"[link=https://wa.me/{number}]"
                               f"wa.me/{number}[/link]")

        if not added:
            body = Text(
                "No hidden emails, phones, wallet addresses or "
                "messaging handles found in the public texts.",
                style="dim",
            )
        else:
            body = table

        scanned = data.get("texts_scanned", 0)
        chars = data.get("characters_scanned", 0)
        self.console.print(
            Panel(
                body,
                title="[bold bright_blue]CONTACT & CRYPTO EXTRACTION[/]",
                title_align="center",
                border_style="bright_blue",
                subtitle=f"[dim]{data.get('total_hits', 0)} hit(s) · "
                         f"{scanned} text(s) · {chars:,} chars[/]",
            )
        )

    def nlp_report(self, analysis: Any) -> None:
        """Topics / sentiment / emojis (core.analyzer.CaptionAnalysis)."""
        data = analysis.as_dict() if hasattr(analysis, "as_dict") \
            else analysis

        # -- topics table --------------------------------------------------
        topics = Table(
            box=None,
            show_edge=False,
            header_style="bold bright_magenta",
            title="[bold]Top terms[/]",
            title_style="bold bright_magenta",
        )
        topics.add_column("#", justify="right", style="dim", width=3)
        topics.add_column("Term", style="bold white")
        topics.add_column("Count", justify="right", style="cyan")
        for rank, (term, count) in enumerate(
            data.get("top_terms", [])[:10], start=1
        ):
            topics.add_row(str(rank), term, str(count))

        # -- sentiment block ----------------------------------------------
        label = data.get("sentiment_label", "Neutral")
        colour = {
            "Positive": "green",
            "Negative": "red",
            "Neutral": "yellow",
        }.get(label, "white")
        polarity = float(data.get("avg_polarity", 0.0))

        sentiment = Table(
            box=None,
            show_edge=False,
            title="[bold]Sentiment[/]",
            title_style="bold bright_magenta",
        )
        sentiment.add_column("Metric", style="bold white", width=18)
        sentiment.add_column("Value", style="white")
        sentiment.add_row(
            "Overall",
            f"[bold {colour}]{label}[/]  "
            f"(avg polarity {polarity:+.3f})",
        )
        sentiment.add_row(
            "Distribution",
            self._sentiment_bar(data),
        )
        counts = data.get("sentiment_counts", {})
        sentiment.add_row(
            "Captions",
            f"[green]+{counts.get('Positive', 0)}[/] · "
            f"[yellow]={counts.get('Neutral', 0)}[/] · "
            f"[red]-{counts.get('Negative', 0)}[/]  "
            f"[dim](of {data.get('caption_count', 0)} scanned)[/]",
        )

        # -- emojis --------------------------------------------------------
        emojis = Table(
            box=None,
            show_edge=False,
            title="[bold]Top emojis[/]",
            title_style="bold bright_magenta",
        )
        emojis.add_column("Emoji", justify="center", width=6)
        emojis.add_column("Count", justify="right", style="cyan")
        top_emojis = data.get("top_emojis", [])
        for emo, count in top_emojis[:8]:
            emojis.add_row(emo, str(count))
        if not top_emojis:
            emojis.add_row("[dim]-[/]", "[dim]none[/]")

        grid = Table.grid(expand=True)
        grid.add_column(ratio=2)
        grid.add_column(ratio=2)
        grid.add_column(ratio=1)
        grid.add_row(topics, sentiment, emojis)

        words = data.get("total_words", 0)
        unique = data.get("unique_words", 0)
        self.console.print(
            Panel(
                grid,
                title="[bold bright_magenta]NLP & TOPIC ANALYSIS[/]",
                title_align="center",
                border_style="bright_magenta",
                subtitle=f"[dim]{data.get('caption_count', 0)} captions · "
                         f"{words:,} words · {unique:,} unique[/]",
            )
        )

    @staticmethod
    def _sentiment_bar(data: dict[str, Any], width: int = 22) -> str:
        """Build a three-segment sentiment distribution bar."""
        pos = data.get("positive_pct", 0.0)
        neu = data.get("neutral_pct", 0.0)
        neg = data.get("negative_pct", 0.0)
        pos_cells = round(pos / 100 * width)
        neg_cells = round(neg / 100 * width)
        neu_cells = max(width - pos_cells - neg_cells, 0)
        return (
            f"[green]{'█' * pos_cells}[/]"
            f"[yellow]{'█' * neu_cells}[/]"
            f"[red]{'█' * neg_cells}[/]"
            f"  {pos:.0f}% / {neu:.0f}% / {neg:.0f}%"
        )

    def exif_report(self, records: list[Any]) -> None:
        """EXIF forensics table (core.media_analyzer.ExifRecord)."""
        table = Table(
            header_style="bold bright_blue",
            border_style="blue",
            expand=True,
        )
        table.add_column("Source", style="bold white", no_wrap=True)
        table.add_column("Camera")
        table.add_column("Software")
        table.add_column("Taken")
        table.add_column("GPS")
        table.add_column("Status", justify="center")

        stripped_count = 0
        for record in records:
            data = record.as_dict() if hasattr(record, "as_dict") \
                else record
            stripped = bool(data.get("stripped", True))
            stripped_count += int(stripped)

            camera = " ".join(
                p for p in (
                    data.get("camera_make", ""),
                    data.get("camera_model", ""),
                ) if p
            ) or "[dim]-[/]"
            software = data.get("software", "") or "[dim]-[/]"
            taken = data.get("datetime_taken", "") or "[dim]-[/]"
            gps = data.get("gps", "") or "[dim]-[/]"
            if data.get("gps_latitude") is not None:
                gps = (
                    f"[bold red]📍 {gps}[/]"
                )
            status = (
                "[bold yellow]STRIPPED[/]"
                if stripped
                else "[bold green]EXIF FOUND[/]"
            )
            table.add_row(
                str(data.get("source", "?")),
                camera,
                software,
                taken,
                gps,
                status,
            )

        note = Text(
            "Instagram re-processes uploads and usually strips EXIF "
            "(GPS/camera) - 'STRIPPED' is the expected outcome.",
            style="dim",
        )
        body = Group(table, note)
        self.console.print(
            Panel(
                body if records else
                Text("[dim]No images available for EXIF inspection.[/]"),
                title="[bold bright_blue]MEDIA EXIF FORENSICS[/]",
                title_align="center",
                border_style="bright_blue",
                subtitle=f"[dim]{len(records)} image(s) · "
                         f"{stripped_count} stripped[/]",
            )
        )

    def metrics_report(self, metrics: Any) -> None:
        """Account health metrics (core.metrics.AccountMetrics)."""
        data = metrics.as_dict() if hasattr(metrics, "as_dict") \
            else metrics

        table = Table(
            header_style="bold bright_green",
            border_style="green",
            expand=True,
        )
        table.add_column("Metric", style="bold white", width=20)
        table.add_column("Value", justify="right", style="cyan", width=14)
        table.add_column("Verdict / Notes", style="white")

        table.add_row(
            "Engagement Rate",
            f"{data.get('engagement_rate', 0.0):.2f}%",
            data.get("engagement_verdict", ""),
        )
        table.add_row(
            "Avg Likes / Comments",
            f"{data.get('avg_likes', 0):,.0f} / "
            f"{data.get('avg_comments', 0):,.0f}",
            f"[dim]sample: {data.get('posts_sampled', 0)} post(s)[/]",
        )
        table.add_row(
            "Follow Ratio",
            f"{data.get('follow_ratio', 0.0):.3f}",
            data.get("follow_verdict", ""),
        )
        table.add_row(
            "Post Frequency",
            f"{data.get('avg_days_between_posts', 0.0):.1f} d",
            data.get("frequency_verdict", ""),
        )

        notes = data.get("notes") or []
        body: Group = Group(table)
        if notes:
            body = Group(
                table,
                Text("\n".join(f"· {n}" for n in notes), style="yellow"),
            )

        self.console.print(
            Panel(
                body,
                title="[bold bright_green]ACCOUNT HEALTH METRICS[/]",
                title_align="center",
                border_style="bright_green",
            )
        )

    def pii_report(self, dossier: Any) -> None:
        """Personal-info dossier panel (core.pii.PIIDossier)."""
        data = dossier.as_dict() if hasattr(dossier, "as_dict") else dossier
        items = data.get("items") or []

        if not items:
            body = Text(
                "No personal-info patterns found in the public texts.",
                style="dim",
            )
        else:
            table = Table(
                header_style="bold bright_red",
                border_style="red",
                expand=True,
            )
            table.add_column("Sens.", justify="center", width=8)
            table.add_column("Category", style="bold white", width=16)
            table.add_column("Value", overflow="ellipsis", max_width=38)
            table.add_column("Source(s)", style="dim", width=18)
            table.add_column("N", justify="right", width=3)
            table.add_column("Conf.", justify="center", width=8)

            sens_style = {
                "high": "[bold red]HIGH[/]",
                "medium": "[yellow]med[/]",
                "low": "[dim]low[/]",
            }
            for item in items:
                table.add_row(
                    sens_style.get(item.get("sensitivity"), "?"),
                    str(item.get("label", item.get("kind", "?"))),
                    str(item.get("value", "")),
                    ", ".join(item.get("sources") or [])[:38],
                    str(item.get("count", 1)),
                    str(item.get("confidence", "-")),
                )
            body = table

        high = int(data.get("high_sensitivity_count", 0))
        subtitle = (
            f"[dim]{data.get('item_count', 0)} item(s) · "
            f"{data.get('total_mentions', 0)} mention(s) · "
        )
        if high:
            subtitle += f"[bold red]{high} high-sensitivity[/]"
        else:
            subtitle += "no high-sensitivity items"
        subtitle += "[/]"

        self.console.print(
            Panel(
                Group(
                    body,
                    Text(
                        "Public text only · heuristic hints, "
                        "not verified facts.",
                        style="dim",
                    ),
                ),
                title="[bold bright_red]PERSONAL INFO DOSSIER[/]",
                title_align="center",
                border_style="bright_red",
                subtitle=subtitle,
            )
        )

    def persona_report(self, profile: Any) -> None:
        """Geo / language / timezone panel (core.persona.PersonaProfile)."""
        data = profile.as_dict() if hasattr(profile, "as_dict") else profile

        # -- locations ------------------------------------------------------
        places = data.get("locations") or []
        if places:
            loc_text = "  ".join(
                f"[bold white]{p['place']}[/] [dim]×{p['count']}[/]"
                for p in places[:6]
            )
        else:
            loc_text = "[dim]no place mentions found[/]"

        # -- language -------------------------------------------------------
        lang = data.get("language") or {}
        primary = str(lang.get("primary", "unknown"))
        confidence = float(lang.get("confidence", 0.0) or 0.0)
        dist = lang.get("distribution") or []
        if primary == "unknown":
            lang_text = "[dim]undetermined[/]"
        else:
            cells = round(confidence * 16)
            bar = (
                f"[bold cyan]{'█' * cells}[/]"
                f"[dim]{'░' * (16 - cells)}[/]"
            )
            lang_text = f"[bold white]{primary}[/] {bar} {confidence:.0%}"
            if dist and len(dist) > 1:
                extra = ", ".join(
                    f"{d['language']} {d['share']:.0%}"
                    for d in dist[1:3]
                )
                lang_text += f"  [dim](mixed: {extra})[/]"

        # -- timezone fits ---------------------------------------------------
        fits = data.get("timezone_fits") or []
        if fits:
            tz_lines = []
            for index, tz in enumerate(fits):
                marker = "[bold green]◄ best[/]" if index == 0 else ""
                tz_lines.append(
                    f"  [bold white]{tz['offset_text']}[/]  "
                    f"{tz.get('label', '')}  "
                    f"[cyan]{tz['fit_pct']}%[/] fit  "
                    f"[dim]local activity {tz.get('local_activity', '?')}h[/] "
                    f"{marker}"
                )
            tz_text = "\n".join(tz_lines)
        else:
            tz_text = f"[dim]{data.get('note', 'insufficient data')}[/]"

        # -- UTC activity histogram ------------------------------------------
        hist = data.get("activity_histogram_utc") or [0] * 24
        peak = max(hist) if hist and max(hist) > 0 else 1
        blocks = "▁▂▃▄▅▆▇█"
        hist_line = "".join(
            blocks[min(int((h / peak) * (len(blocks) - 1)),
                       len(blocks) - 1)]
            for h in hist
        )
        hist_text = (
            f"[bright_magenta]{hist_line}[/]  "
            f"[dim]00 06 12 18 23 (UTC hour)[/]"
        )

        grid = Table.grid(expand=True)
        grid.add_column(width=13, style="bold bright_cyan")
        grid.add_column()
        grid.add_row("Locations", loc_text)
        grid.add_row("Language", lang_text)
        grid.add_row("Timezone fit", tz_text)
        grid.add_row("Activity", hist_text)

        self.console.print(
            Panel(
                Group(
                    grid,
                    Text(
                        str(data.get("note", "")
                            ) or "Heuristic derived from public posts "
                                 "only - not a verified location.",
                        style="dim",
                    ),
                ),
                title="[bold bright_cyan]PERSONA & GEO INTELLIGENCE[/]",
                title_align="center",
                border_style="bright_cyan",
                subtitle=f"[dim]{data.get('posts_analysed', 0)} "
                         f"timestamped post(s)[/]",
            )
        )

    def change_monitor_report(self, report: Any) -> None:
        """Baseline diff panel (core.watchlist.ChangeReport)."""
        data = report.as_dict() if hasattr(report, "as_dict") else report

        if data.get("first_run"):
            self.console.print(
                Panel(
                    Text(
                        "No baseline yet - one is saved after this scan; "
                        "future runs will show a change report here.\n"
                        "Tip: use --check to compare without updating "
                        "the baseline (exit code 3 = changes found).",
                        style="dim",
                    ),
                    title="[bold bright_blue]CHANGE MONITORING[/]",
                    title_align="center",
                    border_style="bright_blue",
                )
            )
            return

        if not data.get("changed"):
            since = str(data.get("baseline_at", ""))[:19] or "previous run"
            self.console.print(
                Panel(
                    Text(
                        f"No changes detected since baseline "
                        f"({since} UTC).",
                        style="bold green",
                        justify="center",
                    ),
                    title="[bold bright_blue]CHANGE MONITORING[/]",
                    title_align="center",
                    border_style="bright_blue",
                )
            )
            return

        table = Table(
            header_style="bold bright_blue",
            border_style="blue",
            expand=True,
        )
        table.add_column("Field", style="bold white", width=15)
        table.add_column("Previous")
        table.add_column("Current")
        table.add_column("Δ", justify="right", width=12)

        for change in data.get("changes") or []:
            before = _fmt_value(change.get("before"))
            after = _fmt_value(change.get("after"))
            delta = change.get("delta")
            if delta is not None:
                sign = "+" if delta > 0 else ""
                colour = "green" if delta > 0 else (
                    "red" if delta < 0 else "dim"
                )
                delta_text = f"[bold {colour}]{sign}{delta:,}[/]"
            else:
                delta_text = "[dim]changed[/]"
            table.add_row(
                str(change.get("label", change.get("field", "?"))),
                before,
                after,
                delta_text,
            )

        added = data.get("hashtags_added") or []
        removed = data.get("hashtags_removed") or []
        if added or removed:
            parts = []
            if added:
                parts.append(
                    "[green]+"
                    + " ".join("#" + t for t in added[:10])
                    + "[/]"
                )
            if removed:
                parts.append(
                    "[red]-"
                    + " ".join("#" + t for t in removed[:10])
                    + "[/]"
                )
            table.add_row("Hashtags", "", "", "  ".join(parts))

        since = str(data.get("baseline_at", ""))[:19] or "previous"
        total = int(data.get("total_changes", 0))
        self.console.print(
            Panel(
                table,
                title=f"[bold bright_red]CHANGE MONITORING · "
                      f"{total} CHANGE(S)[/]",
                title_align="center",
                border_style="bright_red",
                subtitle=f"[dim]baseline {since} UTC[/]",
            )
        )

    def risk_score_report(self, risk: Any) -> None:
        """Composite risk panel (core.risk.RiskScore)."""
        data = risk.as_dict() if hasattr(risk, "as_dict") else risk
        score = int(data.get("score", 0))
        band = str(data.get("band", "LOW"))
        colour = {"LOW": "green", "MODERATE": "yellow",
                  "HIGH": "red"}.get(band, "white")

        # 20-cell gauge coloured by band.
        filled = round(score / 100 * 20)
        gauge = (
            f"[{colour}]{'█' * filled}[/]"
            f"[dim]{'░' * (20 - filled)}[/]"
        )

        header = Table.grid(expand=True)
        header.add_column(ratio=1)
        header.add_column(justify="right", width=34)
        header.add_row(
            Text(data.get("verdict", ""), style="white"),
            Text(f"{score}/100  {gauge}  [{band}]",
                 style=f"bold {colour}"),
        )

        factors = Table(
            box=None,
            show_edge=False,
            header_style="bold bright_cyan",
        )
        factors.add_column("Signal", style="white")
        factors.add_column("Impact", justify="right", width=10)
        for factor in data.get("factors") or []:
            points = int(factor.get("points", 0))
            if points > 0:
                impact = f"[bold red]+{points}[/]"
            elif points < 0:
                impact = f"[bold green]{points}[/]"
            else:
                impact = "[dim]0[/]"
            factors.add_row(str(factor.get("signal", "")), impact)
        if not data.get("factors"):
            factors.add_row("[dim]No notable signals.[/]", "")

        body = Group(header, Text(""), factors)
        self.console.print(
            Panel(
                body,
                title=f"[bold {colour}]ACCOUNT RISK SCORE[/]",
                title_align="center",
                border_style=colour,
                subtitle=f"[dim]{data.get('signals_checked', 0)} "
                         f"signals checked · heuristic triage aid[/]",
            )
        )

    def indicators_report(self, data: dict[str, Any]) -> None:
        """Threat-indicator engine panel (core.indicators.IndicatorEngine)."""
        score = int(data.get("score", 0))
        band = str(data.get("band", "CLEAR"))
        colour = {
            "CLEAR": "green", "GUARDED": "yellow",
            "ELEVATED": "red", "SEVERE": "bright_red",
        }.get(band, "white")
        hits = data.get("hits") or []

        sev_style = {
            "critical": "[bold red]CRIT[/]",
            "high": "[bold red]high[/]",
            "medium": "[yellow]med [/]",
            "low": "[dim]low [/]",
            "info": "[dim]info[/]",
        }

        if not hits:
            body: Any = Text(
                f"No indicator matched across "
                f"{data.get('rules_evaluated', 0)} rules.",
                style="dim",
            )
        else:
            table = Table(
                header_style="bold bright_cyan",
                border_style="grey23",
                expand=True,
            )
            table.add_column("Sev.", justify="center", width=6)
            table.add_column("Category", style="dim", width=15)
            table.add_column("Indicator", style="bold white", width=30)
            table.add_column("Evidence", overflow="ellipsis", max_width=44)

            for hit in hits[:12]:
                evidence = hit.get("evidence") or []
                if evidence:
                    first = evidence[0]
                    source = first.get("source", "")
                    snippet = _esc_markup(first.get("snippet", ""))
                    ev = f"[dim]{source}[/] {snippet}"
                else:
                    ev = "[dim]—[/]"
                table.add_row(
                    sev_style.get(str(hit.get("severity")), "?"),
                    str(hit.get("category", "")),
                    _esc_markup(str(hit.get("name", ""))),
                    ev,
                )
            body = table
            if len(hits) > 12:
                body = Group(
                    table,
                    Text(
                        f"  +{len(hits) - 12} more hit(s) in the "
                        "JSON/CSV export",
                        style="dim",
                    ),
                )

        filled = round(score / 100 * 16)
        gauge = (
            f"[{colour}]{'█' * filled}[/]"
            f"[dim]{'░' * (16 - filled)}[/]"
        )
        cats = data.get("category_counts") or {}
        cat_line = "  ".join(
            f"[dim]{name}[/][bold white]{count}[/]"
            for name, count in list(cats.items())[:5]
        ) or "[dim]—[/]"

        packs = data.get("pack_counts") or {}
        top_packs = list(packs.items())[:6]
        pack_line = (
            "packs: "
            + "  ".join(
                f"[dim]{name}[/][bold white]{count}[/]"
                for name, count in top_packs
            )
            + (f"  [dim]+{len(packs) - len(top_packs)} more[/]"
               if len(packs) > len(top_packs) else "")
        )

        self.console.print(
            Panel(
                Group(
                    body,
                    Text(""),
                    Text(cat_line, style="white"),
                    Text(pack_line, style="dim"),
                    Text(
                        "Public text + fetched metrics only · heuristic "
                        "triage signals, not proof of wrongdoing.",
                        style="dim",
                    ),
                ),
                title=f"[bold {colour}]THREAT INDICATORS[/]",
                title_align="center",
                border_style=colour,
                subtitle=(
                    f"[dim]{data.get('hit_count', 0)}/"
                    f"{data.get('rules_evaluated', 0)} rules · "
                    f"[/][{colour}]{score}/100 {band} {gauge}[/]"
                ),
            )
        )

    def analytics_report(self, data: dict[str, Any]) -> None:
        """Content analytics panel (heatmap / trend / hashtags)."""
        heat = data.get("heatmap") or {}
        grid = heat.get("grid") or []
        engagement = data.get("engagement") or {}

        # -- heatmap ------------------------------------------------------
        if grid:
            def _cell(count: int) -> str:
                if count <= 0:
                    return "[dim]·[/]"
                if count <= 2:
                    return "[dim]░[/]"
                if count <= 4:
                    return "▒"
                if count <= 6:
                    return "▓"
                return "[bold bright_magenta]█[/]"

            ruler = [" "] * 24
            for hour, label in ((0, "00"), (6, "06"), (12, "12"), (18, "18")):
                ruler[hour:hour + 2] = list(label)
            rows = [
                Text("     " + "".join(ruler), style="dim")
            ]
            for day_index, row in enumerate(grid):
                name = (heat.get("days") or ["Mon"] * 7)[day_index]
                cells = "".join(_cell(int(c)) for c in row[:24])
                rows.append(Text(f" {name}  {cells}", style="white"))
            peak = (
                f"peak [bold bright_magenta]{heat.get('peak_day', '?')} "
                f"{int(heat.get('peak_hour', 0)):02d}:00[/] UTC · "
                f"night {float(heat.get('night_share', 0)) * 100:.0f}% · "
                f"weekend {float(heat.get('weekend_share', 0)) * 100:.0f}%"
            )
            slots = heat.get("best_slots") or []
            if slots:
                peak += " · best slots " + ", ".join(
                    f"[bold white]{s['day']} {s['hour']:02d}:00[/]"
                    f"[dim]×{s['count']}[/]"
                    for s in slots
                )
            heat_block = Group(*rows, Text(peak, style="white"))
        else:
            heat_block = Text(
                str(data.get("note") or "No timestamped posts."), style="dim"
            )

        # -- engagement ----------------------------------------------------
        trend = str(engagement.get("trend", "insufficient"))
        trend_style = {
            "rising": "[bold green]▲ rising[/]",
            "falling": "[bold red]▼ falling[/]",
            "steady": "[bold cyan]► steady[/]",
        }.get(trend, f"[dim]{trend}[/]")
        eng_bits = [
            trend_style
            + f" [dim]({engagement.get('trend_pct', 0):+.1f}% older→newer)[/]",
            f"avg ♥ {engagement.get('avg_likes', 0)} · "
            f"med ♥ {engagement.get('median_likes', 0)} · "
            f"avg 💬 {engagement.get('avg_comments', 0)}",
            f"consistency [bold white]{engagement.get('consistency', '?')}[/]",
        ]
        spike = engagement.get("spike")
        if spike:
            eng_bits.append(
                f"[bold yellow]spike[/] {spike['date']} "
                f"♥{spike['likes']:,} ({spike['ratio']}× median)"
            )
        eng_block = Text("   ".join(eng_bits), style="white")

        # -- hashtags ------------------------------------------------------
        tags = data.get("hashtags") or []
        if tags:
            tag_rows = []
            for tag in tags[:8]:
                lift = tag.get("lift_pct")
                if lift is None:
                    lift_text = "[dim]n/a[/]"
                elif lift > 5:
                    lift_text = f"[bold green]+{lift:.0f}%[/]"
                elif lift < -5:
                    lift_text = f"[bold red]{lift:.0f}%[/]"
                else:
                    lift_text = f"[dim]{lift:+.0f}%[/]"
                tag_rows.append(
                    f"[bold white]#{_esc_markup(tag['tag'])}[/] "
                    f"[dim]×{tag['posts']}[/] "
                    f"avg♥{tag['avg_likes']}  lift {lift_text}"
                )
            spam = data.get("spam_tags") or []
            tag_block = Text("\n".join(tag_rows), style="white")
            if spam:
                tag_block = Group(
                    tag_block,
                    Text(
                        "bait tags: " + " ".join("#" + t for t in spam),
                        style="bold yellow",
                    ),
                )
        else:
            tag_block = Text("no hashtags with 2+ posts", style="dim")

        self.console.print(
            Panel(
                Group(
                    Text("POSTING HEATMAP (UTC)", style="bold bright_cyan"),
                    heat_block,
                    Text(""),
                    Text("ENGAGEMENT TIMELINE", style="bold bright_cyan"),
                    eng_block,
                    Text(""),
                    Text("HASHTAG PERFORMANCE", style="bold bright_cyan"),
                    tag_block,
                    Text(""),
                    Text(
                        str(data.get("note") or ""),
                        style="dim",
                    ),
                ),
                title="[bold bright_magenta]CONTENT ANALYTICS[/]",
                title_align="center",
                border_style="bright_magenta",
                subtitle=(
                    f"[dim]{data.get('posts_analysed', 0)} timestamped "
                    "post(s) analysed · local arithmetic[/]"
                ),
            )
        )

    def mentions_report(self, data: dict[str, Any]) -> None:
        """Inner-circle @mention network panel (core.mentions)."""
        handles = data.get("handles") or []
        if not handles:
            body: Any = Text(
                "No @mentions found in the public bio/captions.",
                style="dim",
            )
        else:
            table = Table(
                header_style="bold bright_blue",
                border_style="grey23",
                expand=True,
            )
            table.add_column("@Handle", style="bold white", width=20)
            table.add_column("N", justify="right", width=4)
            table.add_column("Tier", justify="center", width=9)
            table.add_column("Sources", style="dim", width=24)
            table.add_column("Context", overflow="ellipsis", max_width=34)

            tier_style = {
                "core": "[bold green]core[/]",
                "regular": "[cyan]regular[/]",
                "one-off": "[dim]one-off[/]",
            }
            for item in handles[:12]:
                table.add_row(
                    "@" + _esc_markup(str(item.get("handle", ""))),
                    str(item.get("count", 0)),
                    tier_style.get(str(item.get("tier")), "?"),
                    ", ".join(item.get("sources") or [])[:24],
                    _esc_markup(str(item.get("context", ""))),
                )
            body = table
            if len(handles) > 12:
                body = Group(
                    table,
                    Text(
                        f"  +{len(handles) - 12} more handle(s) in export",
                        style="dim",
                    ),
                )

        self.console.print(
            Panel(
                Group(
                    body,
                    Text(
                        str(data.get("note") or ""),
                        style="dim",
                    ),
                ),
                title="[bold bright_blue]MENTION NETWORK[/]",
                title_align="center",
                border_style="bright_blue",
                subtitle=(
                    f"[dim]{data.get('unique', 0)} unique · "
                    f"{data.get('total', 0)} mention(s) · "
                    f"[/][bold green]{data.get('core_count', 0)} core[/]"
                ),
            )
        )

    def integrity_report(self, data: dict[str, Any]) -> None:
        """Account integrity panel (core.consistency.IntegrityChecker)."""
        lang = data.get("language") or {}
        verdict = str(lang.get("verdict", "insufficient"))
        verdict_style = {
            "match": "[bold green]consistent[/]",
            "different": "[bold yellow]different[/]",
            "insufficient": "[dim]undetermined[/]",
        }.get(verdict, f"[dim]{verdict}[/]")
        lang_line = (
            f"bio [bold white]{lang.get('bio', 'unknown')}[/] vs "
            f"captions [bold white]{lang.get('captions', 'unknown')}[/] "
            f"→ {verdict_style}"
        )
        detail = str(lang.get("detail") or "")

        flags = data.get("identity_flags") or []
        if flags:
            rows = []
            for flag in flags:
                sev = str(flag.get("severity", "info"))
                sev_style = {
                    "medium": "[bold yellow]med [/]",
                    "low": "[cyan]low [/]",
                    "info": "[dim]info[/]",
                    "high": "[bold red]high[/]",
                }.get(sev, "?")
                rows.append(
                    f"  {sev_style} [bold white]{_esc_markup(str(flag.get('label', '')))}[/]"
                    f"\n      [dim]{_esc_markup(str(flag.get('evidence', '')))}[/]"
                )
            flag_block: Any = Text("\n".join(rows), style="white")
        else:
            flag_block = Text("  no identity markers found", style="dim")

        band = str(data.get("band", "NONE"))
        band_colour = {
            "NONE": "green", "LOW": "cyan",
            "MODERATE": "yellow", "HIGH": "red",
        }.get(band, "white")

        self.console.print(
            Panel(
                Group(
                    Text(lang_line, style="white"),
                    Text(detail, style="dim") if detail else Text(""),
                    Text(""),
                    Text("IDENTITY MARKERS", style="bold bright_cyan"),
                    flag_block,
                    Text(""),
                    Text(
                        str(data.get("summary") or ""), style="dim",
                    ),
                ),
                title=f"[bold {band_colour}]ACCOUNT INTEGRITY[/]",
                title_align="center",
                border_style=band_colour,
                subtitle=f"[dim]band [/][{band_colour}]{band}[/]"
                         "[dim] · identity/language consistency[/]",
            )
        )

    def bulk_summary(
        self,
        report: Any,
        paths: dict[str, Path] | None = None,
    ) -> None:
        """Bulk-run outcome table + summary file locations."""
        items = getattr(report, "items", None) or []
        table = Table(
            header_style="bold bright_green",
            border_style="grey23",
            expand=True,
        )
        table.add_column("#", justify="right", width=4)
        table.add_column("Target", style="bold white", width=24)
        table.add_column("Status", justify="center", width=11)
        table.add_column("Followers", justify="right", width=10)
        table.add_column("Posts", justify="right", width=7)
        table.add_column("Bands / note", overflow="ellipsis", max_width=34)

        status_style = {
            "ok": "[bold green]ok[/]",
            "private": "[bold yellow]private[/]",
            "not-found": "[bold red]not-found[/]",
            "error": "[bold red]error[/]",
            "invalid": "[dim]invalid[/]",
        }
        for index, item in enumerate(items, 1):
            bands = " / ".join(
                b for b in (
                    getattr(item, "risk_band", ""),
                    getattr(item, "indicators_band", ""),
                ) if b
            )
            note = bands or getattr(item, "message", "")
            table.add_row(
                str(index),
                "@" + str(getattr(item, "username", "?")),
                status_style.get(str(getattr(item, "status", "")), "?"),
                f"{int(getattr(item, 'followers', 0)):,}",
                f"{int(getattr(item, 'posts', 0)):,}",
                _esc_markup(str(note)),
            )

        totals = (
            f"[dim]targets[/] {getattr(report, 'total', len(items))} · "
            f"[bold green]ok[/] {getattr(report, 'ok', 0)} · "
            f"[bold yellow]private[/] {getattr(report, 'private', 0)} · "
            f"[bold red]not-found[/] {getattr(report, 'not_found', 0)} · "
            f"[bold red]errors[/] {getattr(report, 'errors', 0)}"
        )
        footer_lines = [Text(totals, style="white")]
        if paths:
            footer_lines.append(Text(
                "summaries: " + ", ".join(str(p) for p in paths.values()),
                style="dim",
            ))
        footer_lines.append(Text(
            "Private targets halted themselves only - never bypassed. "
            "Public data only.",
            style="dim",
        ))

        self.console.print(
            Panel(
                Group(table, Text(""), *footer_lines),
                title="[bold bright_green]BULK SCAN SUMMARY[/]",
                title_align="center",
                border_style="bright_green",
                subtitle=f"[dim]mode "
                         f"{'deep' if getattr(report, 'deep', False) else 'base'}"
                         " · polite sequential scan[/]",
            )
        )

    def similar_report(self, result: Any) -> None:
        """Similar-accounts neighbourhood (core.similar.SimilarAccountsResult)."""
        data = result.as_dict() if hasattr(result, "as_dict") else result
        accounts = data.get("accounts") or []
        note = data.get("note") or ""

        if not accounts:
            body = Text(note or "No similar accounts collected.", style="dim")
        else:
            table = Table(
                header_style="bold bright_magenta",
                border_style="magenta",
                expand=True,
            )
            table.add_column("#", justify="right", style="dim", width=3)
            table.add_column("Username", style="bold white")
            table.add_column("Name")
            table.add_column("Followers", justify="right", style="cyan")
            table.add_column("Flags", width=14)
            table.add_column("Bio", style="dim", overflow="ellipsis")

            for rank, acc in enumerate(accounts, start=1):
                badges = []
                if acc.get("is_verified"):
                    badges.append("[bright_cyan]✔ verified[/]")
                if acc.get("is_private"):
                    badges.append("[red]🔒 private[/]")
                table.add_row(
                    str(rank),
                    f"[link={acc.get('url', '')}]"
                    f"@{_esc_markup(acc.get('username', ''))}[/link]",
                    str(acc.get("full_name") or "—"),
                    f"{int(acc.get('followers', 0)):,}",
                    " ".join(badges) or "[dim]public[/]",
                    str(acc.get("biography") or "")[:70],
                )
            body = table

        subtitle = f"[dim]{data.get('count', 0)} account(s)[/]"
        if note and accounts:
            subtitle += f"  [dim]· {note}[/]"
        self.console.print(
            Panel(
                body,
                title="[bold bright_magenta]SIMILAR ACCOUNTS "
                      "(NICHE NEIGHBOURHOOD)[/]",
                title_align="center",
                border_style="bright_magenta",
                subtitle=subtitle,
            )
        )

    def link_scan_report(self, results: list[Any]) -> None:
        """Bio-link reputation table (core.link_scan.LinkScanResult)."""
        if not results:
            self.console.print(
                Panel(
                    Text("[dim]No published bio links to scan.[/]",
                         justify="center"),
                    title="[bold bright_yellow]BIO-LINK SCAN[/]",
                    title_align="center",
                    border_style="bright_yellow",
                )
            )
            return

        table = Table(
            header_style="bold bright_yellow",
            border_style="yellow",
            expand=True,
        )
        table.add_column("URL", style="bright_blue", overflow="ellipsis",
                         max_width=42)
        table.add_column("Status", justify="center", width=9)
        table.add_column("Title / Destination", overflow="ellipsis",
                         max_width=34)
        table.add_column("ms", justify="right", style="dim", width=7)
        table.add_column("Flags", width=34)

        clean = 0
        for item in results:
            data = item.as_dict() if hasattr(item, "as_dict") else item
            status = data.get("status")
            if status is None:
                badge = "[bold red]ERROR[/]"
            elif 200 <= int(status) < 300:
                badge = f"[bold green]{int(status)}[/]"
            elif 300 <= int(status) < 400:
                badge = f"[bold yellow]{int(status)}[/]"
            elif int(status) >= 400:
                badge = f"[bold red]{int(status)}[/]"
            else:
                badge = f"[dim]{int(status)}[/]"

            title = str(data.get("title") or "")
            final_url = str(data.get("final_url") or "")
            dest = title or final_url
            if title and final_url and final_url != data.get("url"):
                dest = f"{title}\n[dim]{final_url}[/]"
            elif final_url and final_url != data.get("url"):
                dest = f"[dim]{final_url}[/]"

            flags = data.get("flags") or []
            if flags:
                flag_text = " ".join(
                    f"[bold red]{f}[/]" if f in _HIGH_RISK_FLAGS
                    else f"[yellow]{f}[/]"
                    for f in flags
                )
            else:
                flag_text = "[bold green]clean[/]"
                clean += 1

            error = str(data.get("error") or "")
            if error and status is None:
                dest = f"[red]{error}[/]"

            table.add_row(
                str(data.get("url", "")),
                badge,
                dest or "—",
                str(data.get("elapsed_ms", 0)),
                flag_text,
            )

        subtitle = (
            f"[dim]{len(results)} link(s) · {clean} clean · "
            f"{len(results) - clean} flagged[/]"
        )
        self.console.print(
            Panel(
                table,
                title="[bold bright_yellow]BIO-LINK SCAN[/]",
                title_align="center",
                border_style="bright_yellow",
                subtitle=subtitle,
            )
        )

    def footprint_report(self, results: list[Any]) -> None:
        """Cross-platform username footprint (core.osint_bridge)."""
        table = Table(
            header_style="bold bright_cyan",
            border_style="cyan",
            expand=True,
        )
        table.add_column("Platform", style="bold white", width=16)
        table.add_column("Status", justify="center", width=13)
        table.add_column("URL", style="dim")

        found = 0
        for item in results:
            data = item.as_dict() if hasattr(item, "as_dict") else item
            status = data.get("status", "UNKNOWN")
            if status == "FOUND":
                badge = "[bold green]✔ FOUND[/]"
                found += 1
            elif status == "NOT FOUND":
                badge = "[dim]✘ NOT FOUND[/]"
            else:
                badge = "[yellow]? UNKNOWN[/]"
            table.add_row(data.get("platform", "?"), badge,
                          data.get("url", ""))

        subtitle = f"[dim]{found}/{len(results)} platforms matched[/]"
        self.console.print(
            Panel(
                table,
                title="[bold bright_cyan]USERNAME FOOTPRINT[/]",
                title_align="center",
                border_style="bright_cyan",
                subtitle=subtitle,
            )
        )

    # ------------------------------------------------------------------
    # Export summary / closing
    # ------------------------------------------------------------------
    def export_summary(self, paths: dict[str, Path]) -> None:
        lines = []
        for kind in ("json", "csv", "txt", "html"):
            path = paths.get(kind)
            if path:
                lines.append(f"    - {path.name}")
        body = Text()
        body.append("Reports saved to: ", style="white")
        body.append(str(paths.get("json", "").parent) if paths else "-",
                    style="bold bright_green")
        body.append("\n" + "\n".join(lines), style="white")
        self.console.print(
            Panel(
                body,
                title="[bold green]EXPORT COMPLETE[/]",
                title_align="center",
                border_style="green",
            )
        )

    def ethics_notice(self) -> None:
        self.console.print(
            Text(f"  {ETHICS_WARNING}", style="bold bright_yellow",
                 justify="center")
        )

    def divider(self, title: str = "") -> None:
        if title:
            self.console.print(
                Text(f" {title} ", style="bold magenta", justify="center")
            )
        else:
            self.console.rule(style="magenta")

    def app_header(self) -> None:
        self.console.print(
            Text(
                f"{APP_NAME} v{VERSION}",
                style="bold bright_magenta",
                justify="center",
            )
        )
