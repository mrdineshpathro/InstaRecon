"""
InstaRecon - report exporter.

Writes the collected intelligence to three formats inside
``reports/<username>/``:

* ``profile_data.json`` - full nested structure (machine readable)
* ``profile_data.csv``  - single flattened row (spreadsheet friendly)
* ``report.txt``        - human-readable plain text report

The exporter is display-agnostic (no rich) so the same code can run in
headless / scripted contexts.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd

from config import REPORT_DIR, REPORT_WIDTH
from core.html_report import render_html

log = logging.getLogger("instarecon.exporter")


class Exporter:
    """Serialises the parsed profile (+ optional deep-analysis) data."""

    def __init__(self, base_dir: Path | str = REPORT_DIR) -> None:
        self.base_dir = Path(base_dir)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def export(self, username: str, data: dict[str, Any]) -> dict[str, Path]:
        """Write JSON, CSV, TXT and HTML reports; return their paths."""
        out_dir = self.base_dir / username.lower()
        out_dir.mkdir(parents=True, exist_ok=True)

        paths = {
            "json": out_dir / "profile_data.json",
            "csv": out_dir / "profile_data.csv",
            "txt": out_dir / "report.txt",
            "html": out_dir / "report.html",
        }

        self._export_json(data, paths["json"])
        self._export_csv(data, paths["csv"])
        self._export_txt(username, data, paths["txt"])
        self._export_html(data, paths["html"])

        log.info("Reports written for @%s -> %s", username, out_dir)
        return paths

    # ------------------------------------------------------------------
    # HTML (self-contained, offline, no CDN)
    # ------------------------------------------------------------------
    @staticmethod
    def _export_html(data: dict[str, Any], path: Path) -> None:
        path.write_text(render_html(data), encoding="utf-8")
        log.debug("HTML -> %s", path)

    # ------------------------------------------------------------------
    # JSON
    # ------------------------------------------------------------------
    @staticmethod
    def _export_json(data: dict[str, Any], path: Path) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False, default=str)
        log.debug("JSON -> %s", path)

    # ------------------------------------------------------------------
    # CSV (flattened single row; nested values become JSON strings)
    # ------------------------------------------------------------------
    @classmethod
    def _flatten(cls, data: dict[str, Any]) -> dict[str, Any]:
        row: dict[str, Any] = {}
        for key, value in data.items():
            if key == "deep_analysis" and isinstance(value, dict):
                # Promote deep-analysis fields to top-level CSV columns.
                for sub_key, sub_val in value.items():
                    row[f"deep_{sub_key}"] = cls._cell(sub_val)
            else:
                row[key] = cls._cell(value)
        return row

    @staticmethod
    def _cell(value: Any) -> Any:
        if isinstance(value, (list, dict)):
            return json.dumps(value, ensure_ascii=False, default=str)
        if isinstance(value, bool):
            return "true" if value else "false"
        if value is None:
            return ""
        return value

    @classmethod
    def _export_csv(cls, data: dict[str, Any], path: Path) -> None:
        frame = pd.DataFrame([cls._flatten(data)])
        frame.to_csv(path, index=False)
        log.debug("CSV -> %s", path)

    # ------------------------------------------------------------------
    # TXT
    # ------------------------------------------------------------------
    @classmethod
    def _export_txt(
        cls, username: str, data: dict[str, Any], path: Path
    ) -> None:
        width = REPORT_WIDTH
        line = "=" * width
        rows: list[tuple[str, str]] = [
            ("Username", data.get("username", username)),
            ("Full Name", data.get("full_name", "-")),
            ("Bio", data.get("biography", "-") or "-"),
            ("URL", data.get("account_url", "-")),
            ("Privacy", "Private" if data.get("is_private") else "Public"),
            ("Verified", "Yes" if data.get("is_verified") else "No"),
            ("Business", "Yes" if data.get("is_business_account") else "No"),
            ("Category", data.get("category", "") or "-"),
            ("Followers", f"{data.get('followers', 0):,}"),
            ("Following", f"{data.get('following', 0):,}"),
            ("Posts", f"{data.get('posts', 0):,}"),
            ("Biz Email", data.get("business_email", "") or "-"),
            ("Biz Phone", data.get("business_phone", "") or "-"),
        ]

        links = data.get("bio_links") or []
        if links:
            rows.append(("Links", ", ".join(links)))
        tags = data.get("hashtags") or []
        if tags:
            rows.append(("Hashtags", ", ".join("#" + t for t in tags[:15])))

        out: list[str] = [
            line,
            "            INSTARECON PROFILE REPORT".center(width),
            line,
        ]
        for label, value in rows:
            text = cls._wrap_value(str(value), width - 16)
            out.append(f" {label:<10}: {text}")
        out.append(line)

        # Change-monitoring block (baseline diff, when available) ----------
        change = data.get("change_monitor")
        if isinstance(change, dict):
            out += cls._txt_change_block(change, width, line)

        # Optional deep-analysis block -------------------------------------
        deep = data.get("deep_analysis")
        if isinstance(deep, dict):
            out += cls._txt_deep_block(deep, width, line)

        out.append("")
        out.append(f" Generated: {datetime.now().isoformat(timespec='seconds')}")
        out.append(f" {data.get('fetched_at', '')}")
        out.append(line)

        path.write_text("\n".join(out) + "\n", encoding="utf-8")
        log.debug("TXT -> %s", path)

    @staticmethod
    def _scalar(value: Any) -> str:
        """Compact single-line rendering for TXT diff values."""
        if value is None or value == "":
            return "-"
        if isinstance(value, bool):
            return "Yes" if value else "No"
        if isinstance(value, (int, float)):
            return f"{value:,}"
        flat = " ".join(str(value).split())
        return flat if len(flat) <= 60 else flat[:59] + "…"

    @classmethod
    def _txt_change_block(
        cls, change: dict[str, Any], width: int, line: str
    ) -> list[str]:
        """Render the change-monitoring section of the TXT report."""
        out = [line, "         CHANGE MONITORING".center(width), line]
        baseline = str(change.get("baseline_at", ""))[:19] or "?"
        out.append(f" Baseline  : {baseline} UTC")
        if change.get("first_run"):
            out.append(" Status    : first run - baseline created")
            out.append(line)
            return out
        if not change.get("changed"):
            out.append(" Status    : no changes since baseline")
            out.append(line)
            return out
        out.append(
            f" Changes   : {int(change.get('total_changes', 0))} found"
        )
        for item in change.get("changes") or []:
            before = cls._scalar(item.get("before"))
            after = cls._scalar(item.get("after"))
            delta = item.get("delta")
            suffix = ""
            if delta is not None:
                sign = "+" if delta > 0 else ""
                suffix = f" ({sign}{int(delta):,})"
            out.append(
                f"   {str(item.get('label', '?')):<11}: "
                f"{before} -> {after}{suffix}"
            )
        added = change.get("hashtags_added") or []
        removed = change.get("hashtags_removed") or []
        if added:
            out.append(
                "   Hashtags +: "
                + " ".join("#" + t for t in added[:12])
            )
        if removed:
            out.append(
                "   Hashtags -: "
                + " ".join("#" + t for t in removed[:12])
            )
        out.append(line)
        return out

    @classmethod
    def _txt_deep_block(
        cls, deep: dict[str, Any], width: int, line: str
    ) -> list[str]:
        """Render the deep-analysis sections of the TXT report."""
        out = [line, "        DEEP ANALYSIS".center(width), line]

        extraction = deep.get("extraction") or {}
        if extraction:
            out.append(" [Contacts & Crypto]")
            for label, key in (
                ("Emails", "emails"),
                ("Phones", "phones"),
                ("Telegram", "telegram"),
                ("WhatsApp", "whatsapp"),
            ):
                values = extraction.get(key) or []
                if values:
                    out.append(f"   {label:<9}: {', '.join(values)}")
            crypto = extraction.get("crypto") or {}
            for chain, addrs in crypto.items():
                if addrs:
                    out.append(f"   {chain:<9}: {', '.join(addrs)}")

        nlp = deep.get("nlp") or {}
        if nlp:
            out.append(" [NLP / Topics]")
            top = ", ".join(
                f"{term}({count})"
                for term, count in (nlp.get("top_terms") or [])[:10]
            )
            if top:
                out.append(f"   Top terms : {top}")
            out.append(
                f"   Sentiment : {nlp.get('sentiment_label', '-')} "
                f"(avg polarity {nlp.get('avg_polarity', 0.0):+.3f})"
            )
            emojis = ", ".join(
                f"{emo} x{cnt}"
                for emo, cnt in (nlp.get("top_emojis") or [])[:8]
            )
            if emojis:
                out.append(f"   Emojis    : {emojis}")

        pii = deep.get("personal_info") or {}
        if pii:
            out.append(" [Personal Info]")
            for item in (pii.get("items") or [])[:20]:
                sens = str(item.get("sensitivity", "?"))[:4]
                out.append(
                    f"   [{sens:<4}] {str(item.get('label', '?')):<15}: "
                    f"{item.get('value', '')} "
                    f"(x{item.get('count', 1)}, "
                    f"{','.join(item.get('sources') or [])})"
                )
            if not pii.get("items"):
                out.append("   (no personal-info patterns found)")

        metrics = deep.get("metrics") or {}
        if metrics:
            out.append(" [Account Metrics]")
            out.append(
                f"   Engagement rate : "
                f"{metrics.get('engagement_rate', 0.0):.2f}%"
            )
            out.append(
                f"   Follow ratio    : "
                f"{metrics.get('follow_ratio', 0.0):.3f}"
            )
            out.append(
                f"   Post frequency  : every "
                f"{metrics.get('avg_days_between_posts', 0.0):.1f} days"
            )

        risk = deep.get("risk_score") or {}
        if risk:
            out.append(" [Risk Score]")
            out.append(
                f"   Score           : {int(risk.get('score', 0))}/100 "
                f"({risk.get('band', '?')})"
            )
            out.append(
                f"   Verdict         : {risk.get('verdict', '')}"
            )
            for f in (risk.get("factors") or [])[:12]:
                points = int(f.get("points", 0))
                sign = "+" if points > 0 else ""
                out.append(
                    f"   {sign}{points:>3}  {f.get('signal', '')}"
                )

        similar = deep.get("similar_accounts") or {}
        if similar:
            out.append(" [Similar Accounts]")
            if similar.get("note"):
                out.append(f"   Note: {similar['note']}")
            for acc in (similar.get("accounts") or [])[:10]:
                out.append(
                    f"   @{acc.get('username', '?'):<15} "
                    f"{acc.get('followers', 0):>9,}  "
                    f"{acc.get('full_name', '')}"
                )

        link_scan = deep.get("link_scan") or []
        if link_scan:
            out.append(" [Bio-Link Scan]")
            for item in link_scan:
                status = item.get("status_label", "?")
                flags = ",".join(item.get("flags") or []) or "clean"
                out.append(
                    f"   [{status:>5}] {item.get('url', '')}"
                )
                title = item.get("title") or ""
                if title:
                    out.append(f"          title: {title}")
                out.append(f"          flags: {flags}")

        persona = deep.get("persona") or {}
        if persona:
            out.append(" [Persona & Geo]")
            places = persona.get("locations") or []
            if places:
                out.append(
                    "   Locations : "
                    + ", ".join(
                        f"{p['place']} (x{p['count']})"
                        for p in places[:6]
                    )
                )
            lang = persona.get("language") or {}
            if lang.get("primary") and lang["primary"] != "unknown":
                out.append(
                    f"   Language  : {lang['primary']} "
                    f"({float(lang.get('confidence', 0)):.0%} confidence)"
                )
            fits = persona.get("timezone_fits") or []
            if fits:
                parts = ", ".join(
                    f"{t['offset_text']} {t['fit_pct']}%"
                    for t in fits
                )
                out.append(f"   Timezone  : {parts}")
            if persona.get("note"):
                out.append(f"   Note      : {persona['note']}")

        exif = deep.get("exif") or []
        if exif:
            out.append(" [EXIF Forensics]")
            for record in exif:
                status = (
                    "STRIPPED" if record.get("stripped") else "DATA FOUND"
                )
                out.append(
                    f"   {record.get('source', '?'):<16}: {status}"
                )

        footprint = deep.get("footprint") or []
        if footprint:
            out.append(" [Cross-Platform Footprint]")
            for item in footprint:
                out.append(
                    f"   {item.get('platform', '?'):<14}: "
                    f"{item.get('status', '?')}  {item.get('url', '')}"
                )

        indicators = deep.get("indicators") or {}
        if indicators:
            out.append(" [Threat Indicators]")
            out.append(
                f"   Score           : "
                f"{int(indicators.get('score', 0))}/100 "
                f"({indicators.get('band', '?')})"
            )
            out.append(
                f"   Rules evaluated : "
                f"{indicators.get('rules_evaluated', 0)}"
            )
            out.append(
                f"   Hits            : {indicators.get('hit_count', 0)}"
            )
            for hit in (indicators.get("hits") or [])[:15]:
                evidence = hit.get("evidence") or []
                snippet = (
                    evidence[0].get("snippet", "") if evidence else ""
                )
                severity = str(hit.get("severity", "?"))[:4]
                out.append(
                    f"   [{severity:<4}] "
                    f"{str(hit.get('name', ''))[:30]:<30}: "
                    f"{snippet[:60]}"
                )
            if not indicators.get("hits"):
                out.append("   (no indicator matched)")
            if indicators.get("note"):
                out.append(f"   Note           : {indicators['note']}")

        analytics = deep.get("content_analytics") or {}
        if analytics:
            out.append(" [Content Analytics]")
            heat = analytics.get("heatmap") or {}
            slots = heat.get("best_slots") or []
            if slots:
                out.append(
                    "   Best slots      : "
                    + ", ".join(
                        f"{s['day']} {s['hour']:02d}:00 "
                        f"x{s['count']}"
                        for s in slots
                    )
                )
            out.append(
                f"   Night share     : "
                f"{float(heat.get('night_share', 0)) * 100:.0f}%   "
                f"Weekend: "
                f"{float(heat.get('weekend_share', 0)) * 100:.0f}%"
            )
            engagement = analytics.get("engagement") or {}
            out.append(
                f"   Trend           : {engagement.get('trend', '-')} "
                f"({float(engagement.get('trend_pct', 0)):+.1f}% "
                f"older to newer)"
            )
            spike = engagement.get("spike")
            if spike:
                out.append(
                    f"   Spike           : {spike.get('date')} "
                    f"{spike.get('likes')} likes "
                    f"({spike.get('ratio')}x median)"
                )
            top_tags = (analytics.get("hashtags") or [])[:8]
            if top_tags:
                bits = []
                for tag in top_tags:
                    lift = tag.get("lift_pct")
                    lift_text = (
                        f", {lift:+.0f}%" if lift is not None else ""
                    )
                    bits.append(
                        f"#{tag['tag']}(x{tag['posts']}{lift_text})"
                    )
                out.append(
                    "   Top hashtags    : " + ", ".join(bits)
                )
            spam = analytics.get("spam_tags") or []
            if spam:
                out.append(
                    "   Bait tags       : "
                    + ", ".join("#" + t for t in spam)
                )
            if analytics.get("note"):
                out.append(f"   Note           : {analytics['note']}")

        mentions = deep.get("mentions") or {}
        if mentions:
            out.append(" [Mention Network]")
            out.append(
                f"   Unique handles  : {mentions.get('unique', 0)} "
                f"({mentions.get('total', 0)} mentions, "
                f"{mentions.get('core_count', 0)} core)"
            )
            for item in (mentions.get("handles") or [])[:12]:
                out.append(
                    f"   @{str(item.get('handle', '')):<24} "
                    f"x{item.get('count', 0):<3} "
                    f"{str(item.get('tier', '')):<8} "
                    f"{','.join(item.get('sources') or [])[:28]}"
                )
            if not mentions.get("handles"):
                out.append("   (no @mentions found)")
            if mentions.get("note"):
                out.append(f"   Note           : {mentions['note']}")

        integrity = deep.get("integrity") or {}
        if integrity:
            out.append(" [Account Integrity]")
            lang = integrity.get("language") or {}
            out.append(
                f"   Language        : bio={lang.get('bio', 'unknown')} "
                f"captions={lang.get('captions', 'unknown')} "
                f"({lang.get('verdict', '?')})"
            )
            if lang.get("detail"):
                out.append(f"                   {lang['detail']}")
            out.append(
                f"   Identity band   : {integrity.get('band', 'NONE')}"
            )
            for flag in integrity.get("identity_flags") or []:
                severity = str(flag.get("severity", "?"))[:4]
                out.append(
                    f"   [{severity:<4}] {flag.get('label', '')}: "
                    f"{str(flag.get('evidence', ''))[:70]}"
                )
            if not integrity.get("identity_flags"):
                out.append("   (no identity markers)")
            if integrity.get("summary"):
                out.append(
                    f"   Summary         : {integrity['summary']}"
                )
        return out

    @staticmethod
    def _wrap_value(value: str, width: int) -> str:
        """Hard-wrap long values (e.g. bios) inside the TXT report."""
        if len(value) <= width:
            return value
        words = value.split()
        lines: list[str] = []
        current = ""
        for word in words:
            if len(current) + len(word) + 1 > width:
                lines.append(current)
                current = word
            else:
                current = f"{current} {word}".strip()
        if current:
            lines.append(current)
        return ("\n" + " " * 13).join(lines)
