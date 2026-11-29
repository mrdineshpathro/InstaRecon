"""
InstaRecon - standalone HTML report renderer (general upgrade).

Renders the full parsed profile (+ optional deep-analysis block) as a
single self-contained HTML file: inline CSS only, zero external requests
(no CDNs, no web fonts, no JavaScript) so the report is shareable and
works fully offline.

All target-derived strings are passed through :func:`html.escape` -
the profile content is untrusted input.
"""

from __future__ import annotations

import html
from datetime import datetime
from typing import Any

from config import APP_NAME, ETHICS_WARNING, VERSION

# Palette mirrors the CLI banner (Instagram-style gradient).
_CSS = """
:root{--bg:#0f1115;--card:#171a21;--line:#262b36;--text:#e7e9ee;
--muted:#9aa3b2;--mag:#e1306c;--org:#f77737;--grn:#2ecc71;
--ylw:#f1c40f;--red:#e74c3c;--cyn:#38bdf8}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,
Helvetica,Arial,sans-serif}
header{background:linear-gradient(135deg,#c13584,#e1306c 35%,
#fd1d1d 65%,#f77737);padding:34px 24px;text-align:center}
header h1{margin:0;font-size:30px;letter-spacing:.5px}
header .sub{opacity:.92;margin-top:6px;font-size:14px}
main{max-width:1040px;margin:-18px auto 40px;padding:0 16px}
section{background:var(--card);border:1px solid var(--line);
border-radius:14px;padding:20px 22px;margin:18px 0}
h2{margin:0 0 14px;font-size:18px;color:#fff}
h2 .tag{font-size:11px;font-weight:600;letter-spacing:.8px;
text-transform:uppercase;color:var(--mag);margin-left:8px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,
minmax(230px,1fr));gap:10px}
.kv{background:#12151c;border:1px solid var(--line);border-radius:10px;
padding:10px 12px}
.kv .k{color:var(--muted);font-size:12px;text-transform:uppercase;
letter-spacing:.5px}
.kv .v{font-size:15px;margin-top:3px;word-break:break-word}
.bio{background:#12151c;border:1px solid var(--line);border-radius:10px;
padding:12px 14px;white-space:pre-wrap;word-break:break-word}
table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;color:var(--muted);font-size:12px;
text-transform:uppercase;letter-spacing:.5px;padding:8px 10px;
border-bottom:1px solid var(--line)}
td{padding:8px 10px;border-bottom:1px solid #1e222c;
vertical-align:top;word-break:break-word}
tr:last-child td{border-bottom:none}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;
font-size:12px;font-weight:600}
.b-ok{background:#123522;color:#4ade80}
.b-bad{background:#3a1512;color:#ff7b72}
.b-warn{background:#3a2f10;color:#f5d90a}
.b-info{background:#123042;color:#7dd3fc}
.b-mag{background:#3a1226;color:#ff7ab6}
.chip{display:inline-block;background:#12151c;border:1px solid var(--line);
border-radius:8px;padding:4px 9px;margin:3px 4px 3px 0;font-size:13px}
.bar-row{display:flex;align-items:center;gap:10px;margin:5px 0}
.bar-label{width:150px;color:var(--muted);font-size:13px;
overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar-track{flex:1;background:#12151c;border-radius:6px;height:16px;
overflow:hidden}
.bar-fill{height:100%;border-radius:6px;
background:linear-gradient(90deg,#c13584,#f77737)}
.sent{display:flex;height:22px;border-radius:6px;overflow:hidden;
border:1px solid var(--line);margin-top:6px}
.sent span{display:flex;align-items:center;justify-content:center;
font-size:11px;font-weight:700;color:#08101a;min-width:34px}
.s-pos{background:#2ecc71}.s-neu{background:#f1c40f}
.s-neg{background:#e74c3c;color:#fff}
.cards{display:grid;grid-template-columns:repeat(auto-fill,
minmax(220px,1fr));gap:10px}
.card{background:#12151c;border:1px solid var(--line);border-radius:10px;
padding:12px 14px}
.card .num{font-size:22px;font-weight:700;color:#fff}
.card .lbl{color:var(--muted);font-size:12px;text-transform:uppercase;
letter-spacing:.5px}
.card .note{font-size:12.5px;color:var(--muted);margin-top:6px}
ul.posts{margin:0;padding-left:18px}
ul.posts li{margin:7px 0}
.muted{color:var(--muted)}
a{color:var(--cyn)}
.note-box{background:#2a2410;border:1px solid #5c4d1a;color:#f5d90a;
border-radius:10px;padding:10px 14px;font-size:13.5px}
footer{text-align:center;color:var(--muted);font-size:13px;
padding:10px 0 30px}
footer strong{color:var(--ylw)}
"""


def _esc(value: Any) -> str:
    """Escape anything derived from the target account."""
    return html.escape(str(value if value is not None else ""), quote=True)


def _num(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return _esc(value)


def _short(value: Any, limit: int = 90) -> str:
    """Compact single-line rendering for diff values."""
    if value is None or value == "":
        return "—"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (int, float)):
        return f"{value:,}"
    flat = " ".join(str(value).split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def _badge(status: str) -> str:
    mapping = {
        "FOUND": "b-ok",
        "NOT FOUND": "b-bad",
        "UNKNOWN": "b-warn",
        "Public": "b-ok",
        "Private": "b-bad",
    }
    return mapping.get(status, "b-info")


def _sentiment_bar(nlp: dict[str, Any]) -> str:
    pos = float(nlp.get("positive_pct", 0) or 0)
    neu = float(nlp.get("neutral_pct", 0) or 0)
    neg = float(nlp.get("negative_pct", 0) or 0)
    label = _esc(nlp.get("sentiment_label", "Neutral"))
    pol = float(nlp.get("avg_polarity", 0) or 0)
    return (
        f'<div class="muted">Overall: <b>{label}</b> '
        f'(avg polarity {pol:+.3f})</div>'
        f'<div class="sent">'
        f'<span class="s-pos" style="width:{pos:.1f}%">{pos:.0f}%</span>'
        f'<span class="s-neu" style="width:{neu:.1f}%">{neu:.0f}%</span>'
        f'<span class="s-neg" style="width:{neg:.1f}%">{neg:.0f}%</span>'
        f"</div>"
    )


def _terms_block(nlp: dict[str, Any]) -> str:
    terms = nlp.get("top_terms") or []
    if not terms:
        return '<p class="muted">No terms extracted.</p>'
    top_count = max((int(c) for _, c in terms), default=1) or 1
    rows = []
    for term, count in terms[:10]:
        width = 100.0 * int(count) / top_count
        rows.append(
            '<div class="bar-row">'
            f'<div class="bar-label">{_esc(term)}</div>'
            '<div class="bar-track">'
            f'<div class="bar-fill" style="width:{width:.1f}%"></div>'
            "</div>"
            f'<div class="muted" style="width:42px;text-align:right">'
            f"{int(count)}</div></div>"
        )
    return "".join(rows)


def render_html(data: dict[str, Any]) -> str:
    """Return the complete self-contained HTML document string."""
    username = _esc(data.get("username", ""))
    privacy = "Private" if data.get("is_private") else "Public"
    deep = data.get("deep_analysis") or {}

    # -- profile card ----------------------------------------------------
    kv_items = [
        ("Username", username),
        ("Full name", _esc(data.get("full_name") or "—")),
        ("URL", f'<a href="{_esc(data.get("account_url", ""))}">'
                f'{_esc(data.get("account_url", ""))}</a>'),
        ("Privacy", f'<span class="badge {_badge(privacy)}">{privacy}</span>'),
        ("Verified", "Yes" if data.get("is_verified") else "No"),
        ("Business", "Yes" if data.get("is_business_account") else "No"),
        ("Category", _esc(data.get("category") or "—")),
        ("Followers", _num(data.get("followers", 0))),
        ("Following", _num(data.get("following", 0))),
        ("Posts", _num(data.get("posts", 0))),
        ("Biz e-mail", _esc(data.get("business_email") or "—")),
        ("Biz phone", _esc(data.get("business_phone") or "—")),
    ]
    kv_html = "".join(
        f'<div class="kv"><div class="k">{k}</div>'
        f'<div class="v">{v}</div></div>'
        for k, v in kv_items
    )

    links = data.get("bio_links") or []
    links_html = "".join(
        f'<span class="chip"><a href="{_esc(u)}">{_esc(u)}</a></span>'
        for u in links
    ) or '<span class="muted">—</span>'

    tags = data.get("hashtags") or []
    tags_html = "".join(
        f'<span class="chip">#{_esc(t)}</span>' for t in tags
    ) or '<span class="muted">—</span>'

    captions = data.get("recent_captions") or []
    cap_items = []
    for post in captions[:10]:
        text = _esc((post.get("caption") or "(no caption)").strip()[:400])
        cap_items.append(
            f'<li>{text} <span class="muted">— ♥ '
            f'{_num(post.get("likes", 0))} · 💬 '
            f'{_num(post.get("comments", 0))}</span></li>'
        )
    caps_html = (
        '<ul class="posts">' + "".join(cap_items) + "</ul>"
        if cap_items else '<p class="muted">No captions collected.</p>'
    )

    # -- change monitoring ------------------------------------------------
    change = data.get("change_monitor") or {}
    change_html = ""
    if change:
        baseline = _esc(str(change.get("baseline_at", ""))[:19])
        if change.get("first_run"):
            change_html = (
                "<section><h2>Change monitoring</h2>"
                '<p class="muted">First scan - a baseline was saved; '
                "future reports will diff against it.</p></section>"
            )
        elif not change.get("changed"):
            change_html = (
                "<section><h2>Change monitoring"
                f'<span class="tag">no changes</span></h2>'
                f'<p class="muted">No changes since baseline '
                f"({baseline} UTC).</p></section>"
            )
        else:
            rows = []
            for item in change.get("changes") or []:
                delta = item.get("delta")
                if delta is not None:
                    colour = "#4ade80" if delta > 0 else (
                        "#ff7b72" if delta < 0 else "#9aa3b2"
                    )
                    sign = "+" if delta > 0 else ""
                    delta_html = (
                        f'<b style="color:{colour}">{sign}'
                        f"{int(delta):,}</b>"
                    )
                else:
                    delta_html = '<span class="muted">changed</span>'
                rows.append(
                    f"<tr><td>{_esc(item.get('label', '?'))}</td>"
                    f"<td>{_esc(_short(item.get('before')))}</td>"
                    f"<td>{_esc(_short(item.get('after')))}</td>"
                    f"<td>{delta_html}</td></tr>"
                )
            added = change.get("hashtags_added") or []
            removed = change.get("hashtags_removed") or []
            if added or removed:
                tag_bits = []
                if added:
                    tag_bits.append(
                        '<span style="color:#4ade80">+'
                        + " ".join("#" + _esc(t) for t in added[:12])
                        + "</span>"
                    )
                if removed:
                    tag_bits.append(
                        '<span style="color:#ff7b72">-'
                        + " ".join("#" + _esc(t) for t in removed[:12])
                        + "</span>"
                    )
                rows.append(
                    "<tr><td>Hashtags</td><td></td><td></td>"
                    f"<td>{' '.join(tag_bits)}</td></tr>"
                )
            total = int(change.get("total_changes", 0))
            change_html = (
                f"<section><h2>Change monitoring"
                f'<span class="tag">{total} change(s) since '
                f"{baseline} UTC</span></h2>"
                "<table><tr><th>Field</th><th>Previous</th>"
                "<th>Current</th><th>Δ</th></tr>"
                + "".join(rows) + "</table></section>"
            )

    # -- deep sections ---------------------------------------------------
    deep_parts: list[str] = []

    extraction = deep.get("extraction") or {}
    if extraction:
        chips: list[str] = []
        for email in extraction.get("emails") or []:
            chips.append(f'<span class="chip">📧 {_esc(email)}</span>')
        for phone in extraction.get("phones") or []:
            chips.append(f'<span class="chip">📞 {_esc(phone)}</span>')
        for chain, addrs in (extraction.get("crypto") or {}).items():
            for addr in addrs:
                chips.append(
                    f'<span class="chip">🪙 { _esc(chain) }: {_esc(addr)}</span>'
                )
        for handle in extraction.get("telegram") or []:
            chips.append(f'<span class="chip">✈ {_esc(handle)}</span>')
        for number in extraction.get("whatsapp") or []:
            chips.append(f'<span class="chip">💬 {_esc(number)}</span>')
        body = (
            "".join(chips) if chips
            else '<p class="muted">No hidden contacts or wallet addresses '
                 "found in the public texts.</p>"
        )
        deep_parts.append(
            "<section><h2>Contact &amp; crypto extraction"
            f'<span class="tag">{int(extraction.get("total_hits", 0))} hits'
            "</span></h2>" + body + "</section>"
        )

    nlp = deep.get("nlp") or {}
    if nlp:
        emojis = "".join(
            f'<span class="chip">{emo} × {int(cnt)}</span>'
            for emo, cnt in (nlp.get("top_emojis") or [])[:8]
        ) or '<span class="muted">—</span>'
        deep_parts.append(
            "<section><h2>NLP &amp; topic analysis"
            f'<span class="tag">{int(nlp.get("caption_count", 0))} captions'
            "</span></h2>"
            f"<h3 style='font-size:14px;margin:4px 8px 8px'>Top terms</h3>"
            + _terms_block(nlp)
            + "<h3 style='font-size:14px;margin:14px 8px 8px'>Sentiment</h3>"
            + _sentiment_bar(nlp)
            + "<h3 style='font-size:14px;margin:14px 8px 8px'>Emojis</h3>"
            + emojis
            + "</section>"
        )

    pii = deep.get("personal_info") or {}
    if pii:
        sens_colors = {"high": "#e74c3c", "medium": "#f1c40f",
                       "low": "#9aa3b2"}
        pii_rows = "".join(
            "<tr><td>"
            f'<span class="badge" style="background:'
            f'{sens_colors.get(str(it.get("sensitivity")), "#333")}'
            f';color:#08101a">{_esc(str(it.get("sensitivity", "?")).upper())}</span>'
            "</td>"
            f"<td>{_esc(it.get('label', '?'))}</td>"
            f"<td>{_esc(it.get('value', ''))}</td>"
            f"<td>{_esc(', '.join(it.get('sources') or []))}</td>"
            f"<td>{int(it.get('count', 1))}</td>"
            f"<td>{_esc(it.get('confidence', '-'))}</td></tr>"
            for it in pii.get("items") or []
        ) or '<tr><td colspan="6" class="muted">No personal-info ' \
             "patterns found.</td></tr>"
        high = int(pii.get("high_sensitivity_count", 0))
        deep_parts.append(
            "<section><h2>Personal info dossier"
            f'<span class="tag">{len(pii.get("items") or [])} item(s) · '
            f"{high} high-sensitivity</span></h2>"
            "<table><tr><th>Sens.</th><th>Category</th><th>Value</th>"
            "<th>Source(s)</th><th>N</th><th>Conf.</th></tr>"
            + pii_rows
            + "</table>"
            '<p class="muted">Public text only · heuristic hints, '
            "not verified facts.</p></section>"
        )

    metrics = deep.get("metrics") or {}
    if metrics:
        cards = [
            (f"{float(metrics.get('engagement_rate', 0)):.2f}%",
             "Engagement rate",
             _esc(metrics.get("engagement_verdict", ""))),
            (f"{float(metrics.get('follow_ratio', 0)):.3f}",
             "Follow ratio",
             _esc(metrics.get("follow_verdict", ""))),
            (f"{float(metrics.get('avg_days_between_posts', 0)):.1f} d",
             "Post frequency",
             _esc(metrics.get("frequency_verdict", ""))),
            (_num(metrics.get("avg_likes", 0)),
             "Avg likes", "per sampled post"),
        ]
        card_html = "".join(
            f'<div class="card"><div class="num">{n}</div>'
            f'<div class="lbl">{l}</div>'
            f'<div class="note">{note}</div></div>'
            for n, l, note in cards
        )
        deep_parts.append(
            "<section><h2>Account health metrics</h2>"
            f'<div class="cards">{card_html}</div></section>'
        )

    risk = deep.get("risk_score") or {}
    if risk:
        score = int(risk.get("score", 0))
        band = str(risk.get("band", "LOW"))
        band_esc = _esc(band)
        colour = {"LOW": "#2ecc71", "MODERATE": "#f1c40f",
                  "HIGH": "#e74c3c"}.get(band, "#9aa3b2")
        factor_rows = "".join(
            "<tr><td>" + _esc(f.get("signal", "")) + "</td>"
            "<td style='text-align:right;color:"
            + ("#ff7b72" if int(f.get("points", 0)) > 0 else "#4ade80")
            + ";font-weight:700'>"
            + ("+" if int(f.get("points", 0)) > 0 else "")
            + str(int(f.get("points", 0)))
            + "</td></tr>"
            for f in risk.get("factors") or []
        ) or ('<tr><td colspan="2" class="muted">No notable signals.'
              "</td></tr>")
        deep_parts.append(
            "<section><h2>Account risk score"
            f'<span class="tag" style="color:{colour}">'
            f"{score}/100 · {band_esc}</span></h2>"
            '<div class="cards"><div class="card">'
            f'<div class="num" style="color:{colour}">{score}/100</div>'
            f'<div class="lbl">{band_esc}</div>'
            f'<div class="note">{_esc(risk.get("verdict", ""))}</div>'
            "</div></div>"
            '<h3 style="font-size:14px;margin:14px 8px 8px">'
            "Contributing signals</h3>"
            "<table><tr><th>Signal</th>"
            '<th style="text-align:right">Impact</th></tr>'
            + factor_rows + "</table></section>"
        )

    exif = deep.get("exif") or []
    if exif:
        rows = []
        for rec in exif:
            status = (
                '<span class="badge b-warn">STRIPPED</span>'
                if rec.get("stripped")
                else '<span class="badge b-ok">EXIF FOUND</span>'
            )
            camera = _esc(
                " ".join(
                    p for p in (
                        rec.get("camera_make", ""),
                        rec.get("camera_model", ""),
                    ) if p
                ) or "—"
            )
            gps = _esc(rec.get("gps") or "—")
            if rec.get("gps_latitude") is not None:
                gps = f'<span class="badge b-bad">📍 {gps}</span>'
            rows.append(
                f"<tr><td>{_esc(rec.get('source', '?'))}</td>"
                f"<td>{camera}</td>"
                f"<td>{_esc(rec.get('software') or '—')}</td>"
                f"<td>{_esc(rec.get('datetime_taken') or '—')}</td>"
                f"<td>{gps}</td><td>{status}</td></tr>"
            )
        deep_parts.append(
            "<section><h2>Media EXIF forensics</h2><table>"
            "<tr><th>Source</th><th>Camera</th><th>Software</th>"
            "<th>Taken</th><th>GPS</th><th>Status</th></tr>"
            + "".join(rows) + "</table></section>"
        )

    similar = deep.get("similar_accounts") or {}
    if similar:
        sim_rows = []
        for acc in similar.get("accounts") or []:
            verified = (
                ' <span class="badge b-mag">✓</span>'
                if acc.get("is_verified") else ""
            )
            priv = (
                '<span class="badge b-bad">private</span>'
                if acc.get("is_private") else ""
            )
            sim_rows.append(
                f'<tr><td><a href="{_esc(acc.get("url", ""))}">'
                f'@{_esc(acc.get("username", ""))}</a>{verified}</td>'
                f"<td>{_esc(acc.get('full_name') or '—')}</td>"
                f"<td>{_num(acc.get('followers', 0))}</td>"
                f"<td>{priv}</td>"
                f"<td>{_esc((acc.get('biography') or '')[:90])}</td></tr>"
            )
        note = similar.get("note") or ""
        note_html = (
            f'<div class="note-box">{_esc(note)}</div>' if note else ""
        )
        deep_parts.append(
            "<section><h2>Similar accounts (niche neighbourhood)"
            f'<span class="tag">{int(similar.get("count", 0))} found'
            "</span></h2>" + note_html
            + ('<table><tr><th>Username</th><th>Name</th>'
               "<th>Followers</th><th></th><th>Bio</th></tr>"
               + "".join(sim_rows) + "</table>"
               if sim_rows else
               ('<p class="muted">No similar accounts collected.</p>'
                if not note_html else ""))
            + "</section>"
        )

    link_scan = deep.get("link_scan") or []
    if link_scan:
        ls_rows = []
        for item in link_scan:
            status = item.get("status")
            if status is None:
                badge = '<span class="badge b-bad">ERROR</span>'
            elif 200 <= int(status) < 400:
                badge = f'<span class="badge b-ok">{int(status)}</span>'
            elif int(status) >= 400:
                badge = f'<span class="badge b-bad">{int(status)}</span>'
            else:
                badge = f'<span class="badge b-warn">{int(status)}</span>'
            flag_chips = "".join(
                f'<span class="chip">{_esc(f)}</span>'
                for f in item.get("flags") or []
            ) or '<span class="muted">clean</span>'
            final_url = item.get("final_url") or ""
            title = item.get("title") or ""
            ls_rows.append(
                f'<tr><td><a href="{_esc(item.get("url", ""))}">'
                f'{_esc(item.get("url", ""))}</a></td>'
                f"<td>{badge}</td>"
                f"<td>{_esc(title) or '—'}<br>"
                f'<span class="muted">{_esc(final_url)}</span></td>'
                f"<td>{flag_chips}</td></tr>"
            )
        deep_parts.append(
            "<section><h2>Bio-link scan"
            f'<span class="tag">{len(link_scan)} link(s)</span></h2>'
            "<table><tr><th>URL</th><th>Status</th>"
            "<th>Title / destination</th><th>Flags</th></tr>"
            + "".join(ls_rows) + "</table></section>"
        )

    persona = deep.get("persona") or {}
    if persona:
        places = persona.get("locations") or []
        loc_chips = "".join(
            f'<span class="chip"><b>{_esc(p["place"])}</b> '
            f'× {int(p["count"])}</span>'
            for p in places[:8]
        ) or '<span class="muted">no place mentions</span>'

        lang = persona.get("language") or {}
        primary = str(lang.get("primary", "unknown"))
        conf = float(lang.get("confidence", 0) or 0)
        if primary == "unknown":
            lang_html = '<span class="muted">undetermined</span>'
        else:
            pct = round(conf * 100)
            lang_html = (
                f"<b>{_esc(primary)}</b> "
                f'<span style="display:inline-block;width:180px;'
                f'background:#12151c;border:1px solid #262b36;'
                f'border-radius:6px;vertical-align:middle">'
                f'<span style="display:block;width:{pct}%;height:14px;'
                f'background:linear-gradient(90deg,#c13584,#f77737)">'
                f"</span></span> {pct}%"
            )
            extra = lang.get("distribution") or []
            if len(extra) > 1:
                lang_html += (
                    ' <span class="muted">(mixed: '
                    + _esc(", ".join(
                        f"{d['language']} {float(d['share']):.0%}"
                        for d in extra[1:3]
                    ))
                    + ")</span>"
                )

        fits = persona.get("timezone_fits") or []
        if fits:
            tz_rows = "".join(
                "<tr><td><b>"
                + _esc(t.get("offset_text", "?"))
                + "</b></td>"
                + f"<td>{_esc(t.get('label', '')) or '—'}</td>"
                + f"<td>{float(t.get('fit_pct', 0)):.1f}%</td>"
                + f"<td>{_esc(t.get('local_activity', '?'))} h</td></tr>"
                for t in fits
            )
            tz_html = (
                "<table><tr><th>Offset</th><th>Representative zone</th>"
                "<th>Waking-window fit</th><th>Local activity</th></tr>"
                + tz_rows + "</table>"
            )
        else:
            tz_html = f'<p class="muted">{_esc(persona.get("note", ""))}</p>'

        hist = persona.get("activity_histogram_utc") or [0] * 24
        peak = max(hist) if hist and max(hist) > 0 else 1
        bars = "".join(
            f'<span title="{h} posts" style="display:inline-block;'
            f'width:14px;margin:0 1px;background:'
            f'{"#c13584" if h else "#262b36"};'
            f'height:{max(round(h / peak * 40), 2)}px;'
            f'vertical-align:bottom"></span>'
            for h in hist
        )
        deep_parts.append(
            "<section><h2>Persona &amp; geo intelligence"
            f'<span class="tag">{int(persona.get("posts_analysed", 0))} '
            "post(s)</span></h2>"
            "<h3 style='font-size:14px;margin:4px 8px 8px'>Locations</h3>"
            + loc_chips
            + "<h3 style='font-size:14px;margin:14px 8px 8px'>Language"
            "</h3>"
            + lang_html
            + "<h3 style='font-size:14px;margin:14px 8px 8px'>"
            "Timezone fit</h3>"
            + tz_html
            + "<h3 style='font-size:14px;margin:14px 8px 8px'>"
            "Activity (UTC hour)</h3><div>"
            + bars
            + '</div><p class="muted">'
            + _esc(str(persona.get("note", ""))
                   or "Heuristic derived from public posts only.")
            + "</p></section>"
        )

    footprint = deep.get("footprint") or []
    if footprint:
        fp_chips = []
        for item in footprint:
            status = _esc(item.get("status", "UNKNOWN"))
            badge = _badge(item.get("status", ""))
            fp_chips.append(
                f'<span class="chip"><b>{_esc(item.get("platform", "?"))}</b> '
                f'<span class="badge {badge}">{status}</span></span>'
            )
        deep_parts.append(
            "<section><h2>Cross-platform footprint</h2>"
            + "".join(fp_chips) + "</section>"
        )

    # -- threat indicators -------------------------------------------------
    indicators = deep.get("indicators") or {}
    if indicators:
        sev_colors = {
            "critical": "#e74c3c", "high": "#e74c3c",
            "medium": "#f1c40f", "low": "#9aa3b2", "info": "#6e7681",
        }
        ind_rows = []
        for hit in (indicators.get("hits") or [])[:40]:
            evidence = hit.get("evidence") or []
            first = evidence[0] if evidence else {}
            sev = str(hit.get("severity", "info"))
            colour = sev_colors.get(sev, "#9aa3b2")
            ind_rows.append(
                "<tr>"
                f'<td><span style="color:{colour};font-weight:700">'
                f"{_esc(sev)}</span></td>"
                f"<td>{_esc(hit.get('category', ''))}</td>"
                f"<td><b>{_esc(hit.get('name', ''))}</b>"
                f'<div class="muted">{_esc(hit.get("description", ""))}'
                "</div></td>"
                f"<td><span class='muted'>{_esc(first.get('source', ''))}"
                f"</span> {_esc(first.get('snippet', ''))}</td>"
                "</tr>"
            )
        score = int(indicators.get("score", 0))
        band_esc = _esc(indicators.get("band", "CLEAR"))
        hits_html = (
            "<table><tr><th>Severity</th><th>Category</th>"
            "<th>Indicator</th><th>Evidence</th></tr>"
            + "".join(ind_rows) + "</table>"
            if ind_rows else
            '<p class="muted">No indicator matched across '
            f"{int(indicators.get('rules_evaluated', 0))} rules.</p>"
        )
        deep_parts.append(
            "<section><h2>Threat indicators"
            f'<span class="tag">{int(indicators.get("hit_count", 0))}/'
            f'{int(indicators.get("rules_evaluated", 0))} rules · '
            f"{score}/100 {band_esc}</span></h2>"
            + hits_html
            + f'<p class="muted">{_esc(str(indicators.get("note", "")))}'
            "</p></section>"
        )

    # -- content analytics -------------------------------------------------
    analytics = deep.get("content_analytics") or {}
    if analytics:
        heat = analytics.get("heatmap") or {}
        grid = heat.get("grid") or []
        days = heat.get("days") or []
        if grid:
            peak = max(
                (max(row) if row else 0) for row in grid
            ) or 1
            hm_cells = []
            for day_index, row in enumerate(grid):
                name = days[day_index] if day_index < len(days) else "?"
                cells = "".join(
                    '<td title="{} post(s)" style="width:14px;height:16px;'
                    'background:rgba(193,53,132,{:.2f});border:1px solid '
                    '#12151c"></td>'.format(
                        int(count),
                        (int(count) / peak) * 0.95 if count else 0.04,
                    )
                    for count in (row or [])[:24]
                )
                hm_cells.append(
                    f'<tr><td class="muted" style="padding-right:6px">'
                    f"{_esc(name)}</td>{cells}</tr>"
                )
            heatmap_html = (
                '<table style="border-collapse:collapse"><tr>'
                + '<td class="muted" style="padding-right:6px"></td>'
                + "".join(
                    f'<td class="muted" style="font-size:9px;width:14px">'
                    f"{h:02d}</td>"
                    for h in range(24)
                )
                + "</tr>"
                + "".join(hm_cells) + "</table>"
            )
        else:
            heatmap_html = (
                f'<p class="muted">{_esc(str(analytics.get("note", "")))}'
                "</p>"
            )

        engagement = analytics.get("engagement") or {}
        trend = str(engagement.get("trend", "insufficient"))
        trend_colour = {
            "rising": "#4ade80", "falling": "#e74c3c", "steady": "#60a5fa",
        }.get(trend, "#9aa3b2")
        spike = engagement.get("spike") or {}
        eng_chips = [
            f'<span class="chip" style="color:{trend_colour}">'
            f"trend: {_esc(trend)} "
            f"({float(engagement.get('trend_pct', 0)):+.1f}%)</span>",
            f'<span class="chip">avg ♥ {_esc(str(engagement.get("avg_likes", 0)))}'
            f" · med ♥ {_esc(str(engagement.get('median_likes', 0)))}</span>",
            f'<span class="chip">consistency: '
            f'{_esc(str(engagement.get("consistency", "?")))}</span>',
        ]
        if spike:
            eng_chips.append(
                f'<span class="chip" style="color:#f1c40f">spike '
                f'{_esc(str(spike.get("date", "")))} ♥'
                f'{_num(spike.get("likes", 0))} '
                f"({_esc(str(spike.get('ratio', '')))}× median)</span>"
            )

        tag_rows = []
        for tag in (analytics.get("hashtags") or [])[:12]:
            lift = tag.get("lift_pct")
            if lift is None:
                lift_html = '<span class="muted">n/a</span>'
            else:
                colour = (
                    "#4ade80" if lift > 5
                    else "#e74c3c" if lift < -5 else "#9aa3b2"
                )
                sign = "+" if lift > 0 else ""
                lift_html = (
                    f'<b style="color:{colour}">{sign}{lift:.0f}%</b>'
                )
            tag_rows.append(
                "<tr><td><b>#{_esc(str(tag.get('tag', '')))}</b></td>"
                f"<td>{int(tag.get('posts', 0))}</td>"
                f"<td>{_esc(str(tag.get('avg_likes', 0)))}</td>"
                f"<td>{lift_html}</td></tr>"
            )
        tags_html = (
            "<table><tr><th>Hashtag</th><th>Posts</th>"
            "<th>Avg likes</th><th>Lift vs without</th></tr>"
            + "".join(tag_rows) + "</table>"
            if tag_rows else
            '<p class="muted">No hashtag appears on 2+ posts.</p>'
        )
        spam = analytics.get("spam_tags") or []
        spam_html = (
            '<p class="muted" style="color:#f1c40f">Bait tags: '
            + " ".join("#" + _esc(t) for t in spam) + "</p>"
            if spam else ""
        )
        deep_parts.append(
            "<section><h2>Content analytics"
            f'<span class="tag">{int(analytics.get("posts_analysed", 0))} '
            "post(s)</span></h2>"
            "<h3 style='font-size:14px;margin:4px 8px 8px'>"
            "Posting heatmap (UTC · day × hour)</h3>"
            + heatmap_html
            + "<h3 style='font-size:14px;margin:14px 8px 8px'>"
            "Engagement timeline</h3><div>"
            + "".join(eng_chips)
            + "</div>"
            + "<h3 style='font-size:14px;margin:14px 8px 8px'>"
            "Hashtag performance</h3>"
            + tags_html
            + spam_html
            + f'<p class="muted">{_esc(str(analytics.get("note", "")))}'
            "</p></section>"
        )

    # -- mention network ---------------------------------------------------
    mentions = deep.get("mentions") or {}
    if mentions:
        m_rows = []
        tier_colors = {
            "core": "#4ade80", "regular": "#60a5fa", "one-off": "#9aa3b2",
        }
        for item in (mentions.get("handles") or [])[:25]:
            tier = str(item.get("tier", ""))
            colour = tier_colors.get(tier, "#9aa3b2")
            m_rows.append(
                "<tr><td><b>@"
                f'{_esc(str(item.get("handle", "")))}</b></td>'
                f"<td>{int(item.get('count', 0))}</td>"
                f'<td><span style="color:{colour};font-weight:700">'
                f"{_esc(tier)}</span></td>"
                f"<td class='muted'>{_esc(', '.join(item.get('sources') or []))}"
                "</td>"
                f"<td class='muted'>{_esc(str(item.get('context', '')))}</td>"
                "</tr>"
            )
        mentions_html = (
            "<table><tr><th>@Handle</th><th>Mentions</th><th>Tier</th>"
            "<th>Sources</th><th>Context</th></tr>"
            + "".join(m_rows) + "</table>"
            if m_rows else
            '<p class="muted">No @mentions in the public texts.</p>'
        )
        deep_parts.append(
            "<section><h2>Mention network"
            f'<span class="tag">{int(mentions.get("unique", 0))} unique · '
            f'{int(mentions.get("total", 0))} mention(s)</span></h2>'
            + mentions_html
            + f'<p class="muted">{_esc(str(mentions.get("note", "")))}'
            "</p></section>"
        )

    # -- account integrity -------------------------------------------------
    integrity = deep.get("integrity") or {}
    if integrity:
        lang = integrity.get("language") or {}
        verdict = str(lang.get("verdict", "insufficient"))
        verdict_colour = {
            "match": "#4ade80", "different": "#f1c40f",
        }.get(verdict, "#9aa3b2")
        lang_html = (
            f"Bio <b>{_esc(str(lang.get('bio', 'unknown')))}</b> vs "
            f"captions <b>{_esc(str(lang.get('captions', 'unknown')))}</b> "
            f'→ <b style="color:{verdict_colour}">{_esc(verdict)}</b>'
            f' <span class="muted">{_esc(str(lang.get("detail", "")))}</span>'
        )
        flag_rows = []
        sev_colors = {
            "medium": "#f1c40f", "low": "#60a5fa",
            "info": "#9aa3b2", "high": "#e74c3c",
        }
        for flag in integrity.get("identity_flags") or []:
            sev = str(flag.get("severity", "info"))
            colour = sev_colors.get(sev, "#9aa3b2")
            flag_rows.append(
                "<tr>"
                f'<td><span style="color:{colour};font-weight:700">'
                f"{_esc(sev)}</span></td>"
                f"<td><b>{_esc(str(flag.get('label', '')))}</b></td>"
                f"<td class='muted'>{_esc(str(flag.get('evidence', '')))}"
                "</td></tr>"
            )
        flags_html = (
            "<table><tr><th>Severity</th><th>Marker</th>"
            "<th>Evidence</th></tr>" + "".join(flag_rows) + "</table>"
            if flag_rows else
            '<p class="muted">No identity markers found.</p>'
        )
        band = str(integrity.get("band", "NONE"))
        band_colour = {
            "NONE": "#4ade80", "LOW": "#60a5fa",
            "MODERATE": "#f1c40f", "HIGH": "#e74c3c",
        }.get(band, "#9aa3b2")
        deep_parts.append(
            "<section><h2>Account integrity"
            f'<span class="tag" style="color:{band_colour}">'
            f"band { _esc(band) }</span></h2>"
            "<div>" + lang_html + "</div>"
            "<h3 style='font-size:14px;margin:14px 8px 8px'>"
            "Identity markers</h3>"
            + flags_html
            + f'<p class="muted">{_esc(str(integrity.get("summary", "")))}'
            "</p></section>"
        )

    # -- assemble ---------------------------------------------------------
    generated = datetime.now().isoformat(timespec="seconds")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{APP_NAME} report — {username}</title>
<style>{_CSS}</style>
</head>
<body>
<header>
  <h1>{APP_NAME} · Profile Report</h1>
  <div class="sub">Public-profile intelligence · v{_esc(VERSION)}
  · generated { _esc(generated) }</div>
</header>
<main>
  <section>
    <h2>Profile <span class="tag">{privacy}</span></h2>
    <div class="bio">{_esc(data.get("biography") or "—")}</div>
    <div class="grid" style="margin-top:12px">{kv_html}</div>
    <h3 style="font-size:14px;margin:16px 0 6px">Bio links</h3>
    {links_html}
    <h3 style="font-size:14px;margin:16px 0 6px">Hashtags</h3>
    {tags_html}
  </section>
  <section>
    <h2>Recent captions <span class="tag">{len(captions)} collected</span></h2>
    {caps_html}
  </section>
  {change_html}
  {''.join(deep_parts)}
</main>
<footer>{_esc(ETHICS_WARNING)} · public data only ·
{APP_NAME} v{_esc(VERSION)}</footer>
</body>
</html>
"""
