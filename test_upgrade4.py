#!/usr/bin/env python3
"""Test round: 50k-rule scale-out + regression of all prior features."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import main as app
from core.bulk import BulkItem, BulkScanner, parse_targets
from core.fetcher import AccountNotFound, InstaFetcher, PrivateAccountError
from core.indicators import IndicatorEngine, RULE_COUNT, SEVERITY_WEIGHTS
from core.rulepacks import get_data_rules, pack_counts

BASE = Path(__file__).resolve().parent
failures: list[str] = []
passed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed
    if cond:
        passed += 1
        print(f"  PASS {name}")
    else:
        failures.append(f"{name} :: {detail}")
        print(f"  FAIL {name} :: {detail}")


# ==========================================================================
# 1. Rule scale
# ==========================================================================
print("\n== rule scale ==")
t0 = time.time()
engine = IndicatorEngine()
build_s = time.time() - t0
data_rules = get_data_rules()

check("data rules >= 49,000", len(data_rules) >= 49_000,
      f"got {len(data_rules)}")
check("total rules >= 50,000", engine.rule_count >= 50_000,
      f"got {engine.rule_count}")
check("RULE_COUNT consistent", RULE_COUNT == engine.rule_count,
      f"{RULE_COUNT} vs {engine.rule_count}")
check("engine build < 5s", build_s < 5.0, f"{build_s:.2f}s")

ids = [r.id for r in data_rules]
check("data rule ids unique", len(ids) == len(set(ids)),
      str([i for i, c in Counter(ids).items() if c > 1][:5]))
bad_sev = [
    r.id for r in data_rules if r.severity not in SEVERITY_WEIGHTS
]
check("data severities valid", not bad_sev, str(bad_sev[:5]))

lazy = next(r for r in data_rules if r.pattern_src is not None)
check("lazy pattern materialises on access",
      lazy.pattern is not None and lazy.pattern_src in lazy.pattern.pattern,
      lazy.id)

packs = pack_counts(data_rules)
for required in ("imp", "bet", "cry", "org", "cel", "hashtag",
                 "toxicity", "phrase-es", "phrase-hi", "phrase-tr",
                 "phrase-vi", "phrase-pl", "phrase-tl", "phrase-ja",
                 "phrase-ko", "phrase-zh", "phrase-th", "phrase-ur",
                 "phrase-fa", "phrase-he", "phrase-bn", "phrase-ta"):
    check(f"pack present: {required}", required in packs,
          str(sorted(packs)))
check("phrase packs >= 27",
      sum(1 for p in packs if p.startswith("phrase-")) >= 27,
      str([p for p in packs if p.startswith("phrase-")]))

# ==========================================================================
# 2. Sample hits across packs
# ==========================================================================
print("\n== pack sample hits ==")


def hits_for(bio: str, captions: list[str] | None = None) -> set[str]:
    parsed = {
        "username": "tester",
        "full_name": "",
        "biography": bio,
        "followers": 1000,
        "following": 100,
        "posts": 50,
        "is_verified": False,
        "bio_links": [],
        "hashtags": [],
        "recent_captions": [
            {"caption": c, "hashtags": [], "timestamp": 0.0,
             "likes": 5, "comments": 0}
            for c in (captions or [])
        ],
    }
    rep = engine.evaluate(parsed, {
        "metrics": {"follow_ratio": 0.1, "posts_sampled": 5,
                    "engagement_rate": 1.0, "avg_likes": 5,
                    "avg_comments": 0},
    })
    return {h["id"] for h in rep["hits"]}


check("imp pack: paypal support",
      "data.imp.paypal.support"
      in hits_for("Contact PayPal support team about my account."),
      "missing data.imp.paypal.support")
check("bet pack: stake deposit",
      "data.bet.stake.deposit"
      in hits_for("Stake deposit bonus is live now."),
      "missing data.bet.stake.deposit")
check("cry pack: double bitcoin",
      "data.cry.bitcoin.double"
      in hits_for("Your bitcoin will double in 1 hour guaranteed."),
      "missing data.cry.bitcoin.double")
check("org pack: india post fee",
      "data.org.india_post.fee"
      in hits_for("India Post fee payment required to release parcel."),
      "missing data.org.india_post.fee")
check("cel pack: elon giveaway",
      "data.cel.elon_musk.giveaway"
      in hits_for("Elon Musk giveaway winner list is out!"),
      "missing data.cel.elon_musk.giveaway")
check("phrase es", "data.phrase.es.000"
      in hits_for("duplica tu dinero rapido con nosotros"),
      "missing data.phrase.es.000")
hi_hits = hits_for("दोगुना पैसा यहाँ प्राप्त करें")
check("phrase hi", any(h.startswith("data.phrase.hi.")
                       for h in hi_hits), str(hi_hits))
check("hashtag pack",
      "data.tag.giveaway2026"
      in hits_for("big news #giveaway2026 today"),
      "missing data.tag.giveaway2026")
check("toxicity pack",
      "data.tox.idiot"
      in hits_for("what an idiot you are"), "missing data.tox.idiot")

clean_hits = hits_for(
    "Teacher and parent sharing classroom ideas with students.",
    ["A lovely day with the students in class today."],
)
check("clean profile <= 2 hits", len(clean_hits) <= 2, str(clean_hits))

# ==========================================================================
# 3. Performance
# ==========================================================================
print("\n== performance ==")
import random
import string

caps = [
    {
        "caption": (
            f"Day {i} travel notes with friends and coffee "
            + "".join(random.choices(string.ascii_lowercase, k=120))
        ),
        "timestamp": 1_700_000_000 + i * 86400,
        "likes": 10 + i,
        "comments": 1,
        "hashtags": [],
    }
    for i in range(50)
]
perf_parsed = {
    "username": "perf", "full_name": "",
    "biography": "PayPal support team. " + "word " * 40,
    "followers": 5000, "following": 9000, "posts": 200,
    "is_verified": False,
    "bio_links": ["https://example.com"],
    "hashtags": ["giveaway", "crypto"],
    "recent_captions": caps,
}
t0 = time.time()
perf_rep = engine.evaluate(perf_parsed, {
    "metrics": {"follow_ratio": 1.8, "posts_sampled": 10,
                "engagement_rate": 0.4, "avg_likes": 12,
                "avg_comments": 1},
})
perf_s = time.time() - t0
check("50-caption evaluate < 2s", perf_s < 2.0, f"{perf_s:.3f}s")
check("perf run produced hits", perf_rep["hit_count"] >= 5,
      str(perf_rep["hit_count"]))
check("score capped", perf_rep["score"] <= 100, str(perf_rep["score"]))

# ==========================================================================
# 4. Fake infrastructure for integration
# ==========================================================================
FAKE_BIO = (
    "Official account of Amina. Fan page of the studio. "
    "Double your money in 24 hours - guaranteed returns from our "
    "investment group! DM me for paid promo. "
    "Follow @alice and @bob123 for updates. "
    '<script>alert("xss")</script> '
    "Mail me at promo@example.com. "
    "or text me on +919876543210. "
    "PayPal support team link below. "
    "http://bit.ly/deal https://shop.example.com"
)

PROFILE_STATE = {"followers": 1500}


class FakeProfile:
    def __init__(self, username: str) -> None:
        self.username = username
        self.full_name = "Official Amina Obi"
        self.biography = FAKE_BIO
        self.profile_pic_url = ""
        self.external_url = ""
        self.is_private = False
        self.is_verified = False
        self.is_business_account = False
        self.business_category_name = ""
        self.followers = PROFILE_STATE["followers"]
        self.followees = 8000
        self.mediacount = 42
        self.public_email = ""
        self.public_phone_number = ""

    def _metadata(self, key):  # noqa: ANN001
        return None


class FakePost:
    def __init__(self, caption, when, likes, comments):  # noqa: ANN001
        self.caption = caption
        self.date = when
        self.url = "https://www.instagram.com/p/TEST1/"
        self.shortcode = "TEST1"
        self.likes = likes
        self.comments = comments
        self.is_video = False


class FakeFetcher:
    has_session = False

    def __init__(self, *a, **k):  # noqa: ANN001
        pass

    def fetch_profile(self, username):  # noqa: ANN001
        if username == "privuser":
            raise PrivateAccountError(
                "PRIVATE ACCOUNT DETECTED. Data collection halted."
            )
        if username == "ghost404":
            raise AccountNotFound(f"User @{username} does not exist.")
        return FakeProfile(username)

    def fetch_recent_posts(self, profile, limit=10):  # noqa: ANN001
        base = datetime(2026, 10, 5, 12, 0, tzinfo=timezone.utc)
        likes_seq = [10, 12, 11, 13, 12, 14, 13, 15, 14, 200]
        count = min(limit, len(likes_seq))
        posts = []
        for i in range(count):
            when = base + timedelta(days=i, hours=(i % 5))
            caption = (
                f"Day {i} of the journey. I am here with friends and "
                f"we love this place. @alice joined us. "
                + ("#f4f #likeforlike #giveaway "
                   if i % 2 == 0 else "")
                + "#travel #lagos"
            )
            posts.append(FakePost(caption, when, likes_seq[i], 2))
        return posts

    def fetch_similar_profiles(self, profile, limit=10):  # noqa: ANN001
        return []


class _Rec:
    def __init__(self):
        self.data = {
            "source": "profile_pic", "stripped": False,
            "camera_make": "TestCam", "camera_model": "X100",
            "software": "", "datetime_taken": "2026:10:05 12:00:00",
            "gps": "6.524400, 3.379200",
            "gps_latitude": 6.5244, "gps_longitude": 3.3792,
        }

    def as_dict(self):
        return dict(self.data)


class FakeForensics:
    def __init__(self, *a, **k):  # noqa: ANN001
        pass

    def collect(self, *a, **k):  # noqa: ANN001
        return [_Rec()]


class _LinkRes:
    def __init__(self, url, flags):  # noqa: ANN001
        self.data = {"url": url, "status_label": "200",
                     "flags": flags, "title": "Shop"}

    def as_dict(self):
        return dict(self.data)


class FakeLinkScanner:
    def __init__(self, *a, **k):  # noqa: ANN001
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def scan(self, links, progress_cb=None):  # noqa: ANN001
        results = [
            _LinkRes(u, ["url-shortener"] if "bit.ly" in u else [])
            for u in links
        ]
        if progress_cb:
            for _ in results:
                progress_cb()
        return results


class _FP:
    def __init__(self, platform, status):  # noqa: ANN001
        self.data = {"platform": platform, "status": status,
                     "url": f"https://example.invalid/{platform}"}

    def as_dict(self):
        return dict(self.data)


class FakeOSINT:
    def __init__(self, *a, **k):  # noqa: ANN001
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def check(self, username, progress_cb=None):  # noqa: ANN001
        results = [_FP("GitHub", "FOUND"), _FP("Twitter / X", "FOUND"),
                   _FP("TikTok", "FOUND")]
        if progress_cb:
            for r in results:
                progress_cb(r)
        return results


def run_cli(argv):  # noqa: ANN001
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), \
            mock.patch.object(app, "InstaFetcher", FakeFetcher), \
            mock.patch.object(app, "fetch_post_image_urls",
                              lambda posts, limit: []), \
            mock.patch.object(app, "MediaForensics", FakeForensics), \
            mock.patch.object(app, "BioLinkScanner", FakeLinkScanner), \
            mock.patch.object(app, "CrossPlatformOSINT", FakeOSINT):
        try:
            code = app.main(argv)
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue()


# ==========================================================================
# 5. CLI: --list-rules
# ==========================================================================
print("\n== --list-rules ==")
catalog = BASE / "reports" / "rules_catalog.txt"
if catalog.exists():
    catalog.unlink()
code_lr, out_lr = run_cli(["--list-rules"])
check("--list-rules exit 0", code_lr == 0, f"code={code_lr}")
check("--list-rules file written", catalog.is_file())
if catalog.is_file():
    rows = catalog.read_text().splitlines()
    check("catalog header", rows[0].startswith("id\tseverity"),
          rows[0])
    check(f"catalog rows >= 50,000 ({len(rows) - 1})",
          len(rows) - 1 >= 50_000, str(len(rows) - 1))
    check("catalog has packs", "data.imp." in catalog.read_text())

# ==========================================================================
# 6. Deep integration (17 panels + exports)
# ==========================================================================
print("\n== integration: deep scan ==")
for user in ("featureuser", "okuser1", "okuser2", "baseuser",
             "checkuser"):
    shutil.rmtree(BASE / "reports" / user, ignore_errors=True)
(BASE / "logs" / "instarecon.log").write_text("", encoding="utf-8")

code, out = run_cli(["featureuser", "-d"])
check("deep scan exit 0", code == 0, f"code={code}")

panel_markers = [
    "PROFILE REPORT", "CHANGE MONITORING", "CONTACT & CRYPTO",
    "NLP & TOPIC", "PERSONAL INFO DOSSIER", "MEDIA EXIF",
    "ACCOUNT HEALTH", "SIMILAR ACCOUNTS", "BIO-LINK SCAN",
    "PERSONA & GEO INTELLIGENCE", "ACCOUNT RISK SCORE",
    "USERNAME FOOTPRINT", "EXPORT COMPLETE",
    "THREAT INDICATORS", "CONTENT ANALYTICS", "MENTION NETWORK",
    "ACCOUNT INTEGRITY",
]
missing = [m for m in panel_markers if m not in out]
check("all 17 panel markers", not missing, f"missing={missing}")
check("panel shows rule count", str(RULE_COUNT) in out,
      "rules count not displayed")

data = json.loads(
    (BASE / "reports" / "featureuser" / "profile_data.json").read_text()
)
deep = data.get("deep_analysis") or {}
ind = deep.get("indicators") or {}
check("deep indicators rules >= 50,000",
      ind.get("rules_evaluated", 0) >= 50_000,
      str(ind.get("rules_evaluated")))
check("indicators pack_counts present",
      bool(ind.get("pack_counts")), str(ind.get("pack_counts"))[:80])
check("indicators hits >= 10", ind.get("hit_count", 0) >= 10,
      str(ind.get("hit_count")))
check("indicators band ELEVATED+",
      ind.get("band") in ("ELEVATED", "SEVERE"), str(ind.get("band")))
check("data-rule hits present",
      any(h["id"].startswith("data.") for h in ind.get("hits", [])),
      str([h["id"] for h in ind.get("hits", [])][:6]))
check("hits carry pack field",
      all("pack" in h for h in ind.get("hits", [])))

txt = (BASE / "reports" / "featureuser" / "report.txt").read_text()
check("TXT rules count", str(RULE_COUNT) in txt,
      "rules_evaluated missing from TXT")
for marker in ("[Threat Indicators]", "[Content Analytics]",
               "[Mention Network]", "[Account Integrity]"):
    check(f"TXT {marker}", marker in txt, "absent")

html = (BASE / "reports" / "featureuser" / "report.html").read_text()
for marker in ("Threat indicators", "Content analytics",
               "Mention network", "Account integrity"):
    check(f"HTML {marker}", marker in html, "absent")
check("HTML XSS escaped", "<script>alert" not in html)

csv_head = (BASE / "reports" / "featureuser"
            / "profile_data.csv").read_text().splitlines()[0]
check("CSV deep_indicators column", "deep_indicators" in csv_head)

# ==========================================================================
# 7. Regressions
# ==========================================================================
print("\n== regressions ==")
code_p, out_p = run_cli(["privuser"])
check("private halt exit 2", code_p == 2, f"code={code_p}")
check("private message", "PRIVATE ACCOUNT DETECTED" in out_p)
check("private no reports",
      not (BASE / "reports" / "privuser").exists())

code_b, out_b = run_cli(["baseuser"])
check("base scan exit 0", code_b == 0, f"code={code_b}")
base_html = (BASE / "reports" / "baseuser" / "report.html").read_text()
check("base HTML has no deep sections",
      "Threat indicators" not in base_html)

code_c0, _ = run_cli(["checkuser"])
check("baseline scan exit 0", code_c0 == 0, f"code={code_c0}")
PROFILE_STATE["followers"] = 5000
try:
    code_c2, out_c2 = run_cli(["checkuser", "-c"])
finally:
    PROFILE_STATE["followers"] = 1500
check("--check changes exit 3", code_c2 == 3, f"code={code_c2}")

code_a, _ = run_cli(["--about"])
check("--about exit 0", code_a == 0)
code_v, out_v = run_cli(["--version"])
check("--version exit 0", code_v == 0 and "1.0.0" in out_v)
code_h, out_h = run_cli(["--help"])
check("--help shows list-rules",
      code_h == 0 and "--list-rules" in out_h)

from instaloader.exceptions import TooManyRequestsException  # noqa: E402

attempts = {"n": 0}


def flaky():
    attempts["n"] += 1
    if attempts["n"] <= 2:
        raise TooManyRequestsException("429")
    return "ok"


with mock.patch("core.fetcher.time.sleep", lambda _s: None):
    result = InstaFetcher()._with_backoff("test op", flaky)
check("429 backoff recovers", result == "ok" and attempts["n"] == 3,
      f"{result}/{attempts['n']}")

# parsing + bulk scanner smoke
valid, invalid = parse_targets("alice, bob\n# comment\n@Carol\nbad!name")
check("parse targets", valid == ["alice", "bob", "carol"]
      and invalid == ["bad!name"], f"{valid}/{invalid}")

calls: list[str] = []


def fake_scan(username, deep):  # noqa: ANN001
    calls.append(username)
    if username == "privuser":
        return BulkItem(username=username, status="private", code=2)
    return BulkItem(username=username, status="ok", code=0,
                    followers=10, posts=3)


with mock.patch("time.sleep", lambda _s: None):
    report = BulkScanner(fake_scan, delay=0.0).run(
        ["okuser1", "privuser", "okuser2"], deep=False
    )
check("bulk scan continues after private",
      report.total == 3 and report.ok == 2 and report.private == 1,
      f"{report.total}/{report.ok}/{report.private}")
check("bulk exit code", report.exit_code() == 0, str(report.exit_code()))

# ==========================================================================
# Summary
# ==========================================================================
print(f"\n{passed} passed, {len(failures)} failed")
for f in failures:
    print(f"  FAILED: {f}")
raise SystemExit(1 if failures else 0)
