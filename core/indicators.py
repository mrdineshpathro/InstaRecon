"""
InstaRecon - threat-indicator engine (deep analysis).

A local, fully auditable rule engine - think "mini YARA for profiles".
Every indicator is one atomic detection expressed either as:

* a regex over public text (bio + captions), or
* a small computed test over data already fetched by earlier phases
  (metrics, EXIF, link scan, PII dossier, footprint), or
* a **seed-pack data rule** expanded by ``core/rulepacks.py`` from the
  auditable corpora in ``core/rulepack_data.py`` /
  ``core/rulepack_text_data.py`` (brand impersonations, multilingual
  scam phrases, spam hashtags, toxicity lexicon - 50k+ rules).

No network calls, no paid APIs.  Each hit carries evidence snippets so
a human can verify the match in seconds.  The engine never accuses -
it produces heuristic triage signals ("pattern present in public text"),
never verified facts about a person.

Severity weights: info 1 · low 2 · medium 5 · high 10 · critical 20.
The weighted score is capped at 100; the band also gets a floor from
the worst single severity so one critical hit cannot read as CLEAR.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from core.rulepacks import (
    DataRule,
    get_data_rules,
    pack_counts as _seed_pack_counts,
)

log = logging.getLogger("instarecon.indicators")

# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------
SEVERITY_WEIGHTS: dict[str, int] = {
    "info": 1,
    "low": 2,
    "medium": 5,
    "high": 10,
    "critical": 20,
}
SCORE_CAP = 100
# (minimum score, band name) evaluated low -> high.
_BANDS: tuple[tuple[int, str], ...] = (
    (75, "SEVERE"),
    (45, "ELEVATED"),
    (20, "GUARDED"),
    (0, "CLEAR"),
)
_BAND_ORDER = ("CLEAR", "GUARDED", "ELEVATED", "SEVERE")
_SEVERITY_FLOOR: dict[str, str] = {
    "critical": "ELEVATED",
    "high": "GUARDED",
}
_VERDICTS = {
    "CLEAR": "No notable threat indicators in the scanned public data.",
    "GUARDED": "Minor indicators present - routine review advised.",
    "ELEVATED": "Multiple or serious indicators - manual review recommended.",
    "SEVERE": "Strong scam/fraud signals - treat this profile with high caution.",
}
_NOTE = (
    "Heuristic rule matches over public text and fetched metrics; "
    "indicators are triage signals, not proof of wrongdoing."
)

# Spam / engagement-bait hashtags recognised across modules.
SPAM_TAGS: frozenset[str] = frozenset({
    "f4f", "l4l", "c4c", "r4r", "sfs", "s4s", "followforfollow",
    "follow4follow", "followback", "likeback", "likeforlike",
    "like4like", "commentforcomment", "comment4comment",
    "teamfollowback", "followtrain", "likeparty", "spam", "bot",
    "giveaway", "airdrop", "nftgiveaway", "crypto", "forex", "pump",
    "followtrain", "getfollowed", "pleasefollow", "followme",
})


# --------------------------------------------------------------------------
# Snippet helper
# --------------------------------------------------------------------------
def _snippet(text: str, start: int, end: int, pad: int = 30) -> str:
    """Extract a compact, whitespace-collapsed evidence window."""
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    fragment = " ".join(text[lo:hi].split())
    if lo > 0:
        fragment = "…" + fragment
    if hi < len(text):
        fragment = fragment + "…"
    return fragment[:130]


# ==========================================================================
# 1. TEXT RULES - (id, name, category, severity, description, regex)
#    Applied case-insensitively to bio + every fetched caption.
# ==========================================================================
_TEXT_RULES: tuple[tuple[str, str, str, str, str, str], ...] = (
    # -- financial fraud ---------------------------------------------------
    ("fin.double-money", "Double-your-money claim", "financial-fraud", "high",
     "Promises money/profit multiplication",
     r"double\s+(?:your\s+)?(?:money|profit|income|investment)"),
    ("fin.guaranteed-returns", "Guaranteed returns", "financial-fraud", "high",
     "Guaranteed profit language - classic investment fraud marker",
     r"guaranteed\s+(?:returns?|profits?|income)"),
    ("fin.risk-free-profit", "Risk-free profit claim", "financial-fraud", "high",
     "No-risk profit promises",
     r"risk[\s-]?free\s+(?:profit|income|money|investment)"),
    ("fin.get-rich-quick", "Get-rich-quick pitch", "financial-fraud", "medium",
     "Fast-money clichés used by scam funnels",
     r"get\s+rich\s+quick|make\s+money\s+fast|earn\s+money\s+fast"),
    ("fin.passive-income", "Passive-income pitch", "financial-fraud", "info",
     "Passive-income pitch (common but frequently scam-adjacent)",
     r"passive\s+income"),
    ("fin.work-from-home", "Work-from-home job pitch", "financial-fraud",
     "medium", "WFH job offers frequently used in advance-fee scams",
     r"work\s+from\s+home\s+(?:job|jobs|opportunity|earning|positions?)"),
    ("fin.earn-daily", "Earn-daily promise", "financial-fraud", "high",
     "Fixed daily earnings claims",
     r"earn(?:ing)?\s+(?:\$?\s?\d[\d,]*)\s*(?:dollars?|usd|₹|rs\.?)?\s*"
     r"(?:per|a|/)\s*(?:day|hour|week)"),
    ("fin.double-in-hours", "Double in N hours", "financial-fraud", "critical",
     "Doubling within hours - hallmark Ponzi/crypto scam claim",
     r"(?:double|triple|x\s?2|2x)\s+(?:your\s+)?(?:money|investment|btc)"
     r"\s+in\s+(?:\d+\s*)?(?:hours?|days?|hrs?)"),
    ("fin.forex-signals", "Forex signal group", "financial-fraud", "medium",
     "Forex signal-group solicitation",
     r"(?:forex|fx)\s+(?:signals?|trading\s+signals?|group|mentor)"),
    ("fin.crypto-signals", "Crypto signal group", "financial-fraud", "medium",
     "Crypto signal-group solicitation",
     r"crypto\s+(?:signals?|trading\s+signals?|group|calls?)"),
    ("fin.pump-group", "Pump group", "financial-fraud", "high",
     "Coordinated pump-group language",
     r"\bpump\s+(?:group|signal|channel|chat|server)\b"),
    ("fin.investment-group", "Investment group offer", "financial-fraud",
     "medium", "Unsolicited investment group/platform offers",
     r"investment\s+(?:group|club|platform|opportunity|plan|scheme)"),
    ("fin.invest-now", "Invest-now-and-earn call", "financial-fraud", "medium",
     "Pressure to invest immediately",
     r"(?:start|begin)\s+(?:investing|trading)\s+(?:now|today)"
     r"|invest\s+(?:today|now)\s+and\s+earn"),
    ("fin.pyramid-scheme", "MLM / pyramid language", "financial-fraud",
     "medium", "Network-marketing / pyramid-scheme vocabulary",
     r"\b(?:pyramid|mlm|network\s+marketing|multilevel|matrix\s+plan)\b"),
    ("fin.recruitment-fee", "Recruitment/activation fee", "financial-fraud",
     "high", "Upfront fee requests are the core of advance-fee fraud",
     r"(?:registration|recruitment|activation|processing)\s+fee"),
    ("fin.upfront-payment", "Upfront payment request", "financial-fraud",
     "high", "Money requested before any service is delivered",
     r"upfront\s+(?:payment|fee|charge|deposit)"),
    ("fin.wire-transfer", "Wire/ Western-Union transfer", "financial-fraud",
     "medium", "Irreversible transfer channels used by scammers",
     r"western\s+union|money\s+gram|wire\s+transfer|bank\s+transfer\s+only"),
    ("fin.customs-fee", "Customs-fee scam", "financial-fraud", "high",
     "Fake customs/parcel fee demands",
     r"customs\s+(?:fee|clearance|charge|payment)"),
    ("fin.inheritance", "Inheritance-funds scam", "financial-fraud", "high",
     "Classic advance-fee inheritance story",
     r"inheritance\s+(?:funds?|money|payment|claim)"),
    ("fin.prince-scam", "Foreign-prince scam", "financial-fraud", "medium",
     "Nigerian-prince style narrative",
     r"(?:nigerian\s+)?prince|deposed\s+king|dethroned\s+king"),
    ("fin.lottery-win", "Lottery/prize win", "financial-fraud", "medium",
     "You-have-won notifications",
     r"(?:you\s+)?(?:have\s+)?(?:just\s+)?won\s+(?:a\s+)?"
     r"(?:lottery|prize|jackpot|draw)|free\s+lottery"),
    ("fin.refund-department", "Fake refund department", "financial-fraud",
     "medium", "Refund-agent pose targeting prior victims",
     r"refund\s+(?:department|agent|center|centre|team|desk)"),
    ("fin.recovery-expert", "Funds-recovery expert", "financial-fraud",
     "high", "Recovery scams re-victimise earlier victims",
     r"(?:funds?|money|crypto|bitcoin)\s+recovery\s+(?:expert|agent|service|company)"),
    ("fin.chargeback-help", "Chargeback service", "financial-fraud", "medium",
     "Chargeback assistance offers",
     r"chargeback\s+(?:service|help|assistance|specialist)"),
    ("fin.loan-no-check", "Loan without credit check", "financial-fraud",
     "medium", "No-check loan offers are usually fee-advance scams",
     r"(?:instant|guaranteed|approved)\s+loan|loan\s+(?:without|no)\s+"
     r"(?:credit\s+)?check|no\s+credit\s+check\s+loan"),
    ("fin.advance-fee", "Advance-fee request", "financial-fraud", "high",
     "Advance-fee fraud pattern",
     r"advance\s+fee|pay\s+(?:a\s+)?small\s+fee\s+first|small\s+advance"),
    ("fin.task-scam", "Pay-per-task scam", "financial-fraud", "high",
     "'Complete tasks and earn' - prevalent task scam",
     r"complete\s+(?:simple\s+)?tasks?\s+(?:and\s+)?earn"
     r"|earn\s+by\s+(?:completing\s+)?tasks?|task\s+(?:earning|app)\s+plan"),
    ("fin.signal-group", "Paid signal group", "financial-fraud", "medium",
     "Paid signal-group funnel",
     r"(?:join|join\s+me\s+in)\s+(?:my\s+)?signal\s+group"),
    ("fin.binary-options", "Binary options", "financial-fraud", "medium",
     "Binary-options promotion",
     r"binary\s+options?"),
    ("fin.roi-promises", "ROI percentage promise", "financial-fraud", "medium",
     "Return-on-investment percentage claims",
     r"\bROI\b|return\s+on\s+investment\s+\d+\s*%|\d+\s*%\s*ROI"),
    ("fin.money-flip", "Money-flip scheme", "financial-fraud", "critical",
     "'Flip your cash' advance-fee variant",
     r"money\s+flip|flip\s+(?:your\s+)?(?:cash|money|btc)"),
    ("fin.money-doubling", "Money doubler", "financial-fraud", "high",
     "Money-doubler offers",
     r"money\s+doubl(?:er|ing)|cash\s+doubl(?:er|ing)"),
    ("fin.gift-card-payment", "Gift-card payment demand", "financial-fraud",
     "high", "Payment demanded in gift cards - always a scam",
     r"(?:gift|itunes|steam|google\s+play)\s+cards?\s+"
     r"(?:only|payment|accepted|as\s+payment)"),
    ("fin.cashapp-payment", "CashApp/Venmo payment push", "financial-fraud",
     "medium", "Push to move payment to irreversible apps",
     r"(?:send|cash\s+out)\s+me\s+(?:on\s+)?(?:cash\s?app|venmo|zelle)"),
    ("fin.airdrop", "Crypto airdrop", "crypto", "info",
     "Airdrop mention (frequently used as bait)",
     r"\b(?:crypto\s+)?airdrop\b"),
    ("fin.seed-phrase", "Seed/recovery phrase request", "crypto", "critical",
     "Requesting a wallet seed phrase = direct theft",
     r"seed\s+phrase|recovery\s+phrase|private\s+key\b|mnemonic\s+phrase"),
    ("fin.send-crypto", "Send-crypto-to-receive-more", "crypto", "critical",
     "Send-X-get-Y crypto scam pattern",
     r"send\s+(?:me\s+)?(?:0?\.\d+|any|some)\s*(?:eth|btc|usdt|bnb|trx)"
     r"(?:\s+and\s+(?:get|receive)\s+|.{0,15}get\s+(?:back\s+)?(?:double|\d))"),
    ("fin.wallet-connect", "Wallet-connect lure", "crypto", "high",
     "Asks victims to connect a wallet (drainer sites)",
     r"wallet\s+connect(?:\s+here)?|connect\s+your\s+wallet"),
    ("fin.double-btc", "Double your BTC/ETH", "crypto", "critical",
     "Crypto doubling scheme",
     r"double\s+(?:your\s+)?(?:btc|bitcoin|eth|ethereum|usdt)"),
    ("fin.btc-invest-platform", "Bitcoin investment platform", "crypto",
     "high", "Unregulated BTC investment platform promotion",
     r"bitcoin\s+(?:investment|mining)\s+(?:platform|site|company|plan)"),
    ("fin.cloud-mining", "Cloud-mining offer", "crypto", "medium",
     "Cloud-mining offers are frequently fraudulent",
     r"cloud\s+mining"),
    ("fin.elon-giveaway", "Celebrity crypto giveaway", "crypto", "high",
     "Elon/Musk/Bezos giveaway impersonation scam",
     r"(?:elon|musk|jeff\s+bezos|bill\s+gates)\s+(?:giveaway|gave\s+away)"
     r"|(?:btc|bitcoin|eth|crypto)\s+giveaway\s+(?:from\s+)?"
     r"(?:elon|musk|tesla)"),
    ("fin.nft-whitelist", "NFT whitelist promise", "crypto", "low",
     "Guaranteed whitelist/mint promises",
     r"(?:whitelist|allowlist)\s+(?:spot|mint|guaranteed)"
     r"|guaranteed\s+(?:whitelist|allowlist)"),

    # -- social engineering ------------------------------------------------
    ("se.verify-account", "Verify-your-account lure", "social-engineering",
     "high", "Verification lure used for credential phishing",
     r"(?:verify|confirm)\s+(?:your\s+)?(?:account|identity|profile)\s+"
     r"(?:now|here|link|below|to\s+(?:avoid|prevent|continue))"),
    ("se.click-link", "Click-the-link instruction", "social-engineering",
     "medium", "Direct instruction to click a link",
     r"click\s+(?:the\s+)?(?:link\s+)?(?:below|here|in\s+(?:my\s+)?bio)"),
    ("se.free-followers", "Free-followers generator", "social-engineering",
     "high", "Follower-generator tools are credential thieves",
     r"free\s+(?:followers|likes|views)\s+(?:generator|hack|tool|app|trick)"),
    ("se.suspended-threat", "Account-suspension threat", "social-engineering",
     "medium", "Fear-based pressure to act",
     r"(?:account|profile)\s+(?:will\s+be\s+)?"
     r"(?:suspended|disabled|banned|blocked)\s+(?:if|unless|within)"),
    ("se.act-now", "Act-now pressure", "social-engineering", "low",
     "Artificial urgency phrasing",
     r"\bact\s+now\b|\bdo\s+it\s+now\b|\bhurry\s+up\b"),
    ("se.limited-time", "Limited-time offer", "social-engineering", "low",
     "Limited-time pressure",
     r"limited[\s-]?time\s+(?:offer|deal|only|sale)"),
    ("se.last-chance", "Last-chance urgency", "social-engineering", "low",
     "Deadline pressure tactics",
     r"last\s+(?:chance|day|hours?|call)|only\s+(?:today|tonight|"
     r"this\s+(?:hour|day))"),
    ("se.expires", "Expiry countdown", "social-engineering", "info",
     "Expiry countdown wording",
     r"expires?\s+(?:today|tonight|soon|midnight|in\s+\d+\s*hours?)"),
    ("se.keep-secret", "Secrecy demand", "social-engineering", "high",
     "Scammers isolate victims by demanding secrecy",
     r"keep\s+(?:this\s+)?(?:it\s+)?(?:secret|between\s+us)"
     r"|don'?t\s+tell\s+(?:anyone|anybody|no\s+one)"),
    ("se.urgent", "Urgency vocabulary", "social-engineering", "info",
     "Urgency words (common, low signal alone)",
     r"\burgent\b|\bimmediately\b|\basap\b"),
    ("se.no-risk", "100%-safe guarantee", "social-engineering", "high",
     "Zero-risk guarantees are a fraud hallmark",
     r"no\s+(?:risk|risks)|100\s*%\s*(?:safe|guaranteed|secure|proof|success)"),
    ("se.free-forever", "Free-forever / no-catch", "social-engineering",
     "info", "Too-good-to-be-true framing",
     r"free\s+forever|\bno\s+catch\b"),
    ("se.dating-lonely", "Lonely-heart dating lure", "social-engineering",
     "low", "Romance-scam opening language",
     r"\blonely\b|\balone\s+tonight\b|looking\s+for\s+(?:fun|serious|"
     r"hookup|relationship)"),
    ("se.sugar-daddy", "Sugar-daddy offer", "social-engineering", "medium",
     "Sugar-daddy/sugar-mummy solicitation",
     r"sugar\s+(?:daddy|mommy|baby)"),
    ("se.share-forward", "Share-and-forward chain", "social-engineering",
     "low", "Viral chain-message pressure",
     r"share\s+(?:this\s+)?(?:post|message)\s+with\s+\d+"
     r"|forward\s+(?:this\s+)?(?:message|post)\s+to\s+\d+"),
    ("se.winning-notification", "Congratulations-you-won", "social-engineering",
     "medium", "Fake winning notification",
     r"(?:congratulations|congrats)[.!]?\s+you\s+(?:have\s+)?"
     r"(?:been\s+)?(?:selected|chosen|won)"),
    ("se.kyc-lure", "KYC verification lure", "social-engineering", "medium",
     "Fake KYC/verification requests",
     r"\bkyc\b|know\s+your\s+customer"),
    ("se.send-id", "Send-your-ID request", "social-engineering", "critical",
     "Requests government ID - identity theft",
     r"(?:send|upload|provide)\s+(?:your\s+)?(?:passport|id\s+card|"
     r"driver'?s\s+licen[cs]e|aadhaar|pan\s+card|national\s+id)"),
    ("se.share-otp", "Share-your-OTP request", "social-engineering", "critical",
     "OTP requests = account takeover",
     r"(?:share|send|enter|reveal)\s+(?:your\s+)?(?:otp|one[\s-]?time\s+"
     r"(?:password|code|pin))"),
    ("se.package-fee", "Parcel/package fee demand", "social-engineering",
     "medium", "Fake delivery-fee extortion",
     r"(?:parcel|package|order)\s+(?:is\s+)?(?:held|stuck|pending)"
     r"|(?:pay|release\s+fee)\s+(?:\$?\s?|rs\.?\s?)?\d+\s+"
     r"(?:to\s+)?(?:release|receive|clear)"),
    ("se.account-recovery", "Locked-account recovery offer", "social-engineering",
     "low", "Recovery offers often precede credential theft",
     r"(?:recover|restore)\s+(?:your\s+)?(?:hacked|locked|disabled)\s+account"),
    ("se.dm-me-now", "DM-me-now funnel", "social-engineering", "low",
     "Off-platform DM funnel opening",
     r"(?:kindly\s+)?(?:dm|message|text)\s+me\s+(?:directly\s+)?"
     r"(?:now|asap|immediately|for\s+details)"),

    # -- spam / engagement bait -------------------------------------------
    ("spam.f4f", "Follow-for-follow", "spam", "low",
     "F4F engagement manipulation",
     r"\b(?:f4f|follow\s*for\s*follow|followback|follow\s+back|"
     r"teamfollowback)\b"),
    ("spam.l4l", "Like-for-like", "spam", "low",
     "L4L engagement manipulation",
     r"\b(?:l4l|like\s*for\s*like|likeback|like\s+for\s+like)\b"),
    ("spam.c4c", "Comment-for-comment", "spam", "low",
     "C4C engagement manipulation",
     r"\b(?:c4c|comment\s*for\s*comment|comment4comment)\b"),
    ("spam.r4r", "Repost-for-repost", "spam", "info",
     "R4R exchange behaviour",
     r"\b(?:r4r|repost\s*for\s*repost)\b"),
    ("spam.sfs", "Shoutout-for-shoutout", "spam", "low",
     "SFS exchange behaviour",
     r"\bsfs\b|shoutout\s+for\s+shoutout"),
    ("spam.follow4follow", "follow4follow tag", "spam", "low",
     "Combined exchange hashtag",
     r"follow4follow|like4like|followforfollow"),
    ("spam.follow-me-please", "Follow-me solicitation", "spam", "info",
     "Direct follow solicitation",
     r"follow\s+me\s+(?:please|plz|now|for\s+(?:more|updates))"),
    ("spam.dm-for-promo", "DM-for-promo solicitation", "spam", "low",
     "Paid-promotion DM funnel",
     r"(?:dm|message)\s+(?:me\s+)?for\s+(?:promo|promotion|paid\s+(?:promo|posting))"),
    ("spam.promo-only", "Promo-only account", "spam", "info",
     "Pure promo account marker",
     r"promo\s+only|paid\s+promotion\s+only"),
    ("spam.buy-engagement", "Buying followers/likes", "spam", "high",
     "Openly selling engagement manipulation",
     r"buy\s+(?:real\s+)?(?:followers|likes|views|subscribers|engagement)"),
    ("spam.smm-panel", "SMM panel / cheap engagement", "spam", "high",
     "Social-media-marketing panel advertising",
     r"\bsmm\s+panel\b|cheap\s+(?:followers|likes|views)"),
    ("spam.followers-for-sale", "Followers for sale", "spam", "medium",
     "Follower-count sale pricing",
     r"\d+\s*(?:k|thousand)?\s*followers?\s+for\s+(?:sale|\$|rs)"),
    ("spam.auto-follow", "Automated mass following", "spam", "medium",
     "Bot-like auto/mass follow behaviour",
     r"auto\s+follow(?:ers|ing)?|mass\s+follow"),
    ("spam.auto-likes", "Automated likes", "spam", "medium",
     "Bot-like auto-like behaviour",
     r"auto\s+(?:likes|comments)|bot\s+(?:likes|comments)"),
    ("spam.engagement-group", "Engagement pod/group", "spam", "medium",
     "Coordinated engagement pod",
     r"engagement\s+(?:group|pod|circle|chat)"),
    ("spam.like-exchange", "Like/comment exchange", "spam", "low",
     "Engagement exchange arrangements",
     r"like\s+exchange|comment\s+exchange|follow\s+to\s+follow"),
    ("spam.follow-unfollow", "Follow-unfollow scheme", "spam", "medium",
     "Follow-to-grow-then-unfollow manipulation",
     r"follow\s+(?:for\s+)?(?:follow|back).{0,40}\bunfollow\b"
     r"|\bunfollow\s+after\s+(?:a\s+)?(?:day|follow)"),
    ("spam.tag-to-win", "Tag-friends-to-win bait", "spam", "low",
     "Comment-bait via tagging",
     r"tag\s+(?:\d+\s+)?(?:friends?|people|someone)\s+"
     r"(?:below|to\s+(?:enter|win)|and\s+win)"),
    ("spam.follow-enter", "Follow-to-enter bait", "spam", "low",
     "Follow-gated giveaway entry",
     r"follow\s+.{0,40}(?:to\s+)?(?:enter|win|qualify)"),
    ("spam.claim-prize", "Claim-your-prize bait", "spam", "medium",
     "Prize-claim bait (often scam landing)",
     r"claim\s+(?:your\s+)?(?:prize|reward|gift|money)"),
    ("spam.vote-me", "Vote-for-me bait", "spam", "info",
     "Vote manipulation bait",
     r"vote\s+(?:for\s+)?me|\bplz\s+vote\b"),
    ("spam.reach-goal", "Follow-count goal begging", "spam", "info",
     "Follower-milestone begging",
     r"help\s+me\s+(?:reach|hit)\s+\d+\s*(?:k|m)?\s*(?:followers|likes)"),
    ("spam.giveaway", "Giveaway marker", "spam", "info",
     "Giveaway mention (legit or bait - review context)",
     r"\bgiveaway\b"),
    ("spam.nft-airdrop-bait", "NFT/airdrop bait", "spam", "medium",
     "Free-NFT / airdrop-claim bait",
     r"nft\s+giveaway|free\s+nft|airdrop\s+(?:claim|free)"),
    ("spam.plz-like", "Please-like begging", "spam", "info",
     "Like begging",
     r"plz\s+like|please\s+like\s+(?:my\s+)?(?:post|pic|photo)"),
    ("spam.get-followers", "Get-N-followers promise", "spam", "medium",
     "Follower-count promise",
     r"get\s+\d+\s*(?:k|m)?\s*followers"),

    # -- impersonation (identity markers live in core.consistency) ---------
    ("imp.official-claim", "Official-account claim", "impersonation", "high",
     "Claims official status (engine cross-checks verification)",
     r"official\s+(?:account|page|profile|id|instagram|twitter)"
     r"|the\s+official\s+(?:page|account)"),
    ("imp.the-real", "'The real' name claim", "impersonation", "low",
     "The-real-X naming pattern",
     r"the\s+real\s+\w+\s+\w+"),
    ("imp.blue-tick", "Blue-tick claim", "impersonation", "medium",
     "Claims verified status in text",
     r"blue\s+tick|officially\s+verified|verified\s+(?:by|account)"),
    ("imp.manager-of", "Manager-of-@ claim", "impersonation", "medium",
     "Claims to manage another account",
     r"(?:manager|management|team)\s+of\s+@[A-Za-z0-9._]{2,30}"),
    ("imp.name-swap", "Formerly-known-as note", "impersonation", "info",
     "Account rebranding note",
     r"formerly\s+(?:known\s+as|called)|new\s+name\s+alert"),

    # -- adult content -----------------------------------------------------
    ("ad.onlyfans", "OnlyFans funnel", "adult", "medium",
     "OnlyFans / OF link funnel",
     r"\bonlyfans\b|\bofans\s+link\b"),
    ("ad.adult-18", "Adult-content marker", "adult", "medium",
     "18+ / adult-content marking",
     r"\b18\s*\+\s*(?:only|content)?|adult\s+content\b"),
    ("ad.escort", "Escort solicitation", "adult", "high",
     "Escort solicitation language",
     r"\bescorts?\b"),
    ("ad.nsfw", "NSFW marker", "adult", "medium",
     "NSFW content marker",
     r"\bnsfw\b"),
    ("ad.selling-pics", "Selling private pictures", "adult", "medium",
     "Solicitation to sell private media",
     r"sell(?:ing)?\s+(?:nudes|pics|pictures|private\s+content)"),
    ("ad.dm-premium", "DM-for-premium content", "adult", "high",
     "DM funnel for paid/adult content",
     r"dm\s+(?:me\s+)?for\s+(?:premium|leaks?|private\s+content|content\s+here)"),
    ("ad.porn-tags", "Porn/XXX marker", "adult", "medium",
     "Porn/XXX vocabulary",
     r"\bporn\b|\bxxx\b|\bhot\s+videos?\b"),
    ("ad.adult-dating", "Adult dating site", "adult", "medium",
     "Adult-dating promotion",
     r"adult\s+(?:dating|friend\s+finder|matches)"),
    ("ad.cam-model", "Cam-model promotion", "adult", "medium",
     "Cam-model promotion",
     r"\bcam\s+(?:model|girl|boy|show)s?\b"),
    ("ad.leak-group", "Leaked-content group", "adult", "high",
     "Leaked-content channel advertising",
     r"(?:leaks?|leaked)\s+(?:channel|group|chat|here)"),

    # -- toxicity / safety --------------------------------------------------
    ("tox.threat", "Violence threat", "toxicity", "high",
     "Directed violence phrasing",
     r"(?:i'?ll|i\s+will|going\s+to|gonna)\s+(?:find|get|hunt|beat)\s+you"
     r"|watch\s+your\s+back"),
    ("tox.self-harm", "Self-harm mention", "toxicity", "high",
     "Self-harm / suicide language (welfare concern)",
     r"\bsuicide\b|\bself[\s-]?harm\b|\bkill\s+myself\b"),
    ("tox.kill-person", "Kill-a-person phrasing", "toxicity", "high",
     "Lethal violence phrasing",
     r"(?:want|gonna|should|will)\s+kill\s+(?:you|him|her|them)"),
    ("tox.hate", "Hate expression", "toxicity", "medium",
     "Targeted hate phrasing",
     r"\bhate\s+(?:you|all|them|those|every(?:one|body))\b"),
    ("tox.racist", "Racial abuse marker", "toxicity", "medium",
     "Racial abuse / xenophobic phrasing",
     r"(?:racial|racist)\s+(?:slur|abuse|remarks?)"
     r"|go\s+back\s+to\s+your\s+country"),
    ("tox.personal-attack", "Personal attacks", "toxicity", "low",
     "Insult vocabulary",
     r"\b(?:idiots?|stupid|dumb|fools?|morons?)\b"),
    ("tox.name-calling", "Demeaning labels", "toxicity", "low",
     "Demeaning labelling",
     r"\b(?:losers?|pathetic|worthless)\b"),
    ("tox.shut-up", "Shut-up aggression", "toxicity", "low",
     "Aggressive silencing",
     r"\b(?:shut\s+up|stfu)\b"),
    ("tox.profanity", "Profanity", "toxicity", "info",
     "Strong profanity (very common - low signal)",
     r"\b(?:fuck(?:ing|er|ed)?|shit(?:ty|s)?|bitch(?:es)?)\b"),
    ("tox.body-shame", "Body-shaming insult", "toxicity", "medium",
     "Body-shaming insults",
     r"(?:ugly|fat|disgusting)\s+(?:pig|cow|creature|thing|bastard)"),
    ("tox.doxx", "Doxxing phrasing", "toxicity", "high",
     "Doxxing / exposing personal details",
     r"i\s+know\s+where\s+(?:you|they)\s+live"
     r"|post\s+(?:his|her|their|your)\s+(?:address|number|details)"),
    ("tox.harassment", "Harassment vocabulary", "toxicity", "low",
     "Harassment/bullying language",
     r"\bbully(?:ing)?\b|\bharass(?:ing|ment)?\b"),
    ("tox.drug-sale", "Drug-sale language", "toxicity", "high",
     "Narcotics sale advertising",
     r"(?:selling|deal(?:ing)?)\s+(?:drugs|weed|cocaine|heroin|meth)"
     r"|\bweed\s+for\s+sale\b"),
    ("tox.weapon-sale", "Weapon-sale language", "toxicity", "high",
     "Weapons sale advertising",
     r"(?:selling|for\s+sale)\s+(?:guns?|pistols?|rifles?|weapons?|ammunition)"),

    # -- privacy exposure --------------------------------------------------
    ("priv.home-address", "Home-address disclosure", "privacy", "high",
     "Home/residence address in public text",
     r"(?:my|our)\s+(?:home|house|residence)\s+address"),
    ("priv.address-line", "Structured address line", "privacy", "medium",
     "Address: number-street pattern",
     r"\baddress\s*[:\-]\s*\d{1,5}\s+\w+"),
    ("priv.phone-inline", "Phone number in prose", "privacy", "high",
     "Phone number embedded in a sentence",
     r"(?:call|text|whatsapp)\s+me\s+(?:on\s+)?(?:\+?\d[\d\s\-()]{7,}\d)"),
    ("priv.my-number", "Published phone number", "privacy", "high",
     "Phone number label in public text",
     r"(?:my\s+)?(?:mobile|phone|contact|whatsapp)\s+number\s*[:\-]?\s*"
     r"\+?\d[\d\s\-()]{7,}\d"),
    ("priv.email-inline", "E-mail in prose", "privacy", "medium",
     "E-mail address pushed in a sentence",
     r"(?:email|mail)\s+me\s+(?:at\s+)?[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}"),
    ("priv.dob", "Date of birth", "privacy", "medium",
     "Date of birth disclosed",
     r"(?:date\s+of\s+birth|dob|birth(?:day)?)\s*[:\-]?\s*(?:on\s+)?"
     r"\d{1,2}[\/\-.]\d{1,2}[\/\-.]\d{2,4}"),
    ("priv.id-number", "Government ID number", "privacy", "critical",
     "Aadhaar/PAN/passport/SSN pattern in public text",
     r"(?:aadhaar|pan|passport|ssn|social\s+security)\s*"
     r"(?:number|no\.?)?\s*[:\-]?\s*[A-Z0-9]{8,}"),
    ("priv.credentials", "Credential/API-key leak", "privacy", "high",
     "Password or API key pasted publicly",
     r"(?:password|api\s+key|secret)\s*[:=]\s*\S{4,}"),
    ("priv.vacation-away", "Away-from-home notice", "privacy", "medium",
     "Public absence notice (home-security risk)",
     r"(?:away|on\s+(?:vacation|holiday|trip))\s+(?:until|till|"
     r"for\s+\d+\s+days?)"),

    # -- gambling -----------------------------------------------------------
    ("gam.casino", "Casino mention", "gambling", "low",
     "Casino/jackpot vocabulary",
     r"\b(?:online\s+)?casinos?\b|\bjackpot\b"),
    ("gam.sports-bet", "Sports-betting push", "gambling", "medium",
     "Betting-site promotion",
     r"\b(?:sports\s+betting|betting\s+site|bet\s+slip|bet365|1xbet)\b"),
    ("gam.satta", "Satta/lottery-style game", "gambling", "medium",
     "Satta-Matka style gambling",
     r"\b(?:satta\s+matka|satta\s+king|satta)\b"),
    ("gam.lottery-ticket", "Lottery tickets", "gambling", "low",
     "Lottery-ticket sales",
     r"(?:buy\s+)?(?:lottery|lotto)\s+tickets?"),
    ("gam.spin-win", "Spin-to-win bait", "gambling", "low",
     "Spin-to-win/free-spins bait",
     r"spin\s+to\s+win|free\s+spins?"),

    # -- tech scams ---------------------------------------------------------
    ("tech.remote-access", "Remote-access code request", "tech-scam", "high",
     "AnyDesk/TeamViewer access-code sharing (tech-support scam)",
     r"(?:anydesk|teamviewer|ultraview|ultra\s+viewer)\s+(?:code|id|access)"),
    ("tech.brand-support", "Big-brand support impersonation", "tech-scam",
     "medium", "Fake corporate support/helpline claims",
     r"(?:microsoft|apple|google|paypal|amazon)\s+(?:support|service\s+"
     r"cent(?:er|re)|helpline|team)"),
    ("tech.password-reset", "Password-reset link lure", "tech-scam",
     "medium", "Credential-phishing password-reset wording",
     r"(?:reset|update|change)\s+(?:your\s+)?password\s+"
     r"(?:here|now|link|before)"),
    ("tech.exec-file", "Executable-file link", "tech-scam", "high",
     "Executable/installer extension in text",
     r"\.(?:exe|bat|cmd|scr|apk|jar)\b"),
    ("tech.cracked-apps", "Cracked/modded accounts", "tech-scam", "medium",
     "Cracked-account/app distribution",
     r"(?:cracked|hacked|modded)\s+(?:accounts?|apps?)"),
    ("tech.account-shop", "Buying/selling accounts", "tech-scam", "medium",
     "Account trading (ToS violation, common fraud)",
     r"(?:cheap|buy|sell)\s+(?:gmail|instagram|discord|steam|netflix|"
     r"spotify)\s+accounts?"),
    ("tech.free-subscription", "Free-subscription lure", "tech-scam", "low",
     "Free premium-subscription bait",
     r"free\s+(?:netflix|spotify|disney|amazon\s+prime)\s+account"),
)


# ==========================================================================
# 2. COMPUTED RULES - small tests over data fetched by earlier phases
# ==========================================================================
def _c_follow_ratio_extreme(ctx: dict[str, Any]) -> str | None:
    parsed = ctx["parsed"]
    metrics = ctx["metrics"]
    followers = int(parsed.get("followers") or 0)
    following = int(parsed.get("following") or 0)
    ratio = float(metrics.get("follow_ratio") or 0.0)
    if followers == 0 and following >= 20:
        return f"following {following:,} with zero followers"
    if ratio >= 2.0:
        return (f"follow ratio {ratio:.2f} "
                f"(following {following:,} / followers {followers:,})")
    return None


def _c_follow_ratio_high(ctx: dict[str, Any]) -> str | None:
    parsed = ctx["parsed"]
    metrics = ctx["metrics"]
    followers = int(parsed.get("followers") or 0)
    following = int(parsed.get("following") or 0)
    ratio = float(metrics.get("follow_ratio") or 0.0)
    if followers > 0 and 1.0 <= ratio < 2.0:
        return (f"follow ratio {ratio:.2f} "
                f"(following {following:,} / followers {followers:,})")
    return None


def _c_engagement_very_low(ctx: dict[str, Any]) -> str | None:
    parsed = ctx["parsed"]
    metrics = ctx["metrics"]
    followers = int(parsed.get("followers") or 0)
    sampled = int(metrics.get("posts_sampled") or 0)
    rate = float(metrics.get("engagement_rate") or 0.0)
    if followers >= 500 and sampled >= 5 and 0 < rate < 0.5:
        return (f"engagement {rate:.2f}% on {followers:,} followers "
                f"over {sampled} posts - possible fake audience")
    return None


def _c_engagement_pod(ctx: dict[str, Any]) -> str | None:
    parsed = ctx["parsed"]
    metrics = ctx["metrics"]
    followers = int(parsed.get("followers") or 0)
    sampled = int(metrics.get("posts_sampled") or 0)
    rate = float(metrics.get("engagement_rate") or 0.0)
    if followers >= 100 and sampled >= 5 and rate > 25.0:
        return f"engagement {rate:.1f}% is abnormally high (pod/bought signals)"
    return None


def _c_zero_likes(ctx: dict[str, Any]) -> str | None:
    parsed = ctx["parsed"]
    metrics = ctx["metrics"]
    followers = int(parsed.get("followers") or 0)
    sampled = int(metrics.get("posts_sampled") or 0)
    avg_likes = float(metrics.get("avg_likes") or 0.0)
    if followers >= 1000 and sampled >= 5 and avg_likes == 0:
        return (f"0 average likes across {sampled} posts "
                f"with {followers:,} followers")
    return None


def _c_like_spike(ctx: dict[str, Any]) -> str | None:
    likes = [int(p.get("likes") or 0) for p in ctx["posts"]]
    if len(likes) < 8:
        return None
    ordered = sorted(likes)
    median = ordered[len(ordered) // 2]
    top = max(likes)
    if median > 0 and top >= 10 * median and top >= 50:
        return f"post with {top:,} likes vs median {median:,} ({top // max(median, 1)}x spike)"
    return None


def _c_comment_heavy(ctx: dict[str, Any]) -> str | None:
    metrics = ctx["metrics"]
    avg_likes = float(metrics.get("avg_likes") or 0.0)
    avg_comments = float(metrics.get("avg_comments") or 0.0)
    sampled = int(metrics.get("posts_sampled") or 0)
    if sampled >= 5 and avg_likes > 0 and avg_comments / avg_likes > 0.2:
        ratio = avg_comments / avg_likes
        return (f"comments are {ratio:.0%} of likes "
                f"({avg_comments:.0f} vs {avg_likes:.0f} avg) - pod-like")
    return None


def _c_burst_cadence(ctx: dict[str, Any]) -> str | None:
    metrics = ctx["metrics"]
    sampled = int(metrics.get("posts_sampled") or 0)
    avg_days = float(metrics.get("avg_days_between_posts") or 0.0)
    if sampled >= 10 and 0 < avg_days < 0.5:
        return f"posting every {avg_days:.2f} days (machine-gun cadence)"
    return None


def _c_machinelike_regular(ctx: dict[str, Any]) -> str | None:
    stamps = sorted(float(p.get("timestamp") or 0) for p in ctx["posts"])
    stamps = [t for t in stamps if t > 0]
    if len(stamps) < 8:
        return None
    intervals = [b - a for a, b in zip(stamps, stamps[1:]) if b - a > 60]
    if len(intervals) < 6:
        return None
    mean = sum(intervals) / len(intervals)
    if mean < 1800:
        return None
    n = len(intervals)
    sd = (sum((i - mean) ** 2 for i in intervals) / (n - 1)) ** 0.5
    if mean > 0 and sd / mean < 0.05:
        return (f"posting intervals vary only ±{sd / 60:.0f} min "
                f"around every {mean / 3600:.1f} h (scheduled/bot-like)")
    return None


def _c_night_posting(ctx: dict[str, Any]) -> str | None:
    from datetime import datetime, timezone
    stamps = [float(p.get("timestamp") or 0) for p in ctx["posts"]]
    stamps = [t for t in stamps if t > 0]
    if len(stamps) < 8:
        return None
    night = sum(
        1 for t in stamps
        if datetime.fromtimestamp(t, tz=timezone.utc).hour in range(0, 6)
    )
    share = night / len(stamps)
    if share >= 0.6:
        return f"{share:.0%} of posts land in UTC 00-05 (night-shift pattern)"
    return None


def _c_dormant(ctx: dict[str, Any]) -> str | None:
    metrics = ctx["metrics"]
    followers = int(ctx["parsed"].get("followers") or 0)
    days = float(metrics.get("days_since_last_post") or -1.0)
    if followers >= 1000 and days > 120:
        return f"last post {days:.0f} days ago with {followers:,} followers"
    return None


def _c_no_posts(ctx: dict[str, Any]) -> str | None:
    posts = int(ctx["parsed"].get("posts") or 0)
    if posts == 0:
        return "account reports zero public posts"
    return None


def _c_bio_empty(ctx: dict[str, Any]) -> str | None:
    parsed = ctx["parsed"]
    bio = (parsed.get("biography") or "").strip()
    posts = int(parsed.get("posts") or 0)
    if not bio and posts >= 20:
        return f"empty biography despite {posts} posts"
    return None


def _c_bio_caps(ctx: dict[str, Any]) -> str | None:
    bio = (ctx["parsed"].get("biography") or "")
    letters = [c for c in bio if c.isalpha()]
    if len(letters) >= 20:
        caps = sum(1 for c in letters if c.isupper())
        share = caps / len(letters)
        if share >= 0.6:
            return f"{share:.0%} of bio letters are UPPERCASE"
    return None


def _c_bio_emoji(ctx: dict[str, Any]) -> str | None:
    bio = (ctx["parsed"].get("biography") or "")
    if len(bio) >= 10:
        emoji = sum(
            1 for ch in bio
            if 0x1F300 <= ord(ch) <= 0x1FAFF
            or 0x2600 <= ord(ch) <= 0x27BF
            or 0x2B00 <= ord(ch) <= 0x2BFF
            or ord(ch) == 0xFE0F
        )
        share = emoji / len(bio)
        if share >= 0.15:
            return f"{share:.0%} of the bio is emoji"
    return None


def _c_bio_link_only(ctx: dict[str, Any]) -> str | None:
    parsed = ctx["parsed"]
    bio = (parsed.get("biography") or "").strip()
    links = list(parsed.get("bio_links") or [])
    if links and len(bio.split()) < 8:
        return f"bio is {len(bio.split())} word(s) plus a link"
    return None


_BIO_RISKY = (
    "guaranteed", "investment", "double your", "dm for", "click link",
    "free followers", "work from home", "earn daily", "sugar daddy",
    "forex", "crypto signal", "lottery", "western union", "recovery expert",
    "verify your", "100%", "risk-free",
)


def _c_bio_keyword_stuff(ctx: dict[str, Any]) -> str | None:
    bio = (ctx["parsed"].get("biography") or "").lower()
    found = [kw for kw in _BIO_RISKY if kw in bio]
    if len(found) >= 5:
        return f"{len(found)} risky keywords packed into the bio: {', '.join(found[:6])}"
    return None


def _c_pii_high(ctx: dict[str, Any]) -> str | None:
    pii = ctx["pii"]
    high = int(pii.get("high_sensitivity_count") or 0)
    if high >= 2:
        return f"{high} high-sensitivity personal facts in public text"
    return None


def _c_pii_birth(ctx: dict[str, Any]) -> str | None:
    items = ctx["pii"].get("items") or []
    kinds = {i.get("kind") for i in items}
    hit = kinds & {"age", "birthday", "birth_year"}
    if hit:
        return "birth-date/age information derivable from public text"
    return None


def _c_exif_gps(ctx: dict[str, Any]) -> str | None:
    gps = [
        r for r in ctx["exif"]
        if isinstance(r, dict)
        and (
            r.get("gps_latitude") is not None
            or bool(r.get("gps"))
            or bool(r.get("gps_decimal"))
        )
    ]
    if len(gps) >= 3:
        return f"{len(gps)} images carry GPS coordinates (location clustering)"
    if gps:
        return f"{len(gps)} image(s) carry GPS coordinates"
    return None


def _c_link_insecure(ctx: dict[str, Any]) -> str | None:
    hits = [
        item.get("url", "")
        for item in ctx["link_scan"]
        if str(item.get("url", "")).startswith("http://")
    ]
    if hits:
        return f"{len(hits)} bio link(s) served over plain http://"
    return None


def _c_link_danger_host(ctx: dict[str, Any]) -> str | None:
    danger = {"ip-address-host", "punycode-domain"}
    hits = [
        item for item in ctx["link_scan"]
        if danger & set(item.get("flags") or [])
    ]
    if hits:
        return "bio link resolves to an IP literal or punycode (homoglyph) host"
    return None


def _c_link_suspicious_tld(ctx: dict[str, Any]) -> str | None:
    hits = [
        item for item in ctx["link_scan"]
        if "suspicious-tld" in set(item.get("flags") or [])
    ]
    if hits:
        return f"{len(hits)} bio link(s) on suspicious TLDs"
    return None


def _c_link_shortener(ctx: dict[str, Any]) -> str | None:
    hits = [
        item for item in ctx["link_scan"]
        if "url-shortener" in set(item.get("flags") or [])
    ]
    if hits:
        return f"{len(hits)} shortened bio link(s) - destination hidden"
    return None


def _c_link_dead(ctx: dict[str, Any]) -> str | None:
    bad = {"http-error", "connection-error"}
    hits = [
        item for item in ctx["link_scan"]
        if bad & set(item.get("flags") or [])
    ]
    if len(hits) >= 3:
        return f"{len(hits)} bio links unreachable (dead/redirected)"
    return None


def _c_spam_hashtags(ctx: dict[str, Any]) -> str | None:
    tags: set[str] = set()
    for tag in ctx["parsed"].get("hashtags") or []:
        tags.add(str(tag).lower())
    for post in ctx["posts"]:
        for tag in post.get("hashtags") or []:
            tags.add(str(tag).lower())
    found = sorted(tags & SPAM_TAGS)
    if len(found) >= 3:
        return f"{len(found)} engagement-bait hashtags: " + ", ".join(
            "#" + t for t in found[:8]
        )
    return None


def _c_hashtag_heavy(ctx: dict[str, Any]) -> str | None:
    posts = [p for p in ctx["posts"] if (p.get("caption") or "").strip()]
    if len(posts) >= 5:
        avg = sum(len(p.get("hashtags") or []) for p in posts) / len(posts)
        if avg >= 10:
            return f"~{avg:.0f} hashtags per caption (tag-stuffing)"
    return None


def _c_official_unverified(ctx: dict[str, Any]) -> str | None:
    parsed = ctx["parsed"]
    if parsed.get("is_verified"):
        return None
    claim_re = re.compile(
        r"official\s+(?:account|page|profile|id|instagram|twitter)"
        r"|the\s+official\s+(?:page|account)",
        re.IGNORECASE,
    )
    for source in ("full_name", "biography"):
        text = parsed.get(source) or ""
        match = claim_re.search(text)
        if match:
            return (f"unverified profile claims {match.group(0)!r} "
                    f"in {source}")
    return None


def _c_crypto_wallet(ctx: dict[str, Any]) -> str | None:
    crypto = ctx["extraction"].get("crypto") or {}
    total = sum(len(v) for v in crypto.values())
    if total:
        chains = ", ".join(k for k, v in crypto.items() if v)
        return f"{total} wallet address(es) published: {chains}"
    return None


def _c_contact_exposure(ctx: dict[str, Any]) -> str | None:
    extraction = ctx["extraction"]
    emails = extraction.get("emails") or []
    phones = extraction.get("phones") or []
    if len(emails) >= 2 or len(phones) >= 2:
        return f"{len(emails)} e-mail(s) and {len(phones)} phone number(s) in public text"
    return None


def _c_footprint(ctx: dict[str, Any]) -> str | None:
    found = [
        item for item in ctx["footprint"]
        if str(item.get("status", "")).upper() in {"FOUND", "LIKELY"}
    ]
    if len(found) >= 3:
        platforms = ", ".join(str(i.get("platform", "")) for i in found)
        return f"same username present on {len(found)} platforms: {platforms}"
    return None


# (id, name, category, severity, description, test)
_COMPUTED_RULES: tuple[
    tuple[str, str, str, str, str, Callable[[dict[str, Any]], str | None]],
    ...] = (
    ("metric.follow-ratio-extreme", "Extreme follow ratio", "audience",
     "high", "Following far exceeds followers (or zero-follower mass follow)",
     _c_follow_ratio_extreme),
    ("metric.follow-ratio-high", "Elevated follow ratio", "audience",
     "medium", "Following is at least as large as the follower count",
     _c_follow_ratio_high),
    ("metric.engagement-very-low", "Near-zero engagement", "engagement",
     "high", "Large audience but negligible interaction - fake-follower hint",
     _c_engagement_very_low),
    ("metric.engagement-pod", "Abnormal engagement", "engagement",
     "medium", "Engagement far above plausible organic levels",
     _c_engagement_pod),
    ("metric.zero-likes", "Zero-like account", "engagement",
     "high", "Established follower count with no likes at all",
     _c_zero_likes),
    ("metric.like-spike", "Like-count spike", "engagement",
     "medium", "Single post vastly outperforms the account median",
     _c_like_spike),
    ("metric.comment-heavy", "Comment-heavy ratio", "engagement",
     "low", "Comment share of likes suggests coordinated pods",
     _c_comment_heavy),
    ("metric.burst-cadence", "Burst cadence", "cadence",
     "medium", "Multiple posts per day sustained across the sample",
     _c_burst_cadence),
    ("metric.machinelike-regular", "Machinelike posting regularity", "cadence",
     "medium", "Near-constant intervals suggest scheduled automation",
     _c_machinelike_regular),
    ("metric.night-posting", "Night-shift posting", "cadence",
     "info", "Majority of posts fall in the UTC night window",
     _c_night_posting),
    ("metric.dormant", "Dormant high-follower account", "cadence",
     "low", "Large audience with no recent activity",
     _c_dormant),
    ("metric.no-posts", "Zero posts", "cadence",
     "medium", "Profile reports no public posts",
     _c_no_posts),
    ("bio.empty", "Empty biography", "bio",
     "low", "No bio despite substantial posting history",
     _c_bio_empty),
    ("bio.caps-dominant", "SHOUTING bio", "bio",
     "low", "Bio is mostly uppercase letters",
     _c_bio_caps),
    ("bio.emoji-dense", "Emoji-dense bio", "bio",
     "low", "Bio is mostly emoji (scam-funnel style)",
     _c_bio_emoji),
    ("bio.link-only", "Link-only bio", "bio",
     "info", "Bio is essentially just a link",
     _c_bio_link_only),
    ("bio.keyword-stuff", "Risky-keyword packing", "bio",
     "medium", "Bio packs many fraud-adjacent keywords",
     _c_bio_keyword_stuff),
    ("pii.high-exposure", "High-sensitivity PII exposure", "privacy",
     "medium", "Multiple high-sensitivity personal facts published",
     _c_pii_high),
    ("pii.birth-public", "Birth information public", "privacy",
     "low", "Age/birthday derivable from public text",
     _c_pii_birth),
    ("exif.gps-geotag", "GPS geotags on posts", "exif",
     "medium", "Image EXIF carries coordinates (home/location risk)",
     _c_exif_gps),
    ("link.insecure-http", "Plain-http bio link", "links",
     "low", "Link without TLS",
     _c_link_insecure),
    ("link.danger-host", "IP-literal / punycode link", "links",
     "critical", "Host is an IP literal or homoglyph domain",
     _c_link_danger_host),
    ("link.suspicious-tld", "Suspicious-TLD link", "links",
     "high", "Link on a TLD commonly used for abuse",
     _c_link_suspicious_tld),
    ("link.shortener", "Hidden via URL shortener", "links",
     "low", "Shortened link hides the real destination",
     _c_link_shortener),
    ("link.dead-links", "Dead bio links", "links",
     "info", "Multiple bio links fail to resolve",
     _c_link_dead),
    ("spam.hashtag-bomb", "Engagement-bait hashtags", "spam",
     "medium", "Three or more bait hashtags in use",
     _c_spam_hashtags),
    ("spam.hashtag-stuffing", "Hashtag stuffing", "spam",
     "low", "Average of 10+ hashtags per caption",
     _c_hashtag_heavy),
    ("imp.official-unverified", "Official claim without verification",
     "impersonation",
     "high", "Profile claims official status but is not verified",
     _c_official_unverified),
    ("extraction.crypto-wallet", "Crypto wallet in public text", "exposure",
     "medium", "Wallet addresses published (scam or genuine - verify)",
     _c_crypto_wallet),
    ("extraction.multi-contact", "Multiple contact details", "exposure",
     "low", "Several e-mails/phones harvested from public text",
     _c_contact_exposure),
    ("footprint.cross-platform", "Username spread across platforms", "footprint",
     "info", "Same username found on 3+ platforms (context, not guilt)",
     _c_footprint),
)


# ==========================================================================
# 3. Engine
# ==========================================================================
@dataclass(frozen=True)
class TextRule:
    """One compiled text-detection rule."""

    id: str
    name: str
    category: str
    severity: str
    description: str
    pattern: re.Pattern[str]


@dataclass
class IndicatorHit:
    """A matched indicator with its evidence."""

    id: str
    name: str
    category: str
    severity: str
    description: str
    weight: int
    match_count: int = 0
    evidence: list[dict[str, str]] = field(default_factory=list)
    pack: str = "curated"

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "severity": self.severity,
            "description": self.description,
            "weight": self.weight,
            "match_count": self.match_count,
            "evidence": self.evidence,
            "pack": self.pack,
        }


def _compile_text_rules() -> list[TextRule]:
    rules: list[TextRule] = []
    for rid, name, category, severity, description, raw in _TEXT_RULES:
        rules.append(TextRule(
            id=rid,
            name=name,
            category=category,
            severity=severity,
            description=description,
            pattern=re.compile(raw, re.IGNORECASE),
        ))
    return rules


class IndicatorEngine:
    """Evaluates every rule against one scanned profile."""

    def __init__(self) -> None:
        self.text_rules: list[TextRule] = _compile_text_rules()
        self.computed_rules = _COMPUTED_RULES
        # Data rules are expanded from the seed packs (cached module-wide).
        self.data_rules: list[DataRule] = get_data_rules()
        self.inventory_packs: dict[str, int] = {
            "curated": len(self.text_rules),
            "computed": len(self.computed_rules),
            **_seed_pack_counts(self.data_rules),
        }

    # ------------------------------------------------------------------
    @property
    def rule_count(self) -> int:
        return (
            len(self.text_rules)
            + len(self.computed_rules)
            + len(self.data_rules)
        )

    # ------------------------------------------------------------------
    def evaluate(
        self,
        parsed: dict[str, Any],
        deep: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run all rules; return the JSON-ready indicator report."""
        deep = deep or {}
        ctx = {
            "parsed": parsed,
            "deep": deep,
            "metrics": deep.get("metrics") or {},
            "extraction": deep.get("extraction") or {},
            "pii": deep.get("personal_info") or {},
            "persona": deep.get("persona") or {},
            "link_scan": deep.get("link_scan") or [],
            "exif": deep.get("exif") or [],
            "footprint": deep.get("footprint") or [],
            "posts": parsed.get("recent_captions") or [],
        }

        raw_texts: list[tuple[str, str]] = [
            ("bio", parsed.get("biography") or "")
        ]
        raw_texts.extend(
            (f"caption#{index + 1}", post.get("caption") or "")
            for index, post in enumerate(ctx["posts"])
        )
        # (source, text, lower-cased text) - the lower form powers the
        # two-stage anchor fast path used by the 50k+ data rules.
        texts: list[tuple[str, str, str]] = [
            (src, txt, txt.lower())
            for src, txt in raw_texts
            if txt.strip()
        ]

        hits: list[IndicatorHit] = []

        # -- curated text rules ------------------------------------------
        for rule in self.text_rules:
            count = 0
            evidence: list[dict[str, str]] = []
            for source, text, _low in texts:
                for match in rule.pattern.finditer(text):
                    count += 1
                    if len(evidence) < 3:
                        evidence.append({
                            "source": source,
                            "snippet": _snippet(
                                text, match.start(), match.end()
                            ),
                        })
                    else:
                        break
                if len(evidence) >= 3 and count >= 3:
                    break
            if count:
                hits.append(IndicatorHit(
                    id=rule.id,
                    name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    description=rule.description,
                    weight=SEVERITY_WEIGHTS[rule.severity],
                    match_count=count,
                    evidence=evidence,
                    pack="curated",
                ))

        # -- computed rules ----------------------------------------------
        for rid, name, category, severity, description, test in \
                self.computed_rules:
            try:
                result = test(ctx)
            except Exception:  # defensive: one bad check must not kill all
                log.warning("Computed indicator %s failed", rid, exc_info=True)
                continue
            if result:
                hits.append(IndicatorHit(
                    id=rid,
                    name=name,
                    category=category,
                    severity=severity,
                    description=description,
                    weight=SEVERITY_WEIGHTS[severity],
                    match_count=1,
                    evidence=[{"source": "computed", "snippet": str(result)}],
                    pack="computed",
                ))

        # -- seed-pack data rules (two-stage: anchor literal, then pattern)
        for rule in self.data_rules:
            count = 0
            evidence: list[dict[str, str]] = []
            for source, text, low in texts:
                if rule.anchor not in low:
                    continue
                if rule.pattern is None:
                    # Anchor-only match: locate occurrences case-insensitively.
                    start = 0
                    anchor_len = max(len(rule.anchor), 1)
                    while count < 99:
                        idx = low.find(rule.anchor, start)
                        if idx < 0:
                            break
                        count += 1
                        if len(evidence) < 3:
                            end = min(idx + anchor_len, len(text))
                            evidence.append({
                                "source": source,
                                "snippet": _snippet(text, idx, end),
                            })
                        start = idx + anchor_len
                else:
                    for match in rule.pattern.finditer(text):
                        count += 1
                        if len(evidence) < 3:
                            evidence.append({
                                "source": source,
                                "snippet": _snippet(
                                    text, match.start(), match.end()
                                ),
                            })
                        else:
                            break
                if count >= 3 and len(evidence) >= 3:
                    break
            if count:
                hits.append(IndicatorHit(
                    id=rule.id,
                    name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    description=rule.description,
                    weight=SEVERITY_WEIGHTS[rule.severity],
                    match_count=count,
                    evidence=evidence,
                    pack=rule.pack,
                ))

        # -- score & band --------------------------------------------------
        score = min(
            SCORE_CAP,
            sum(hit.weight for hit in hits),
        )
        band = "CLEAR"
        for threshold, name in _BANDS:
            if score >= threshold:
                band = name
                break
        if hits:
            worst = max(
                hits, key=lambda h: SEVERITY_WEIGHTS[h.severity]
            ).severity
            floor = _SEVERITY_FLOOR.get(worst)
            if floor and _BAND_ORDER.index(floor) > _BAND_ORDER.index(band):
                band = floor

        category_counts: dict[str, int] = {}
        for hit in hits:
            category_counts[hit.category] = (
                category_counts.get(hit.category, 0) + 1
            )
        hits.sort(key=lambda h: (-h.weight, h.id))

        report = {
            "score": score,
            "band": band,
            "verdict": _VERDICTS[band],
            "rules_evaluated": self.rule_count,
            "hit_count": len(hits),
            "hits": [h.as_dict() for h in hits],
            "category_counts": dict(
                sorted(category_counts.items(), key=lambda kv: -kv[1])
            ),
            "pack_counts": dict(self.inventory_packs),
            "texts_scanned": len(texts),
            "note": _NOTE,
        }
        log.info(
            "Indicators: %d/%d rules matched, score=%d band=%s.",
            len(hits), self.rule_count, score, band,
        )
        return report

    # ------------------------------------------------------------------
    def catalog_rows(self) -> list[tuple[str, str, str, str, str]]:
        """Flat (id, severity, category, pack, name) rows for auditing."""
        rows: list[tuple[str, str, str, str, str]] = [
            (rule.id, rule.severity, rule.category, "curated", rule.name)
            for rule in self.text_rules
        ]
        rows.extend(
            (rid, severity, category, "computed", name)
            for rid, name, category, severity, _desc, _test
            in self.computed_rules
        )
        rows.extend(
            (rule.id, rule.severity, rule.category, rule.pack, rule.name)
            for rule in self.data_rules
        )
        return rows


RULE_COUNT = (
    len(_TEXT_RULES) + len(_COMPUTED_RULES) + len(get_data_rules())
)
