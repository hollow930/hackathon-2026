"""Build short, polite replies (EN / BM / 中文) for a flagged message.

Reply text comes from detector/reply_templates.json (owned by the extras
branch): keys are reason types plus "generic", each value {"en", "ms", "zh"}.

Two template styles are supported:
- Full replies (the extras branch's style): each reason type holds a complete
  reply, and "generic" has no "{reasons}" placeholder. The reply for the
  strongest reason is used as-is; "generic" covers any type without one.
- Phrases: "generic" contains "{reasons}" and each reason type is a short
  phrase; the two strongest phrases are joined into the generic text.

If the file is missing or broken, the built-in defaults below (phrase style)
are used.
"""
import json
from functools import lru_cache
from pathlib import Path

TEMPLATES_FILE = Path(__file__).resolve().parent / "reply_templates.json"
LANGS = ("en", "ms", "zh")

DEFAULTS = {
    "generic": {
        "en": "Thanks for sharing! Just a gentle note: this message looks like a scam because {reasons}. "
              "Please don't click, pay or share any details. You can check numbers at semakmule.rmp.gov.my, "
              "and if anyone has already paid, call NSRC 997 and the bank right away.",
        "ms": "Terima kasih kongsi! Cuma nak ingatkan: mesej ini nampak seperti penipuan kerana {reasons}. "
              "Jangan klik, bayar atau beri apa-apa maklumat ya. Boleh semak nombor di semakmule.rmp.gov.my, "
              "dan jika sudah terbayar, segera hubungi NSRC 997 dan pihak bank.",
        "zh": "谢谢分享！温馨提醒：这条信息看起来像诈骗，因为{reasons}。"
              "请不要点击、付款或提供任何资料。可以到 semakmule.rmp.gov.my 查询号码；"
              "如果已经付款，请立刻拨打 NSRC 997 并联络银行。",
    },
    "link_lookalike": {"en": "the link is not the real official website",
                       "ms": "pautan itu bukan laman web rasmi yang sebenar",
                       "zh": "链接不是真正的官方网站"},
    "link_shortener": {"en": "it uses a shortened link that hides where it goes",
                       "ms": "ia guna pautan pendek yang menyembunyikan destinasinya",
                       "zh": "它使用了隐藏真实网址的短链接"},
    "link_risky_tld": {"en": "the link uses a suspicious web address",
                       "ms": "pautan itu guna alamat web yang mencurigakan",
                       "zh": "链接的网址很可疑"},
    "apk": {"en": "it asks you to install an app file (.apk), which can take over your phone",
            "ms": "ia minta pasang fail aplikasi (.apk) yang boleh mengawal telefon anda",
            "zh": "它要求安装 .apk 应用文件，可能会控制你的手机"},
    "urgency": {"en": "it rushes you to act quickly",
                "ms": "ia mendesak supaya bertindak cepat",
                "zh": "它催促你马上行动"},
    "impersonation": {"en": "it pretends to be an official body, bank or courier",
                      "ms": "ia menyamar sebagai pihak berkuasa, bank atau kurier",
                      "zh": "它冒充官方机构、银行或快递公司"},
    "money_request": {"en": "it asks for money or banking details like OTP or PIN",
                      "ms": "ia minta wang atau maklumat bank seperti OTP atau PIN",
                      "zh": "它要求转账或提供 OTP、PIN 等银行资料"},
    "investment": {"en": "it promises guaranteed profits, which real investments never do",
                   "ms": "ia menjanjikan keuntungan terjamin, yang pelaburan sebenar tidak pernah janji",
                   "zh": "它保证高回报，真正的投资不会这样保证"},
    "prize_offer": {"en": "it offers a prize or deal that is too good to be true",
                    "ms": "ia menawarkan hadiah atau tawaran yang terlalu bagus untuk jadi kenyataan",
                    "zh": "它提供好得难以置信的奖品或优惠"},
    "job_offer": {"en": "it offers easy money for little work",
                  "ms": "ia menawarkan duit mudah untuk kerja yang sedikit",
                  "zh": "它声称轻松工作就能赚大钱"},
    "account_alert": {"en": "it sends a scary account or delivery alert to make you act",
                      "ms": "ia hantar amaran akaun atau penghantaran yang menakutkan supaya anda bertindak",
                      "zh": "它发出吓人的账户或快递警告，逼你行动"},
    "threat": {"en": "it threatens you to get money",
               "ms": "ia mengugut anda untuk dapatkan wang",
               "zh": "它威胁你要钱"},
    "linked_messages": {"en": "it is part of a scam spread over several messages, like a \"new number\" followed by a money request",
                        "ms": "ia sebahagian daripada penipuan dalam beberapa mesej, seperti \"nombor baru\" diikuti permintaan wang",
                        "zh": "它是分几条信息进行的骗局的一部分，例如先说“换了新号码”再要钱"},
    "sounds_like_scam": {"en": "it is worded like many scam messages",
                         "ms": "ayatnya sama seperti banyak mesej penipuan",
                         "zh": "它的写法很像许多诈骗信息"},
    "link_unknown": {"en": "it links to an unknown website",
                     "ms": "ia ada pautan ke laman web yang tidak dikenali",
                     "zh": "它包含来历不明的网站链接"},
}

JOINERS = {"en": (", ", " and "), "ms": (", ", " dan "), "zh": ("、", "和")}
MAX_REASONS = 2  # keep replies short: name the two strongest reasons


@lru_cache(maxsize=1)
def load_templates() -> dict:
    templates = {k: dict(v) for k, v in DEFAULTS.items()}
    try:
        data = json.loads(TEMPLATES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return templates
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(value, dict):
                for lang in LANGS:
                    if isinstance(value.get(lang), str) and value[lang].strip():
                        templates.setdefault(key, {})[lang] = value[lang].strip()
    return templates


def _join(parts: list[str], lang: str) -> str:
    sep, last = JOINERS[lang]
    if len(parts) <= 1:
        return "".join(parts)
    return sep.join(parts[:-1]) + last + parts[-1]


def build_replies(reasons: list[dict]) -> dict:
    """Return {"en", "ms", "zh"}; empty strings when there is nothing to warn about."""
    if not reasons:
        return {lang: "" for lang in LANGS}
    templates = load_templates()
    types = []
    for r in reasons:  # reasons arrive strongest first
        t = r["type"]
        # one link reason is enough; naming two link problems sounds repetitive
        if t in types or (t.startswith("link_") and any(x.startswith("link_") for x in types)):
            continue
        types.append(t)
    if len(types) > 1 and "linked_messages" in types:
        types.remove("linked_messages")  # the scam's own type gives the better reply
    types = types[:MAX_REASONS]
    replies = {}
    for lang in LANGS:
        generic = templates["generic"].get(lang) or DEFAULTS["generic"][lang]
        if "{reasons}" not in generic:  # full-reply templates
            own = templates.get(types[0], {}).get(lang)
            # a built-in short phrase is not a full reply; use the generic one instead
            if not own or own == DEFAULTS.get(types[0], {}).get(lang):
                own = generic
            replies[lang] = own
            continue
        phrases = [templates.get(t, {}).get(lang) or DEFAULTS.get(t, {}).get(lang, "") for t in types]
        phrases = [p.rstrip("。.!") for p in phrases if p]
        replies[lang] = generic.replace("{reasons}", _join(phrases, lang))
    return replies
