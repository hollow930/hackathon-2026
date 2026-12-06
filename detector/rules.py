"""Rule-based scam signals and scoring.

Each rule adds a weight to the message score (capped at 100). The level is
taken from the score (see detector.level_for): danger >= 60, watch 30-59,
safe < 30. One reason per reason type, with the exact matched text as
evidence and a one-sentence plain-English explanation.

Weights are tuned so a single everyday word ("Pos Laju", "transfer") stays
safe, while combinations typical of scams (authority + urgency + money,
fake link + anything) reach watch or danger.
"""
import re
from urllib.parse import urlsplit

# ---------------------------------------------------------------- weights
WEIGHTS = {
    "apk": 80,              # always danger on its own
    "link_lookalike": 50,
    "link_risky_tld": 30,
    "link_shortener": 30,
    "money_request": 25,
    "urgency": 20,
    "impersonation": 20,
}
EXTRA_URGENCY = 10          # bonus when two or more different urgency phrases appear
EXTRA_MONEY = 10            # bonus when two or more different money / credential words appear
INVESTMENT_PROMISE = 25     # bonus for "guaranteed returns" / "no risk" style promises
CREDENTIAL_ASK = 15         # bonus for asking for OTP / TAC / PIN / passwords
APK_MIN_SCORE = 80

# ---------------------------------------------------------------- word lists
URGENCY_TERMS = [
    # English
    r"urgent(?:ly)?", r"immediately", r"right now", r"act now", r"asap",
    r"within 24 hours", r"within \d+ (?:hours|minutes)", r"last chance", r"final (?:notice|warning|reminder)",
    r"today only", r"expires? today", r"account (?:will be |has been |is )?(?:suspended|frozen|blocked|locked|terminated)",
    r"legal action", r"arrest warrant", r"don'?t tell anyone", r"keep (?:this|it) (?:a )?secret",
    # Bahasa Melayu
    r"segera", r"sekarang juga", r"dengan segera", r"akaun (?:anda )?(?:telah |akan )?(?:dibekukan|digantung|disekat|ditutup)",
    r"dalam masa 24 jam", r"tindakan undang-undang", r"waran tangkap", r"peluang terakhir", r"notis terakhir",
    r"jangan beritahu sesiapa", r"rahsiakan", r"不要告诉任何人", r"保密",
    # Chinese
    r"紧急", r"马上", r"立即", r"立刻", r"冻结", r"最后通知", r"24小时内", r"逮捕令",
]

IMPERSONATION_TERMS = [
    r"PDRM", r"polis", r"police", r"LHDN", r"Lembaga Hasil", r"Bank Negara", r"BNM",
    r"Pos ?Laju", r"Maybank", r"CIMB", r"mahkamah", r"(?<!food )court", r"Macau", r"JPJ",
    r"警察", r"法庭", r"国家银行", r"马来西亚国家银行", r"税务局",
]

MONEY_TERMS = [
    r"transfer", r"bank[- ]?in", r"pindahkan", r"pindah (?:wang|duit)", r"deposit",
    r"safe account", r"akaun selamat", r"安全账户",
    r"TAC", r"OTP", r"(?-i:PIN)", r"PIN (?:number|code)", r"nombor PIN", r"password", r"kata laluan",
    r"guaranteed\b[^.!?\n]{0,25}?\b(?:returns?|profits?)", r"pulangan (?:dijamin|terjamin)", r"untung (?:\d+%|besar|lumayan)",
    r"转账", r"汇款", r"验证码", r"密码", r"保证回报", r"存款",
]


def _compile(terms):
    return re.compile(r"(?<![\w])(?:" + "|".join(terms) + r")(?![\w])", re.IGNORECASE)


# \w boundaries don't apply between CJK characters, so match Chinese terms anywhere.
def _compile_mixed(terms):
    latin = [t for t in terms if not re.search(r"[一-鿿]", t)]
    cjk = [t for t in terms if re.search(r"[一-鿿]", t)]
    parts = []
    if latin:
        parts.append(r"(?<![\w])(?:" + "|".join(latin) + r")(?![\w])")
    if cjk:
        parts.append("(?:" + "|".join(cjk) + ")")
    return re.compile("|".join(parts), re.IGNORECASE)


URGENCY_RE = _compile_mixed(URGENCY_TERMS)
IMPERSONATION_RE = _compile_mixed(IMPERSONATION_TERMS)
MONEY_RE = _compile_mixed(MONEY_TERMS)
CREDENTIAL_RE = _compile_mixed([
    r"TAC", r"OTP", r"(?-i:PIN)", r"PIN (?:number|code)", r"nombor PIN", r"password", r"kata laluan",
    r"验证码", r"密码",
])
INVESTMENT_RE = _compile_mixed([
    r"guaranteed\b[^.!?\n]{0,25}?\b(?:returns?|profits?)", r"no risk", r"risk[- ]free", r"tanpa risiko", r"零风险", r"pulangan (?:dijamin|terjamin)", r"untung (?:\d+%|besar|lumayan)",
    r"保证回报", r"稳赚",
])

# ---------------------------------------------------------------- links
OFFICIAL_DOMAINS = [
    "pos.com.my", "hasil.gov.my", "rmp.gov.my", "bnm.gov.my", "maybank2u.com.my",
    "cimbclicks.com.my", "jpj.gov.my", "shopee.com.my", "lazada.com.my",
]
# Other genuine domains of the same organisations, so they aren't called fakes.
ALSO_GENUINE = [
    "maybank.com.my", "maybank.com", "cimb.com.my", "cimb.com", "semakmule.rmp.gov.my",
]

# Brand words that, inside some other domain, suggest a fake.
# Short words must be a whole part of the domain (pos-my.top); long ones may appear anywhere.
BRANDS_WHOLE = ["pos", "rmp", "bnm", "jpj", "cimb", "lhdn", "pdrm"]
BRANDS_ANYWHERE = ["poslaju", "maybank", "maybank2u", "cimbclicks", "hasil", "shopee",
                   "lazada", "banknegara", "pdrm", "lhdn"]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "s.id",
    "shorturl.at", "tiny.cc", "ow.ly", "t.ly", "buff.ly", "rebrand.ly", "shorturl.asia",
    "v.gd", "bitly.com", "tinyurl.my",
}
RISKY_TLDS = {"top", "xyz", "click", "icu", "shop", "live"}

_TLDS = ("com|my|net|org|info|io|co|ly|gl|gd|id|at|cc|me|link|site|online|top|xyz|"
         "click|icu|shop|live|app|asia|biz|vip|club|store|tk|ml|ga|cf|gq|sg|cn")
LINK_RE = re.compile(
    r"(?:https?://[^\s<>\"']+)"                                      # full URLs
    r"|(?:www\.[^\s<>\"']+)"                                         # www.
    rf"|(?:(?<![\w@.])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:{_TLDS})(?:/[^\s<>\"']*)?(?![\w.]))",  # bare domains
    re.IGNORECASE,
)
IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
APK_RE = re.compile(r"[^\s<>\"']+\.apk(?![\w])", re.IGNORECASE)

# ---------------------------------------------------------------- extraction
PHONE_RE = re.compile(
    r"(?<![\d+])(?:"
    r"(?:\+?60[- ]?|0)1\d[- ]?\d{3,4}[- ]?\d{4}"         # mobile: 012-345 6789, +6012-3456789
    r"|\+60[- ]?\d{1,2}[- ]?\d{3,4}[- ]?\d{4}"           # +60 landline
    r")(?!\d)"
)
# 10-16 digits, optionally grouped by spaces or dashes. Must stand alone: digits
# glued to letters, dashes, slashes or dots (parcel numbers like MY2026-000451,
# case refs like BA/2026/000123, amounts like 1.234567890) are not accounts.
ACCOUNT_RE = re.compile(r"(?<![\w+\-/.])\d(?:[ -]?\d){9,15}(?![\w\-/]|\.\d)")
MYKAD_RE = re.compile(r"^\d{6}-\d{2}-\d{4}$")  # IC number, not a bank account


def find_links(text: str) -> list[str]:
    links = []
    for m in LINK_RE.finditer(text):
        link = m.group(0).rstrip(".,;:!?)]}'\"")
        if link and link not in links:
            links.append(link)
    return links


def host_of(link: str) -> str:
    url = link if re.match(r"^https?://", link, re.I) else "http://" + link
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        host = ""
    host = host.lower().strip(".")
    return host[4:] if host.startswith("www.") else host


def _is_under(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def is_genuine(host: str) -> bool:
    return any(_is_under(host, d) for d in OFFICIAL_DOMAINS + ALSO_GENUINE)


_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a")]


def _normalise(word: str) -> str:
    for fake, real in _HOMOGLYPHS:
        word = word.replace(fake, real)
    return word


def _edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike_brand(host: str) -> str | None:
    """Return the brand a non-official host is pretending to be, if any."""
    if not host or is_genuine(host):
        return None
    parts = [p for p in re.split(r"[.\-]", host) if p]
    for brand in BRANDS_WHOLE:
        if brand in parts:
            return brand
    flat = host.replace("-", "").replace(".", "")
    for brand in BRANDS_ANYWHERE:
        if brand in flat or brand in _normalise(flat):
            return brand
    # near-misspellings: maybenk, rnaybank, shoppee, lazadda ...
    for part in parts:
        norm = _normalise(part)
        for brand in BRANDS_ANYWHERE:
            if len(brand) < 5:
                continue
            allowed = 1 if len(brand) < 8 else 2
            if 0 < _edit_distance(norm, brand) <= allowed:
                return brand
    return None


BRAND_NAMES = {
    "pos": "Pos Malaysia", "poslaju": "Pos Laju", "rmp": "the police (PDRM)", "pdrm": "the police (PDRM)",
    "bnm": "Bank Negara", "banknegara": "Bank Negara", "jpj": "JPJ", "hasil": "LHDN (tax office)",
    "lhdn": "LHDN (tax office)", "maybank": "Maybank", "maybank2u": "Maybank", "cimb": "CIMB",
    "cimbclicks": "CIMB", "shopee": "Shopee", "lazada": "Lazada",
}


def extract(text: str) -> dict:
    phones, phone_spans = [], []
    for m in PHONE_RE.finditer(text):
        phone_spans.append(m.span())
        if m.group(0) not in phones:
            phones.append(m.group(0))
    accounts = []
    for m in ACCOUNT_RE.finditer(text):
        s, e = m.span()
        if any(s < pe and ps < e for ps, pe in phone_spans):
            continue  # it's a phone number
        if MYKAD_RE.match(m.group(0)):
            continue  # it's an IC number
        if m.group(0) not in accounts:
            accounts.append(m.group(0))
    return {"phones": phones, "accounts": accounts, "links": find_links(text)}


# ---------------------------------------------------------------- scoring
def _reason(type_: str, evidence: str, explanation: str) -> dict:
    return {"type": type_, "evidence": evidence, "explanation": explanation}


def score_message(message: dict) -> dict:
    """Score one parsed message. Returns {score, reasons, extracted}."""
    text = message.get("text", "")
    extracted = extract(text)
    found: dict[str, dict] = {}

    def add(type_, evidence, explanation):
        found.setdefault(type_, _reason(type_, evidence, explanation))

    # .apk files and links: always danger
    attachment = message.get("attachment")
    apk = attachment if attachment and attachment.lower().endswith(".apk") else None
    if not apk:
        m = APK_RE.search(text)
        apk = m.group(0) if m else None
    if apk:
        add("apk", apk,
            "This asks you to install an app file from outside the Play Store, which scammers use to take over phones and bank accounts.")

    for link in extracted["links"]:
        host = host_of(link)
        if not host:
            continue
        if "xn--" in host:
            add("link_lookalike", link,
                "This link uses special look-alike letters to disguise the real website address.")
            continue
        brand = lookalike_brand(host)
        if brand:
            add("link_lookalike", link,
                f"This link pretends to be {BRAND_NAMES.get(brand, brand)}, but it is not their real website.")
        if host in SHORTENERS:
            add("link_shortener", link,
                "This is a shortened link, so you can't see which website it really opens.")
        if IP_HOST_RE.match(host):
            add("link_risky_tld", link,
                "This link goes to a bare number address instead of a real website name, which genuine companies don't do.")
        elif host.rsplit(".", 1)[-1] in RISKY_TLDS:
            add("link_risky_tld", link,
                f"This link ends in \".{host.rsplit('.', 1)[-1]}\", a cheap web address often used for scam sites.")

    urgency = [m.group(0) for m in URGENCY_RE.finditer(text)]
    if urgency:
        add("urgency", urgency[0],
            "It tries to rush you into acting quickly, a common pressure trick used by scammers.")

    m = IMPERSONATION_RE.search(text)
    if m:
        add("impersonation", m.group(0),
            f"It mentions \"{m.group(0)}\"; scammers often pretend to be official bodies, banks or couriers to seem trustworthy.")

    money = [m.group(0) for m in MONEY_RE.finditer(text)]
    if money:
        add("money_request", money[0],
            "It asks for money or secret banking details; real banks and government offices never ask for these over chat.")

    score = sum(WEIGHTS[t] for t in found)
    if len({u.lower() for u in urgency}) >= 2:
        score += EXTRA_URGENCY
    if len({w.lower() for w in money}) >= 2:
        score += EXTRA_MONEY
    if CREDENTIAL_RE.search(text):
        score += CREDENTIAL_ASK
    if INVESTMENT_RE.search(text):
        score += INVESTMENT_PROMISE
    if "apk" in found:
        score = max(score, APK_MIN_SCORE)
    score = min(score, 100)

    reasons = sorted(found.values(), key=lambda r: -WEIGHTS[r["type"]])
    return {"score": score, "reasons": reasons, "extracted": extracted}
