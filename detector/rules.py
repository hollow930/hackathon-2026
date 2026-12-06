"""Rule-based scam signals and scoring.

Each signal belongs to a reason type and has a weight. A message's score is
the sum of the strongest weight found for each reason type, plus a few
bonuses, capped at 100. The score doubles as the "probability" shown to
users (see detector.risk_for), and sets the level (detector.level_for):
danger >= 60, watch 30-59, safe < 30.

One reason per reason type, with the exact matched text as evidence and a
one-sentence plain-English explanation.

Tuning goals:
- a single everyday word ("Pos Laju", "bank in", "scholarship") stays safe;
- each classic scam shape (fake alert + link, family "new number" + money,
  job/prize/investment bait + fee) reaches at least yellow, and two or more
  signals together reach orange or red.
"""
import re
from urllib.parse import urlsplit

# ---------------------------------------------------------------- weights
WEIGHTS = {
    "apk": 80,              # always danger on its own
    "investment": 50,
    "link_lookalike": 50,
    "threat": 40,
    "job_offer": 35,
    "impersonation": 35,    # family "new number" style; official names score less (below)
    "account_alert": 30,
    "prize_offer": 30,
    "money_request": 30,
    "link_risky_tld": 30,
    "link_shortener": 30,
    "urgency": 20,
    "link_unknown": 15,
}
OFFICIAL_NAME_WEIGHT = 20   # "PDRM", "Maybank", "Pos Laju" ... on their own
BAIT_DOMAIN_WEIGHT = 40     # link names like bank-verify.example, rewards.example
MONEY_WORD_WEIGHT = 25      # "transfer", "deposit" ... without an amount being asked for
EXTRA_REPEAT = 10           # a reason type matched by two or more different phrases
CREDENTIAL_ASK = 15         # asks for OTP / TAC / PIN / passwords / banking details
ALERT_WITH_LINK = 10        # "verify your account" + a link or phone number to do it at
APK_MIN_SCORE = 80
# The local model (detector/model.py): only when it is fairly sure, and never to red on its own.
MODEL_THRESHOLD = 0.7       # probability above which the wording "reads like a scam"
MODEL_ONLY_MIN = 30         # rules found little: lift to yellow, 30-45 depending on how sure
MODEL_ONLY_MAX = 45
MODEL_AGREES = 10           # rules already flagged it: a small extra nudge
WARNING_MAX_SCORE = 20     # a message warning OTHERS about a scam stays "safe"

LINK_TYPES = ("link_lookalike", "link_risky_tld", "link_shortener", "link_unknown")


# ---------------------------------------------------------------- helpers
def _compile_mixed(terms):
    """Latin terms need word boundaries; Chinese terms can't have them."""
    cjk_re = re.compile("[一-鿿]")
    latin = [t for t in terms if not cjk_re.search(t)]
    cjk = [t for t in terms if cjk_re.search(t)]
    parts = []
    if latin:
        parts.append(r"(?<![\w])(?:" + "|".join(latin) + r")(?![\w])")
    if cjk:
        parts.append("(?:" + "|".join(cjk) + ")")
    return re.compile("|".join(parts), re.IGNORECASE)


# ---------------------------------------------------------------- text clean-up
# Scammers dodge keyword filters with "S E G E R A" or "d1bekukan". Phrase lists
# are matched against a cleaned copy of the text; links and numbers use the original.
_SPACED_RE = re.compile(r"(?<![\w.])(?:[A-Za-z][ .]){3,}[A-Za-z](?![\w])")
_LEET_RE = re.compile(r"(?<=[A-Za-z])(?<!RM)(?<!rm)(?<!Rm)[01345@$](?=[A-Za-z])")
_LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s"}


def clean_text(text: str) -> str:
    """Join letters spaced out to dodge filters and undo digit-for-letter swaps inside words."""
    text = _SPACED_RE.sub(lambda m: re.sub(r"[ .]", "", m.group(0)), text)
    return _LEET_RE.sub(lambda m: _LEET[m.group(0)], text)


_AMOUNT = r"(?:RM|\$|USD)\s?\d[\d,]*(?:\.\d+)?|\d[\d,]*(?:\.\d+)?\s?(?:RM|ringgit|dollars?)"

# ---------------------------------------------------------------- word lists
URGENCY_RE = _compile_mixed([
    # English
    r"urgent(?:ly)?", r"immediately", r"right now", r"act now", r"act fast", r"asap", r"hurry",
    r"within 24 hours", r"within \d+ (?:hours|minutes)", r"last chance", r"final (?:notice|warning|reminder)",
    r"today only", r"expires? today", r"limited (?:slots?|seats?|time|offer|places?)", r"slots? (?:are )?limited",
    r"before it'?s too late", r"emergency", r"in (?:a bit of |big |serious )?trouble", r"(?:extreme|real|great) danger",
    r"legal action", r"arrest warrant", r"(?:don'?t|do not) (?:tell|share (?:this |it )?with) (?:anyone|anybody)", r"confidential (?:case|matter)", r"keep (?:this|it) (?:a )?secret",
    # emergency stories used to rush family into paying
    r"(?:stuck|stranded) (?:at|in) (?:the )?(?:hospital|immigration|police station|overseas)",
    r"(?:in|at) (?:the )?(?:hospital|ICU)\b[^.!?\n]{0,40}?\b(?:card|wallet|money|pay|bank)",
    r"my (?:card|atm|bank card) (?:can'?t|cannot|doesn'?t|does not|is not|isn'?t) (?:work|working)",
    r"(?:will )?explain later", r"(?:to|into) my friend'?s? (?:account|number)",
    r"(?:sent|send) (?:it |the code |a code )?(?:to you )?by mistake", r"wrongly sent",
    # Bahasa Melayu
    r"tersalah hantar", r"terkandas", r"nanti (?:saya |aku )?(?:cerita|terang)",
    r"segera", r"sekarang juga", r"dengan segera", r"dalam masa 24 jam", r"tindakan undang-undang",
    r"waran tangkap", r"peluang terakhir", r"notis terakhir", r"kecemasan", r"dalam bahaya", r"tempat terhad",
    r"jangan beritahu sesiapa", r"rahsiakan",
    # Chinese
    r"紧急", r"马上", r"立即", r"立刻", r"最后通知", r"24小时内", r"逮捕令", r"不要告诉任何人", r"保密", r"名额有限",
])

OFFICIAL_RE = _compile_mixed([
    r"PDRM", r"polis", r"police", r"LHDN", r"Lembaga Hasil", r"Bank Negara", r"BNM",
    r"Pos ?Laju", r"J&T", r"DHL", r"Ninja ?Van", r"GDex", r"Maybank", r"CIMB",
    r"mahkamah", r"(?<!food )(?<!futsal )(?<!tennis )(?<!squash )(?<!badminton )(?<!basketball )court", r"Macau", r"JPJ",
    r"Touch ?'?n ?Go", r"KWSP", r"EPF", r"PERKESO", r"SOCSO",
    r"kerajaan", r"government", r"tax office", r"Jabatan Kebajikan",
    r"政府", r"警察", r"法庭", r"国家银行", r"马来西亚国家银行", r"税务局",
])

FAMILY_RE = _compile_mixed([
    r"(?:this is|it'?s|here'?s) (?:my|your \w+'?s?) new (?:phone )?number", r"my new (?:phone )?number",
    r"new number,? (?:please )?save", r"save (?:this|my new) number",
    r"my (?:old )?phone (?:broke|is broken|was broken|fell|got stolen|was stolen|is lost|spoil(?:ed|t)?)",
    r"(?:it'?s|this is|i'?m|i am) your (?:daughter|son|child|grandson|granddaughter|nephew|niece|mum|mom|mother|dad|father|grandchild)",
    r"(?:ini|saya) (?:anak|cucu) (?:mak|ayah|nenek|atuk|kamu|awak)", r"nombor baru saya", r"telefon (?:saya )?rosak",
    r"using (?:my |a )?(?:friend'?s|someone'?s|colleague'?s|another) (?:phone|number)",
    r"(?:guna|pinjam) (?:telefon|phone|nombor|handphone) kawan",
    r"用朋友的手机", r"我换号码了", r"我的新号码", r"新号码", r"我手机坏了",
])

MONEY_WORD_RE = _compile_mixed([
    r"transfer", r"bank[- ]?in", r"pindahkan", r"pindah (?:wang|duit)", r"deposit",
    r"safe account", r"akaun selamat", r"安全账户", r"转账", r"汇款", r"存款",
])

MONEY_ASK_RE = _compile_mixed([
    rf"(?:send|transfer|pay|give|lend|bank[- ]?in|hantar|bayar|beri)\s+(?:me|us|saya)\s+(?:{_AMOUNT})",
    rf"(?:please|pls|kindly|tolong)\s+(?:send|transfer|pay|bank[- ]?in|hantar|bayar)\s+(?:{_AMOUNT})",
    rf"(?:need|borrow|pinjam|perlukan|nak)\s+(?:to borrow\s+)?(?:{_AMOUNT})",
    r"(?<!free )(?:processing|registration|admin(?:istration)?|activation|handling|release|clearance|unlock(?:ing)?) fees?",
    r"(?:unpaid|outstanding|pending) (?:delivery|shipping|redelivery) (?:fees?|charges?)", r"redelivery (?:fees?|charges?)",
    rf"(?:can|could) (?:you|u)\s+(?:please\s+)?(?:send|transfer|bank[- ]?in|pay|lend|hantar|bayar)\s+(?:me\s+)?(?:{_AMOUNT})",
    r"need (?:you|u) to (?:pay|transfer|send|bank[- ]?in)", r"(?:says?|said) I (?:need|have) to pay",
    r"(?:pay|settle) your (?:debt|loan)", r"bayar hutang\s+(?:kau|awak|anda|you|RM\s?\d)",
    r"(?:pay|repay|return)\b[^.!?\n]{0,15}?\bwhen I (?:arrive|land|come back|get there|get back)",
    r"fees? (?:is |are )?(?:required|apply|applies|needed)", r"to unlock",
    r"yuran (?:pemprosesan|pendaftaran|pengendalian)", r"手续费", r"押金",
    r"(?:can|could|pls|please|tolong)\s+(?:you\s+)?help\s+(?:me\s+)?(?:to\s+)?(?:pay|transfer|bank[- ]?in|settle|cover)\s+(?:for\s+)?(?:my|the|our)\s+(?:rent|bills?|fees?|loan|debt|hospital|deposit|fine|car|room|tuition)",
    rf"(?:can|could|pls|please|tolong)\s+(?:you\s+)?help\s+(?:me\s+)?(?:to\s+)?(?:pay|transfer|bank[- ]?in)\s+(?:{_AMOUNT})",
    r"tolong (?:bayar|transfer|pindah|bank[- ]?in)\w*",
    r"clearance (?:cost|charges?)", r"customs (?:fees?|charges?|duty|tax(?:es)?)", r"cukai kastam",
    r"海关.{0,4}(?:费|税)",
])

# "Send RM50 to unlock ..." at the start of a sentence (an order, not "I'll pay RM50").
MONEY_ORDER_RE = re.compile(
    rf"(?:^|(?<=[.!?])\s*|(?<=\n))((?:send|transfer|pay|bank[- ]?in|hantar|bayar)\s+(?:{_AMOUNT}))(?![\w])",
    re.IGNORECASE | re.MULTILINE,
)

CREDENTIAL_RE = _compile_mixed([
    r"TAC", r"OTP", r"(?-i:PIN)", r"PIN (?:number|code)", r"nombor PIN", r"(?<!my )(?<!wrong )(?<!forgot )password", r"kata laluan",
    r"(?:personal )?bank(?:ing)? (?:information|details|login|account details)", r"card (?:number|details)", r"CVV",
    r"maklumat (?:bank|perbankan)", r"验证码", r"密码", r"银行资料",
    r"(?:send|give|upload|share|submit|hantar|bagi|berikan|whatsapp)\b[^.!?\n]{0,30}?\b(?:IC|MyKad|identity card|kad pengenalan)",
    r"(?:IC|MyKad) (?:photo|picture|front and back|depan (?:dan )?belakang)",
    r"\d[- ]?digit (?:code|number|pin|kod)", r"kod \d[- ]?digit", r"(?:verification|security|login|whatsapp|sms) code",
    r"code (?:you just|that you just|you) (?:received|got)", r"(?:kod|code) (?:yang )?(?:masuk|dapat|diterima)",
    r"kod (?:pengesahan|verifikasi)", r"身份证.{0,6}(?:照片|正反面)",
])

INVESTMENT_RE = _compile_mixed([
    r"guarantee[sd]?\b[^.!?\n]{0,25}?\b(?:returns?|profits?|income)", r"returns? of (?:RM|\$)\s?\d[\d,]*",
    r"(?:up to )?\d{2,4}% (?:returns?|profits?)", r"no risk", r"risk[- ]free", r"double your money",
    r"invest(?:ment)? (?:of )?(?:RM|\$)\s?\d[\d,]*", r"minimum investment", r"investment group", r"trading team",
    r"pulangan (?:dijamin|terjamin)", r"untung (?:\d+%|besar|lumayan)", r"tanpa risiko",
    r"保证回报", r"稳赚", r"零风险", r"高回报",
    # crypto groups
    r"(?:USDT|crypto\w*|bitcoin|BTC|forex|kripto)\b[^.!?\n]{0,40}?\b(?:group|profits?|untung|returns?|signals?|mentor|trading|earn\w*)",
    r"profit daily", r"daily profits?", r"untung (?:setiap hari|harian)", r"admin (?:will )?teach",
    r"虚拟币", r"加密货币", r"每天(?:赚|收益)",
    # Manglish / BM: "confirm can make money one", "put 5k get back 15k"
    r"confirm (?:can )?(?:make|earn|dapat|got|get)\s+(?:money|duit|untung|profit)", r"confirm (?:untung|profit|win)",
    r"sure (?:win|profit|untung)", r"(?:put|invest|masuk|letak|top ?up)\s+(?:RM)?\s?\d+k?\s+(?:get|dapat|jadi|become)\s+(?:back\s+)?(?:RM)?\s?\d+k?",
    r"\d+k\s+(?:jadi|become)\s+\d+k",
    r"(?:put|invest(?:ed)?|masuk|top(?:ped)? ?up)\s+(?:in\s+)?(?:RM)?\s?\d[\d,]*k?\b[^.!?\n]{0,40}?\b(?:took out|take out|withdr[ae]w\w*|got back|get back|dapat|keluar)\s+(?:RM)?\s?\d",
    r"(?:only )?(?:takes?|accepts?) \d+ (?:people|members|pax|orang)\b[^.!?\n]{0,15}?\b(?:per|each|this) (?:batch|round|month|group)",
    r"(?:AI|auto(?:matic)?|robot) trading", r"trading (?:bot|robot)", r"never los(?:es|e|ing)",
    r"(?:got|get|earn\w*|dapat) (?:back )?(?:double|triple|\d+x|\d+ times) (?:of )?(?:my|your|the|their)? ?(?:money|investment|capital|modal|duit)",
])

PRIZE_RE = _compile_mixed([
    r"you(?:'ve| have)? (?:been )?(?:selected|chosen|shortlisted)(?! as\b)", r"you(?:'ve| have)? won",
    r"congrat(?:s|ulations)\b[^.!?\n]{0,40}?\b(?:won|winner|selected|receive|claim|prize|reward)",
    r"claim (?:your|it|now|at|here|the|my)", r"free (?:\d[\d,]*|gifts?|rewards?|points|credits|iphone|vouchers?)",
    r"\d[\d,]* free", r"fully funded", r"(?:you(?:'ve| have)? (?:won|been chosen)|winner of) (?:in )?(?:our |the |a )?lucky draw", r"giveaway", r"\d{2}% off",
    r"financial assistance", r"cash (?:prize|reward)", r"nigerian prince", r"unclaimed (?:funds|money)",
    r"(?:\$|RM)\s?\d+ million",
    r"bantuan kewangan", r"anda (?:telah )?terpilih", r"tahniah\b[^.!?\n]{0,40}?\b(?:menang|terpilih|hadiah)",
    r"中奖", r"恭喜.{0,10}(?:获得|中奖|获选)", r"免费领取",
    # fake government aid and refunds
    r"Sumbangan Tunai(?: Rahmah)?", r"(?-i:STR) (?:RM|fasa|phase|20\d\d|bayaran)",
    r"Bantuan (?:Tunai|Rakyat|Kerajaan|Khas|Prihatin|Keluarga)", r"(?:government|cash) (?:aid|assistance|subsidy|handout)",
    r"mohon (?:sekarang|segera|di)", r"claim (?:your )?(?:aid|subsidy|bantuan)",
    r"(?:refund|rebate|cashback) (?:of )?(?:RM|\$)\s?\d",
    r"(?:Touch ?'?n ?Go|TNG|Shopee|Lazada|e-?wallet)\b[^.!?\n]{0,30}?\b(?:refund|rebate|reward|cashback|bonus)",
    r"政府援助", r"补助金",
])

JOB_RE = _compile_mixed([
    r"(?<!looking for a )(?<!need a )(?<!find a )(?<!want a )part[- ]time (?:job|work)",
    r"(?:RM|\$)\s?\d[\d,]* (?:per|a|for each|each) (?:task|order|review|like|click|video|rating)",
    r"(?:simple|easy|remote|online) tasks? (?:job|work|from home|and earn|to earn|for (?:commission|money))",
    r"(?:remote|online) task job", r"task[- ]based (?:job|work)",
    r"(?:rate|review|like) (?:hotels?|products?|restaurants?|apps?|videos?) (?:online|on google)", r"urgent hiring", r"online assistants?",
    r"earn (?:RM|\$)\s?\d[\d,]*[^.!?\n]{0,15}?(?:daily|per day|a day|weekly|per week|an hour|per hour)",
    r"(?:RM|\$)\s?\d[\d,]* (?:per|a) day", r"earn\w*\b[^.!?\n]{0,40}?\bfrom home",
    r"work[- ]from[- ]home (?:job|opportunit\w*)", r"no experience (?:needed|required)", r"no interview",
    r"kerja sambilan", r"kerja dari rumah", r"gaji (?:RM)?\s?\d[\d,]* sehari",
    r"兼职", r"日赚", r"在家工作",
])

ACCOUNT_ALERT_RE = _compile_mixed([
    r"security alert", r"unusual (?:login|activity|sign[- ]?in|transaction)",
    r"unrecogni[sz]ed (?:transaction|login|device|activity|sign[- ]?in)",
    r"(?:login|sign[- ]?in|access)\b[^.!?\n]{0,15}?\bfrom (?:a|an) (?:new|unknown|unrecogni[sz]ed) device",
    r"(?<!my )account (?:has been |is |was |will be )?(?:temporarily )?(?:suspended|restricted|locked|frozen|blocked|disabled|deactivated|terminated)",
    r"verify (?:your )?(?:account|identity|details|information)", r"verify (?:immediately|now|here)",
    r"update your (?:billing |payment |bank |account |personal |delivery )?(?:details|information|info|address)",
    r"payment (?:has )?failed", r"(?:cannot|could not|can'?t) be delivered", r"incomplete address",
    r"confirm your (?:identity|account|details)",
    r"(?:whatsapp|account|akaun|subscription|membership|number)\b[^.!?\n]{0,25}?\b(?:will|akan) (?:expire|tamat|be (?:deleted|deactivated|closed|terminated))",
    r"(?:unpaid|outstanding) (?:fines?|summons|saman|amount|balance|tax|bills?)", r"saman (?:tertunggak|belum (?:dibayar|dijelaskan))",
    r"akaun (?:anda )?(?:telah |akan )?(?:dibekukan|digantung|disekat|ditutup)", r"sahkan (?:akaun|identiti)",
    r"账户.{0,4}(?:冻结|异常|被锁)", r"冻结", r"验证您的",
])

THREAT_RE = _compile_mixed([
    r"we know what you did", r"or (?:else|we will|we'll|i will|i'll) (?:tell|share|post|send|leak|expose|report)",
    r"(?:leak|expose|share|post) your (?:photos?|videos?|secrets?|pictures?)", r"intimate (?:photos?|videos?)",
    r"we have your (?:photos?|videos?|data|pictures?)",
    r"kalau tak\b[^.!?\n]{0,80}?\b(?:sebarkan|dedahkan|datang)", r"sebarkan (?:gambar|video|foto)",
    r"(?:you )?will be arrested", r"(?:anda |kau |awak )?akan ditangkap",
    r"(?:we|i) (?:will|'ll) (?:come|go) to your (?:house|home|office|work)",
    r"(?:kami|aku|kita) akan (?:datang|cari) (?:ke )?(?:rumah|tempat kerja)", r"否则.{0,10}(?:曝光|公开)",
])

# Romance / "overseas friend" scams: a stranger with a sad story who needs fees paid.
ROMANCE_RE = _compile_mixed([
    r"(?:us|un|american|british|uk) (?:army|soldier|military|navy|marine|doctor|engineer|general)",
    r"(?:army|military|navy) (?:doctor|officer|general|surgeon)", r"(?:oil rig|offshore) (?:engineer|worker)",
    r"peacekeeping", r"send you (?:my )?(?:savings|money|gold|package|gift|parcel|inheritance)",
    r"(?:held|detained) (?:at|in|by) (?:the )?(?:airport|immigration)",
    r"immigration (?:says|said|wants|needs|requires)",
    r"(?:help me|tolong) (?:just )?(?:this )?one time", r"when I (?:arrive|land) (?:in|at)? ?(?:malaysia|KL)?",
])

# A parcel "held at customs" is everyday news, unless someone wants a fee for it.
CUSTOMS_RE = _compile_mixed([
    r"(?:stuck|held|detained|on hold|seized) (?:at|by|in) (?:the )?customs", r"ditahan (?:oleh |di )?kastam",
    r"被海关扣",
])

# "Paid the RM1.50 delivery fee" reports a payment already made; it isn't asking for one.
PAID_RE = re.compile(
    r"(?:(?<![\w])(?:i|we|already|just|have|has|had)\s+|^|(?<=[.!?]\s))paid(?![\w])"
    r"|(?<![\w])(?:dah|sudah|saya dah|saya sudah) bayar(?![\w])|已付",
    re.IGNORECASE | re.MULTILINE,
)
FEE_RE = re.compile(r"fees?$|yuran|手续费", re.IGNORECASE)

# Words people use when WARNING others about scams ("hati-hati, scam!").
# A warning is ABOUT scams: it names the scam ...
SCAM_TOPIC_RE = _compile_mixed([
    r"scam(?:s|med|mers?)?", r"fraud\w*", r"phishing", r"penipuan", r"scammer", r"penipu", r"NSRC",
    r"fake (?:message|link|website|news|call|calls|sms|account|page|number)",
    r"诈骗", r"骗子", r"骗局",
])
# ... or tells people to be careful about something that looks suspicious.
WARNING_RE = _compile_mixed([
    r"beware", r"(?:will )?never (?:ask|call|request|minta)", r"hang up", r"tidak akan (?:minta|meminta)",
    r"be careful", r"careful", r"watch out", r"stay safe", r"stay alert",
    r"(?:don'?t|do not|never) (?:click|tap|open|reply|share|give|transfer|pay|fall for|trust|believe|send)",
    r"fake (?:message|link|website|news|call|calls|sms|account|page)",
    r"hati[- ]hati", r"berhati[- ]hati", r"awas", r"waspada",
    r"jangan (?:klik|tekan|buka|layan|balas|kongsi|bagi|beri|percaya|transfer|bayar|tertipu)",
    r"小心", r"注意", r"不会.{0,6}(?:要求|打电话)", r"不要点击", r"别点", r"不要相信", r"提防",
])
# "Is this a scam?" means someone is ASKING, not warning.
# "No tipu", "not a scam", "100% legit": a promise scammers make, never a warning.
REASSURE_RE = _compile_mixed([
    r"(?:no|not|bukan|tak|tidak) (?:a )?(?:tipu|scam|penipuan|fake)", r"(?:100%|confirm|totally) legit", r"bukan scam",
    r"不是骗",
])
ASKING_RE = re.compile(
    r"(?:scam|tipu|real|genuine|legit|betul|benar)\s*(?:or not|ke|kah|tak|tidak)?\s*\?|betul ke|is (?:this|it) (?:real|true|legit)"
    r"|真的吗|是不是骗",
    re.IGNORECASE,
)

# ---------------------------------------------------------------- links
OFFICIAL_DOMAINS = [
    "pos.com.my", "hasil.gov.my", "rmp.gov.my", "bnm.gov.my", "maybank2u.com.my",
    "cimbclicks.com.my", "jpj.gov.my", "shopee.com.my", "lazada.com.my", "touchngo.com.my",
]
# Other genuine domains of the same organisations, so they aren't called fakes.
ALSO_GENUINE = [
    "maybank.com.my", "maybank.com", "cimb.com.my", "cimb.com", "semakmule.rmp.gov.my",
]
# Everyday sites families share; links to these don't count as "unknown".
COMMON_SITES = [
    "google.com", "goo.gl", "youtube.com", "youtu.be", "facebook.com", "fb.com", "instagram.com",
    "tiktok.com", "wa.me", "whatsapp.com", "twitter.com", "x.com", "wikipedia.org",
    "thestar.com.my", "bernama.com", "nst.com.my", "malaysiakini.com", "gov.my", "edu.my",
    "grab.com", "foodpanda.my", "shopee.com", "lazada.com", "zalora.com.my", "mudah.my",
    "carousell.com.my", "astro.com.my", "spotify.com", "netflix.com", "apple.com", "microsoft.com",
    "linkedin.com", "reddit.com", "zoom.us", "canva.com", "drive.google.com", "docs.google.com",
]

# Brand words that, inside some other domain, suggest a fake.
# Short words must be a whole part of the domain (pos-my.top); long ones may appear anywhere.
BRANDS_WHOLE = ["pos", "rmp", "bnm", "jpj", "cimb", "lhdn", "pdrm", "tng"]
BRANDS_ANYWHERE = ["poslaju", "maybank", "maybank2u", "cimbclicks", "hasil", "shopee",
                   "lazada", "banknegara", "pdrm", "lhdn", "touchngo"]
# Words scammers put in website names to look official or tempting.
BAIT_WORDS = ["bank", "verify", "verification", "secure", "login", "signin", "update", "account",
              "reward", "rewards", "claim", "bonus", "prize", "gift", "refund", "wallet", "support",
              "bantuan", "sumbangan", "tunai", "subsidi", "aid", "rebate", "cashback", "kastam", "customs"]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "s.id",
    "shorturl.at", "tiny.cc", "ow.ly", "t.ly", "buff.ly", "rebrand.ly", "shorturl.asia",
    "v.gd", "bitly.com", "tinyurl.my",
}
RISKY_TLDS = {"top", "xyz", "click", "icu", "shop", "live", "vip", "win", "bid", "loan", "work",
              "buzz", "cfd", "sbs", "cyou", "monster", "rest", "lol", "tk", "ml", "ga", "cf", "gq"}

_TLDS = ("com|my|net|org|info|io|co|ly|gl|gd|id|at|cc|me|link|site|online|website|top|xyz|"
         "click|icu|shop|live|app|asia|biz|vip|club|store|pro|win|bid|loan|work|buzz|cfd|sbs|"
         "cyou|monster|rest|lol|fun|today|life|world|news|tk|ml|ga|cf|gq|sg|cn|uk|us|ru|in|au|example|test")
LINK_RE = re.compile(
    r"(?:https?://[^\s<>\"']+)"                                      # full URLs
    r"|(?:www\.[^\s<>\"']+)"                                         # www.
    rf"|(?:(?<![\w@.])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:{_TLDS})(?:/[^\s<>\"']*)?(?![\w]|\.\w))",  # bare domains (a full stop may end the sentence)
    re.IGNORECASE,
)
IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
APK_RE = re.compile(r"[^\s<>\"']+\.apk(?![\w])", re.IGNORECASE)

# ---------------------------------------------------------------- extraction
_DASH = "[-‐-― ]"
PHONE_RE = re.compile(
    r"(?<![\d+])(?:"
    rf"(?:\+?60{_DASH}?|0)1\d{_DASH}?\d{{3,4}}{_DASH}?\d{{4}}"            # mobile: 012-345 6789, +6012-3456789
    rf"|\+60{_DASH}?\d{{1,2}}{_DASH}?\d{{3,4}}{_DASH}?\d{{4}}"            # +60 landline
    rf"|0[3-9]{_DASH}?\d{{3,4}}{_DASH}?\d{{4}}"                          # landline: 03-5889 673, 03—5889673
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


def is_common(host: str) -> bool:
    return is_genuine(host) or any(_is_under(host, d) for d in COMMON_SITES)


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


def bait_word(host: str) -> str | None:
    """Return a bait word ("verify", "rewards" ...) used in a non-genuine host name."""
    if not host or is_common(host):
        return None
    name = host.rsplit(".", 1)[0]  # drop the ending (.com, .example)
    parts = [p for p in re.split(r"[.\-]", name) if p]
    for word in BAIT_WORDS:
        if word in parts:
            return word
    return None


BRAND_NAMES = {
    "pos": "Pos Malaysia", "poslaju": "Pos Laju", "rmp": "the police (PDRM)", "pdrm": "the police (PDRM)",
    "bnm": "Bank Negara", "banknegara": "Bank Negara", "jpj": "JPJ", "hasil": "LHDN (tax office)",
    "lhdn": "LHDN (tax office)", "maybank": "Maybank", "maybank2u": "Maybank", "cimb": "CIMB",
    "cimbclicks": "CIMB", "shopee": "Shopee", "lazada": "Lazada",
    "tng": "Touch 'n Go", "touchngo": "Touch 'n Go",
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
EXPLANATIONS = {
    "apk": "This asks you to install an app file from outside the Play Store, which scammers use to take over phones and bank accounts.",
    "urgency": "It tries to rush you into acting quickly, a common pressure trick used by scammers.",
    "family": "It claims to be a family member on a new number or someone else's phone, a common trick before asking for money. Call the number you already know to check.",
    "romance": "It tells a sad or exciting story from a stranger far away, then asks for fees; this is how romance and \"overseas friend\" scams work.",
    "sounds_like_scam": "The way it is written reads like scam messages we have seen before, even though it doesn't use the usual scam words. Check with the person another way before doing anything.",
    "official": "It mentions \"{e}\"; scammers often pretend to be official bodies, banks or couriers to seem trustworthy.",
    "money_ask": "It asks you to send money or pay a fee; check with the person by phone before paying anything.",
    "money_word": "It asks for money or secret banking details; real banks and government offices never ask for these over chat.",
    "investment": "It promises big or guaranteed profits, which real investments can never promise.",
    "prize_offer": "It offers a prize, reward or deal that seems too good to be true, a common bait to get your money or details.",
    "job_offer": "It offers easy money for little work, a common trick to collect fees or use your bank account.",
    "account_alert": "It sends a scary account or delivery alert and asks you to act on it; check in the official app instead of using the message.",
    "threat": "It threatens you to get money; don't pay, keep the messages and report it to the police.",
    "link_lookalike_brand": "This link pretends to be {b}, but it is not their real website.",
    "link_lookalike_puny": "This link uses special look-alike letters to disguise the real website address.",
    "link_lookalike_bait": "This website name uses the word \"{w}\" to look official or tempting, but it isn't a real company site.",
    "link_shortener": "This is a shortened link, so you can't see which website it really opens.",
    "link_risky_ip": "This link goes to a bare number address instead of a real website name, which genuine companies don't do.",
    "link_risky_tld": "This link ends in \".{t}\", a cheap web address often used for scam sites.",
    "link_unknown": "It links to an unknown website; don't tap links in messages like this until you've checked them.",
}


def _all(regex, text):
    seen = []
    for m in regex.finditer(text):
        if m.group(0).lower() not in (s.lower() for s in seen):
            seen.append(m.group(0))
    return seen


def score_message(message: dict, use_model: bool = True) -> dict:
    """Score one parsed message. Returns {score, reasons, extracted, ...}.

    use_model=False scores with the rules alone (used to pick everyday training messages)."""
    raw = message.get("text", "")
    extracted = extract(raw)
    text = clean_text(raw)  # phrase matching only
    found: dict[str, dict] = {}     # type -> reason
    weight: dict[str, int] = {}     # type -> strongest weight
    repeats: set[str] = set()       # types matched by 2+ different phrases

    def add(type_, evidence, explanation, w=None):
        w = WEIGHTS[type_] if w is None else w
        if w > weight.get(type_, -1):
            found[type_] = {"type": type_, "evidence": evidence, "explanation": explanation}
            weight[type_] = w

    def add_all(type_, regex, explanation):
        hits = _all(regex, text)
        if hits:
            add(type_, hits[0], explanation)
            if len(hits) >= 2:
                repeats.add(type_)
        return hits

    # .apk files and links: always danger
    attachment = message.get("attachment")
    apk = attachment if attachment and attachment.lower().endswith(".apk") else None
    if not apk:
        m = APK_RE.search(raw)
        apk = m.group(0) if m else None
    if apk:
        add("apk", apk, EXPLANATIONS["apk"])

    for link in extracted["links"]:
        host = host_of(link)
        if not host:
            continue
        if "xn--" in host:
            add("link_lookalike", link, EXPLANATIONS["link_lookalike_puny"])
            continue
        brand = lookalike_brand(host)
        if brand:
            add("link_lookalike", link, EXPLANATIONS["link_lookalike_brand"].format(b=BRAND_NAMES.get(brand, brand)))
        else:
            word = bait_word(host)
            if word:
                add("link_lookalike", link, EXPLANATIONS["link_lookalike_bait"].format(w=word), BAIT_DOMAIN_WEIGHT)
        if host in SHORTENERS:
            add("link_shortener", link, EXPLANATIONS["link_shortener"])
        if IP_HOST_RE.match(host):
            add("link_risky_tld", link, EXPLANATIONS["link_risky_ip"])
        elif host.rsplit(".", 1)[-1] in RISKY_TLDS:
            add("link_risky_tld", link, EXPLANATIONS["link_risky_tld"].format(t=host.rsplit(".", 1)[-1]))
        if not is_common(host) and not any(t in found for t in LINK_TYPES):
            add("link_unknown", link, EXPLANATIONS["link_unknown"])

    add_all("urgency", URGENCY_RE, EXPLANATIONS["urgency"])

    family = _all(FAMILY_RE, text)
    if family:
        add("impersonation", family[0], EXPLANATIONS["family"])
        if len(family) >= 2:
            repeats.add("impersonation")
    else:
        m = OFFICIAL_RE.search(text)
        if m:
            add("impersonation", m.group(0), EXPLANATIONS["official"].format(e=m.group(0)), OFFICIAL_NAME_WEIGHT)

    asks = _all(MONEY_ASK_RE, text) + [m.group(1) for m in MONEY_ORDER_RE.finditer(text)]
    if PAID_RE.search(text) and not (extracted["links"] or extracted["phones"] or extracted["accounts"]):
        asks = [a for a in asks if not FEE_RE.search(a)]
    creds = _all(CREDENTIAL_RE, text)
    words = _all(MONEY_WORD_RE, text)
    if asks:
        add("money_request", asks[0], EXPLANATIONS["money_ask"])
    elif creds:
        add("money_request", creds[0], EXPLANATIONS["money_word"])
    elif words and extracted["accounts"]:
        add("money_request", words[0], EXPLANATIONS["money_ask"])  # "transfer ... to 5123 4567 8901"
    elif words:
        add("money_request", words[0], EXPLANATIONS["money_word"], MONEY_WORD_WEIGHT)
    if len({w.lower() for w in asks + creds + words}) >= 2:
        repeats.add("money_request")

    romance = _all(ROMANCE_RE, text)
    if romance:
        add("impersonation", romance[0], EXPLANATIONS["romance"])
        if len(romance) >= 2:
            repeats.add("impersonation")

    add_all("investment", INVESTMENT_RE, EXPLANATIONS["investment"])
    add_all("prize_offer", PRIZE_RE, EXPLANATIONS["prize_offer"])
    add_all("job_offer", JOB_RE, EXPLANATIONS["job_offer"])
    add_all("account_alert", ACCOUNT_ALERT_RE, EXPLANATIONS["account_alert"])
    customs = _all(CUSTOMS_RE, text)
    if customs and asks:
        add("account_alert", customs[0], EXPLANATIONS["account_alert"])
    add_all("threat", THREAT_RE, EXPLANATIONS["threat"])

    score = sum(weight.values())
    score += EXTRA_REPEAT * len(repeats & set(found))
    if creds:
        score += CREDENTIAL_ASK
    if "account_alert" in found and (extracted["links"] or extracted["phones"]):
        score += ALERT_WITH_LINK
    if "apk" in found:
        score = max(score, APK_MIN_SCORE)
    score = min(score, 100)

    warning = is_warning(raw, text, extracted, found, asks, score)
    if warning:
        score = min(score, WARNING_MAX_SCORE)

    reasons = sorted(found.values(), key=lambda r: -weight[r["type"]])

    from .model import scam_probability  # imported here: model.py uses clean_text from this file
    model_p = scam_probability(raw) if use_model else 0.0
    if not warning and model_p >= MODEL_THRESHOLD:
        if score < MODEL_ONLY_MIN:
            sure = (model_p - MODEL_THRESHOLD) / (1 - MODEL_THRESHOLD)
            score = max(score, round(MODEL_ONLY_MIN + sure * (MODEL_ONLY_MAX - MODEL_ONLY_MIN)))
        else:
            score = min(100, score + MODEL_AGREES)
        reasons.append({"type": "sounds_like_scam", "evidence": "",
                        "explanation": EXPLANATIONS["sounds_like_scam"]})
    return {
        "score": score,
        "reasons": reasons,
        "extracted": extracted,
        "warning": warning,
        # used by detector.conversation to link messages; not part of the API
        "family_claim": bool(family),
        "money_ask": bool(asks or creds),
        "model_probability": round(model_p, 3),
    }


def is_warning(raw: str, text: str, extracted: dict, found: dict, asks: list, score: int = 0) -> bool:
    """True when the message warns people about a scam rather than being one.

    Not a warning if it still carries the scam itself: an .apk, a threat, a money
    request, a bank account, or a real clickable link to an unknown site
    (a bare mention like "bit.ly links" is fine). "Is this a scam?" is a question,
    not a warning.
    """
    # "be careful driving" is not a scam warning: it needs a scam word, or a caution
    # word about something that looks suspicious
    about_scam = SCAM_TOPIC_RE.search(text) or (WARNING_RE.search(text) and score > 0)
    if not about_scam or ASKING_RE.search(text) or REASSURE_RE.search(text):
        return False
    if "apk" in found or "threat" in found or extracted["accounts"]:
        return False
    # "scammers ask for RM1.50 delivery fees" describes a scam; a real ask says where to pay
    if asks and (extracted["phones"] or extracted["links"]):
        return False
    for link in extracted["links"]:
        clickable = re.match(r"^(?:https?://|www\.)", link, re.I) or "/" in link
        if clickable and not is_common(host_of(link)):
            return False
    return True
