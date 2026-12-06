"""Rescue steps: what to do if someone already clicked, replied or paid.

Steps come from detector/rescue_steps.json (owned by the extras branch):
{ "<reason_type>": {"en": [str, ...], "ms": [...], "zh": [...]}, ..., "generic": {...} }

For a flagged message, the steps of its strongest reason that has an entry are
used, otherwise "generic". If the file is missing or broken, the built-in
defaults below are used. Only NSRC 997 is named as a phone number; banks are
reached through "the number on the back of your card".
"""
import json
from functools import lru_cache
from pathlib import Path

STEPS_FILE = Path(__file__).resolve().parent / "rescue_steps.json"
LANGS = ("en", "ms", "zh")

_NSRC = {
    "en": "Lost money? Call NSRC 997 straight away (24 hours); the sooner you call, the more can be saved.",
    "ms": "Hilang wang? Segera hubungi NSRC 997 (24 jam); lebih cepat, lebih banyak boleh diselamatkan.",
    "zh": "如有损失，请立刻拨打 NSRC 997（24小时），越早报案越有机会追回款项。",
}
_BANK = {
    "en": "Call your bank using the number on the back of your card and ask them to block your card and account.",
    "ms": "Hubungi bank anda melalui nombor di belakang kad dan minta mereka sekat kad serta akaun.",
    "zh": "拨打银行卡背面的电话，要求银行冻结您的卡和账户。",
}
_PROOF = {
    "en": "Keep screenshots of the messages and any receipts; don't delete the chat.",
    "ms": "Simpan tangkapan skrin mesej dan resit; jangan padam perbualan.",
    "zh": "保留信息截图和付款收据，不要删除聊天记录。",
}
_PASSWORD = {
    "en": "If you typed a password, change it now in the official app, not through any link.",
    "ms": "Jika anda telah masukkan kata laluan, tukar sekarang dalam aplikasi rasmi, bukan melalui pautan.",
    "zh": "如果输入过密码，请立即在官方应用程序中更改，不要通过链接。",
}
_OTP = {
    "en": "If you gave an OTP, TAC or PIN, call your bank immediately to freeze the card.",
    "ms": "Jika anda telah beri OTP, TAC atau PIN, segera hubungi bank untuk bekukan kad.",
    "zh": "如果提供过 OTP、TAC 或 PIN，请马上联络银行冻结银行卡。",
}


def _steps(*items):
    return {lang: [item[lang] for item in items] for lang in LANGS}


_LINK = _steps(
    {"en": "Close the page and don't enter anything else.",
     "ms": "Tutup laman itu dan jangan masukkan apa-apa lagi.",
     "zh": "关闭网页，不要再输入任何资料。"},
    _PASSWORD, _OTP, _NSRC,
)

DEFAULTS = {
    "apk": _steps(
        {"en": "Turn on airplane mode now to cut the scammer off.",
         "ms": "Hidupkan mod pesawat sekarang untuk putuskan sambungan penipu.",
         "zh": "立即开启飞行模式，切断骗子的连接。"},
        {"en": "Don't open any banking or e-wallet apps on this phone.",
         "ms": "Jangan buka aplikasi bank atau e-dompet dalam telefon ini.",
         "zh": "不要在这部手机上打开任何银行或电子钱包应用程序。"},
        _BANK,
        {"en": "Take the phone to a trusted shop to remove the app or reset the phone.",
         "ms": "Bawa telefon ke kedai yang dipercayai untuk buang aplikasi atau set semula telefon.",
         "zh": "把手机拿去可信的店铺删除该应用程序或重置手机。"},
        _NSRC,
    ),
    "link_lookalike": _LINK,
    "link_shortener": _LINK,
    "link_risky_tld": _LINK,
    "link_unknown": _LINK,
    "account_alert": _steps(
        {"en": "Check your account only in the official app or by calling the bank, never through the message.",
         "ms": "Semak akaun hanya dalam aplikasi rasmi atau dengan menelefon bank, bukan melalui mesej itu.",
         "zh": "只在官方应用程序或致电银行查询账户，不要通过该信息。"},
        _PASSWORD, _OTP, _NSRC,
    ),
    "money_request": _steps(_NSRC, _BANK, _PROOF,
        {"en": "Don't send any more money, even if they promise to pay it back.",
         "ms": "Jangan hantar wang lagi, walaupun mereka janji akan bayar balik.",
         "zh": "不要再汇款，即使对方承诺会还钱。"}),
    "investment": _steps(
        {"en": "Stop paying: \"withdrawal\" or \"release\" fees are the next part of the scam.",
         "ms": "Berhenti bayar: yuran \"pengeluaran\" atau \"pelepasan\" ialah bahagian seterusnya penipuan.",
         "zh": "停止付款：所谓的“提现费”或“解冻费”是骗局的下一步。"},
        _NSRC, _BANK, _PROOF),
    "prize_offer": _steps(
        {"en": "Don't pay any fee to \"claim\" a prize; real prizes never ask for money.",
         "ms": "Jangan bayar apa-apa yuran untuk \"tuntut\" hadiah; hadiah sebenar tidak minta wang.",
         "zh": "不要为“领奖”支付任何费用，真正的奖品不会要钱。"},
        _OTP, _NSRC),
    "job_offer": _steps(
        {"en": "Don't pay any registration fee, and never let anyone use your bank account.",
         "ms": "Jangan bayar yuran pendaftaran, dan jangan benarkan sesiapa guna akaun bank anda.",
         "zh": "不要支付任何注册费，也绝不让别人使用您的银行账户。"},
        _BANK, _NSRC),
    "impersonation": _steps(
        {"en": "Call the person on their OLD number, or ask another family member, before doing anything.",
         "ms": "Telefon orang itu di nombor LAMA mereka, atau tanya ahli keluarga lain, sebelum buat apa-apa.",
         "zh": "先打对方的旧号码，或问其他家人确认，再做任何事。"},
        {"en": "Don't send money to a new number until you've spoken to them by voice.",
         "ms": "Jangan hantar wang ke nombor baru sebelum bercakap dengan mereka melalui panggilan.",
         "zh": "在亲自通话确认之前，不要汇钱到新号码。"},
        _NSRC),
    "threat": _steps(
        {"en": "Don't pay; paying usually leads to more demands.",
         "ms": "Jangan bayar; bayar biasanya membawa kepada lebih banyak tuntutan.",
         "zh": "不要付钱，付了通常只会被继续勒索。"},
        _PROOF,
        {"en": "Report it at the nearest police station.",
         "ms": "Buat laporan di balai polis terdekat.",
         "zh": "到最近的警察局报案。"},
        {"en": "Block the sender after you've saved the evidence.",
         "ms": "Sekat penghantar selepas menyimpan bukti.",
         "zh": "保存证据后封锁对方。"}),
    "urgency": _steps(
        {"en": "Slow down: real banks and offices give you time to check.",
         "ms": "Bertenang: bank dan pejabat sebenar beri anda masa untuk semak.",
         "zh": "放慢脚步：真正的银行和机构会给您时间核实。"},
        _OTP, _NSRC),
    "generic": _steps(
        {"en": "Don't reply, click or pay; check with family or the official app first.",
         "ms": "Jangan balas, klik atau bayar; semak dengan keluarga atau aplikasi rasmi dahulu.",
         "zh": "不要回复、点击或付款，先和家人或官方应用程序确认。"},
        _OTP, _NSRC),
}


def _valid(value) -> bool:
    return isinstance(value, dict) and all(
        isinstance(value.get(lang), list) and value[lang]
        and all(isinstance(s, str) and s.strip() for s in value[lang])
        for lang in LANGS
    )


@lru_cache(maxsize=1)
def load_steps() -> dict:
    steps = dict(DEFAULTS)
    try:
        data = json.loads(STEPS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return steps
    if isinstance(data, dict):
        for key, value in data.items():
            if _valid(value):  # ignore half-written entries, keep the default
                steps[key] = {lang: [s.strip() for s in value[lang]] for lang in LANGS}
    return steps


def build_rescue_steps(reasons: list[dict]) -> dict:
    """Steps for the strongest reason that has some; empty lists when nothing is flagged."""
    if not reasons:
        return {lang: [] for lang in LANGS}
    steps = load_steps()
    # A "linked_messages" reason says how messages connect; the scam's own type picks the steps.
    own = [r for r in reasons if r["type"] != "linked_messages"] or reasons
    for reason in own:  # strongest first
        if reason["type"] in steps:
            chosen = steps[reason["type"]]
            break
    else:
        chosen = steps["generic"]
    return {lang: list(chosen[lang]) for lang in LANGS}
