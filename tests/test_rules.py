import pytest

from detector import analyse_chat, analyse_message
from detector.rules import extract, lookalike_brand


def check(text):
    return analyse_message({"index": 0, "time": "", "sender": "Test", "text": text})


def types(result):
    return {r["type"] for r in result["reasons"]}


def test_clear_scam_is_danger():
    r = check("PDRM: Akaun anda telah dibekukan. Sila transfer RM5000 segera ke "
              "http://pdrm-semak.top/bayar atau hubungi 012-345 6789")
    assert r["level"] == "danger"
    assert r["score"] >= 60
    assert {"impersonation", "urgency", "money_request", "link_lookalike", "link_risky_tld"} <= types(r)
    for reason in r["reasons"]:
        if reason["type"] == "sounds_like_scam":
            continue  # the local model's reason has no single phrase to highlight
        assert reason["evidence"] and reason["evidence"] in r["text"]
        assert reason["explanation"].endswith(".")
    assert all(r["replies"][lang] for lang in ("en", "ms", "zh"))


@pytest.mark.parametrize("text", [
    "Mak, Pos Laju dah hantar barang tadi, ada atas meja",
    "Your Pos Laju parcel arrived, I put it at the door",
    "Going to the bank later, need anything?",
    "I'll bank in the money for the durian later",
    "Jom makan at the food court",
    "Pin the location ya",
    "Check the official site https://www.maybank2u.com.my",
])
def test_harmless_messages_not_flagged(text):
    r = check(text)
    assert r["level"] == "safe", (r["score"], r["reasons"])
    assert r["reasons"] == []
    assert r["replies"] == {"en": "", "ms": "", "zh": ""}


def test_apk_is_always_danger():
    r = analyse_message({"index": 0, "time": "", "sender": "X",
                         "text": "update.apk (file attached)", "attachment": "update.apk"})
    assert r["level"] == "danger" and "apk" in types(r)
    r = check("Install https://example.com/files/tracker.apk")
    assert r["level"] == "danger"


@pytest.mark.parametrize("link,kind", [
    ("https://bit.ly/3xYzAbC", "link_shortener"),
    ("http://203.0.113.9/login", "link_risky_tld"),
    ("http://xn--mybnk-4ra.com", "link_lookalike"),
    ("http://win-prize.xyz", "link_risky_tld"),
])
def test_link_signals(link, kind):
    assert kind in types(check(f"Click {link}"))


@pytest.mark.parametrize("host,expected", [
    ("maybank2u.com.my", None),
    ("www.maybank2u.com.my", None),
    ("semakmule.rmp.gov.my", None),
    ("maybank2u-secure.com", "maybank"),
    ("maybank2u.com.my.verify-login.top", "maybank"),
    ("rnaybank.com", "maybank"),
    ("shoppee-promo.com", "shopee"),
    ("pos-my.top", "pos"),
    ("hasil-refund.net", "hasil"),
    ("example.com", None),
])
def test_lookalike_domains(host, expected):
    assert lookalike_brand(host) == expected


def test_multilingual_urgency():
    assert "urgency" in types(check("紧急！你的账户被冻结，马上转账给我"))
    assert check("紧急！你的账户被冻结，马上转账给我")["level"] in ("watch", "danger")


def test_credential_request_is_danger():
    assert check("Maybank here, please send your OTP and PIN")["level"] == "danger"


def test_extract_phones_and_accounts():
    e = extract("Call 012-345 6789 or +60 13-888 1234 or 0198765432. "
                "Bank in to 5621 2345 6789 or 1122334455667. Ref 2026.")
    assert e["phones"] == ["012-345 6789", "+60 13-888 1234", "0198765432"]
    assert e["accounts"] == ["5621 2345 6789", "1122334455667"]


def test_extract_links():
    e = extract("See https://bit.ly/abc, www.example.com and poslaju-my.top/pay.")
    assert e["links"] == ["https://bit.ly/abc", "www.example.com", "poslaju-my.top/pay"]


def test_analyse_chat_contract():
    chat = ("06/12/2026, 08:15 - Mak: Good morning\n"
            "06/12/2026, 08:16 - Unknown: URGENT! Your Maybank account is suspended, "
            "send TAC now to http://maybank2u-verify.top\n")
    out = analyse_chat(chat)
    assert out["total_messages"] == 2
    assert out["flagged_count"] == 1
    keys = {"index", "time", "sender", "text", "score", "probability", "color", "level",
            "reasons", "extracted", "replies", "rescue_steps", "warning", "linked"}
    for m in out["messages"]:
        assert set(m) == keys
        assert set(m["extracted"]) == {"phones", "accounts", "links"}
        assert set(m["replies"]) == {"en", "ms", "zh"}
        assert 0 <= m["score"] <= 100
        assert m["probability"] == min(m["score"], 99)
        assert m["color"] in ("none", "yellow", "orange", "red")
    assert out["messages"][1]["level"] == "danger"


@pytest.mark.parametrize("text", [
    "Your parcel MY2026-000451 is on hold",
    "Tracking: MY2026000451MY",
    "Case ref PDRM/BA/2026/000123",
    "My IC is 900101-14-5678",
])
def test_reference_numbers_are_not_accounts(text):
    assert extract(text)["accounts"] == []


@pytest.mark.parametrize("text,account", [
    ("Maybank 0000 1111 2222.", "0000 1111 2222"),
    ("Bank in to 5621-2345-6789, thanks", "5621-2345-6789"),
    ("acc:1122334455667", "1122334455667"),
])
def test_standalone_accounts_still_extracted(text, account):
    assert extract(text)["accounts"] == [account]
