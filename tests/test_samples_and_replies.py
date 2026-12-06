import json
from pathlib import Path

import pytest

from detector import analyse_chat, analyse_message
from detector import replies as replies_module

SAMPLES = Path(__file__).resolve().parent.parent / "sample_data"


def check(text):
    return analyse_message({"index": 0, "time": "", "sender": "Test", "text": text})


def test_investment_scam_is_flagged():
    r = check("Join VIP Investment Group! GUARANTEED 30% monthly returns, no risk. "
              "Minimum deposit RM500 only. WhatsApp Mr. Tan now: 012-000 8888")
    assert r["level"] == "danger"
    assert r["extracted"]["phones"] == ["012-000 8888"]


def test_macau_scam_is_danger_and_extracts_account():
    r = check("Ini Inspektor dari PDRM. Waran tangkap akan dikeluarkan hari ini. Sila pindahkan "
              "semua simpanan ke akaun selamat Bank Negara: Maybank 0000 1111 2222. "
              "Jangan beritahu sesiapa.")
    assert r["level"] == "danger"
    assert r["extracted"]["accounts"] == ["0000 1111 2222"]


@pytest.mark.skipif(not SAMPLES.exists(), reason="sample_data not merged yet")
def test_android_sample_flags_the_scams():
    out = analyse_chat((SAMPLES / "family_chat_android.txt").read_text(encoding="utf-8-sig"))
    assert out["total_messages"] > 100
    danger = [m for m in out["messages"] if m["level"] == "danger"]
    assert len(danger) >= 5
    texts = " ".join(m["text"] for m in danger)
    for marker in (".apk", "POS LAJU", "LHDN", "PDRM", "GUARANTEED"):
        assert marker in texts


@pytest.mark.skipif(not SAMPLES.exists(), reason="sample_data not merged yet")
def test_ios_sample_flags_the_scams():
    out = analyse_chat((SAMPLES / "family_chat_ios.txt").read_text(encoding="utf-8-sig"))
    assert out["flagged_count"] >= 2


@pytest.mark.skipif(not SAMPLES.exists(), reason="sample_data not merged yet")
def test_clean_sample_has_no_flags():
    out = analyse_chat((SAMPLES / "clean_chat.txt").read_text(encoding="utf-8-sig"))
    assert out["flagged_count"] == 0


def _apk_reasons():
    return [{"type": "apk", "evidence": "x.apk", "explanation": "."},
            {"type": "urgency", "evidence": "now", "explanation": "."}]


def test_full_reply_templates_used_as_is(tmp_path, monkeypatch):
    f = tmp_path / "reply_templates.json"
    f.write_text(json.dumps({
        "generic": {"en": "Generic reply.", "ms": "Generik.", "zh": "通用。"},
        "apk": {"en": "Don't open the apk.", "ms": "Jangan buka apk.", "zh": "不要打开apk。"},
    }), encoding="utf-8")
    monkeypatch.setattr(replies_module, "TEMPLATES_FILE", f)
    replies_module.load_templates.cache_clear()
    try:
        out = replies_module.build_replies(_apk_reasons())
    finally:
        replies_module.load_templates.cache_clear()
    assert out == {"en": "Don't open the apk.", "ms": "Jangan buka apk.", "zh": "不要打开apk。"}


def test_missing_templates_fall_back_to_defaults(tmp_path, monkeypatch):
    monkeypatch.setattr(replies_module, "TEMPLATES_FILE", tmp_path / "missing.json")
    replies_module.load_templates.cache_clear()
    try:
        out = replies_module.build_replies(_apk_reasons())
    finally:
        replies_module.load_templates.cache_clear()
    assert ".apk" in out["en"] and "semakmule" in out["en"]
    assert all(out[lang] for lang in ("en", "ms", "zh"))


@pytest.mark.skipif(not SAMPLES.exists(), reason="sample_data not merged yet")
def test_android_sample_extracts_only_the_mule_account():
    out = analyse_chat((SAMPLES / "family_chat_android.txt").read_text(encoding="utf-8-sig"))
    accounts = [a for m in out["messages"] if m["level"] != "safe" for a in m["extracted"]["accounts"]]
    assert accounts == ["0000 1111 2222"]
