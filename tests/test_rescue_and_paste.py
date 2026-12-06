"""Rescue steps per scam type, and checking one pasted message."""
import json

import pytest

import app as app_module
from detector import analyse_message, analyse_text
from detector import rescue as rescue_module

LANGS = ("en", "ms", "zh")


@pytest.fixture
def client():
    app_module.app.config["TESTING"] = True
    return app_module.app.test_client()


@pytest.fixture
def steps_file(tmp_path, monkeypatch):
    """Point the rescue module at a temporary JSON file (or a missing one)."""
    def use(data=None):
        f = tmp_path / "rescue_steps.json"
        if data is not None:
            f.write_text(json.dumps(data), encoding="utf-8")
        monkeypatch.setattr(rescue_module, "STEPS_FILE", f)
        rescue_module.load_steps.cache_clear()
    yield use
    rescue_module.load_steps.cache_clear()


def check(text):
    return analyse_message({"index": 0, "time": "", "sender": "Test", "text": text})


# ------------------------------------------------------------------ rescue steps
def test_defaults_cover_every_reason_type_in_every_language():
    from detector.rules import WEIGHTS
    for key in list(WEIGHTS) + ["generic"]:
        entry = rescue_module.DEFAULTS[key]
        assert all(entry[lang] for lang in LANGS), key
        assert len(entry["en"]) == len(entry["ms"]) == len(entry["zh"]), key


def test_steps_follow_the_strongest_reason(steps_file):
    steps_file()  # missing file -> built-in defaults
    r = check("Download PosLaju-Tracking.apk now")
    assert r["rescue_steps"]["en"][0].startswith("Turn on airplane mode")
    r = check("Hi Ma, it's your son, new number. I need RM900 right now")
    assert "OLD number" in r["rescue_steps"]["en"][0]


def test_safe_messages_have_no_steps():
    assert check("pizza at 8?")["rescue_steps"] == {"en": [], "ms": [], "zh": []}


def test_every_flagged_message_has_steps_mentioning_nsrc_or_police():
    for text in ["Invest RM250 for guaranteed returns of RM5,000", "We know what you did. Send RM500 or we will tell",
                 "Your account has been suspended. Verify your identity at bank-verify.example"]:
        steps = check(text)["rescue_steps"]["en"]
        assert steps and any("997" in s or "police" in s for s in steps), text


def test_file_steps_override_defaults(steps_file):
    steps_file({"apk": {"en": ["A1", "A2"], "ms": ["B1", "B2"], "zh": ["C1", "C2"]}})
    assert check("Download update.apk")["rescue_steps"] == {"en": ["A1", "A2"], "ms": ["B1", "B2"], "zh": ["C1", "C2"]}


def test_generic_used_when_no_entry_for_any_reason(steps_file):
    steps_file({"generic": {"en": ["G"], "ms": ["G"], "zh": ["G"]}})
    rescue_module.load_steps.cache_clear()
    reasons = [{"type": "something_new", "evidence": "x", "explanation": "."}]
    assert rescue_module.build_rescue_steps(reasons) == {"en": ["G"], "ms": ["G"], "zh": ["G"]}


@pytest.mark.parametrize("bad", [
    "not json at all",
    {"apk": {"en": ["only english"]}},           # missing languages -> keep default
    {"apk": {"en": [], "ms": [], "zh": []}},     # empty lists -> keep default
])
def test_broken_entries_fall_back_to_defaults(steps_file, tmp_path, bad):
    if isinstance(bad, str):
        steps_file()
        (tmp_path / "rescue_steps.json").write_text(bad, encoding="utf-8")
        rescue_module.load_steps.cache_clear()
    else:
        steps_file(bad)
    assert check("Download update.apk")["rescue_steps"] == rescue_module.DEFAULTS["apk"]


# ------------------------------------------------------------------ paste one message
def test_analyse_text_single_message():
    out = analyse_text("URGENT: your Maybank account is suspended, send TAC to http://maybank2u-verify.top")
    assert out["total_messages"] == 1 and out["flagged_count"] == 1
    m = out["messages"][0]
    assert m["sender"] == "Pasted message" and m["time"] == "" and m["color"] == "red"


def test_analyse_text_parses_pasted_export_lines():
    out = analyse_text("06/12/2026, 08:15 - Mak: hi\n06/12/2026, 08:16 - Unknown: Download update.apk now")
    assert [m["sender"] for m in out["messages"]] == ["Mak", "Unknown"]
    assert out["messages"][1]["level"] == "danger"


def test_paste_endpoint_ok(client):
    r = client.post("/analyse/text", json={"text": "Hi Ma, new number. Need RM900 right now"})
    assert r.status_code == 200
    assert r.json["total_messages"] == 1
    assert r.json["messages"][0]["rescue_steps"]["en"]


@pytest.mark.parametrize("kwargs,status", [
    ({"json": {"text": "   "}}, 400),
    ({"json": {"nope": "x"}}, 400),
    ({"json": {"text": 123}}, 400),
    ({"data": "hello", "content_type": "text/plain"}, 400),
    ({"json": {"text": "x" * 5001}}, 413),
])
def test_paste_endpoint_errors(client, kwargs, status):
    r = client.post("/analyse/text", **kwargs)
    assert r.status_code == status and "error" in r.json


def test_paste_limit_is_inclusive(client):
    assert client.post("/analyse/text", json={"text": "a" * 5000}).status_code == 200
