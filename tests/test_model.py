"""The small local model: trains locally, never decides alone, never trains on holdout data."""
from detector import analyse_message, model
from detector.rules import MODEL_ONLY_MAX


def check(text):
    return analyse_message({"index": 0, "time": "", "sender": "Test", "text": text})


def test_model_trains_and_separates_obvious_cases():
    m = model.get_model()
    assert m.weights
    assert model.scam_probability("GUARANTEED returns, deposit RM500 now, WhatsApp admin") > 0.7
    assert model.scam_probability("Dinner at 8, bring the cake") < 0.3
    assert model.scam_probability("") == 0.0


def test_training_is_repeatable():
    a = model.Model(model.training_examples()).probability("Pay the visa fee first, I return later")
    b = model.Model(model.training_examples()).probability("Pay the visa fee first, I return later")
    assert a == b


def test_holdout_and_excluded_files_are_never_trained_on(tmp_path, monkeypatch):
    import json
    (tmp_path / "labelled_messages.json").write_text(json.dumps([{"text": "a", "label": "scam"}]), encoding="utf-8")
    (tmp_path / "labelled_holdout.json").write_text(json.dumps([{"text": "b", "label": "scam"}]), encoding="utf-8")
    monkeypatch.setattr(model, "DATA_DIR", tmp_path)
    monkeypatch.setattr(model, "LABELLED_FILES", ("labelled_messages.json", "labelled_holdout.json"))
    monkeypatch.setattr(model, "SAFE_CHAT_FILES", ())
    assert model.training_examples() == [("a", 1)]
    assert model.training_examples(exclude=("labelled_messages.json",)) == []


def test_model_alone_never_goes_past_yellow():
    """Across every labelled message: when the model is the only reason, the score stays <= 45."""
    from detector.evaluate import load_labelled
    from detector.model import DATA_DIR
    items = load_labelled() + load_labelled(DATA_DIR / "labelled_fresh.json")
    only_model = 0
    for item in items:
        r = check(item["text"])
        if [x["type"] for x in r["reasons"]] == ["sounds_like_scam"]:
            only_model += 1
            assert r["score"] <= MODEL_ONLY_MAX and r["color"] == "yellow", item["text"]
    assert only_model > 0  # the model does catch some messages the rules miss


def test_model_reason_comes_last_and_has_no_highlight():
    r = check("GUARANTEED 30% monthly returns, minimum deposit RM500, WhatsApp Mr Taylor now")
    types = [x["type"] for x in r["reasons"]]
    assert types[-1] == "sounds_like_scam"
    assert r["reasons"][-1]["evidence"] == ""


def test_warnings_are_not_lifted_by_the_model():
    r = check("Hati-hati semua, ada scam guna nama Maybank minta OTP. Jangan bagi!")
    assert r["warning"] is True and r["level"] == "safe"
