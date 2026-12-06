"""Measure Bising on the labelled test set (sample_data/labelled_messages.json).

    python -m detector.evaluate                                   # summary + every mistake
    python -m detector.evaluate --quiet                           # summary only
    python -m detector.evaluate sample_data/labelled_fresh.json   # another labelled file

The rules were tuned using labelled_messages.json, so its score is flattering.
For an honest number, measure a fresh file the rules have never seen.

The local model (detector/model.py) is always retrained WITHOUT the file being
measured, so it is never tested on messages it learned from.

A scam is "caught" when Bising flags it (yellow, orange or red). A safe message
is a "false alarm" when Bising flags it. Each message is checked on its own,
like pasting it into the "paste one message" box.
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

from . import analyse_message
from . import model as model_module

LABELLED_FILE = Path(__file__).resolve().parent.parent / "sample_data" / "labelled_messages.json"


def load_labelled(path: Path = LABELLED_FILE) -> list[dict]:
    items = json.loads(path.read_text(encoding="utf-8"))
    return [i for i in items if i.get("label") in ("scam", "safe") and isinstance(i.get("text"), str)]


def evaluate(items: list[dict], measured_file: str | None = None) -> dict:
    """Score `items`. The model is trained without `measured_file` (a file name in sample_data)."""
    model_module.set_excluded((measured_file,) if measured_file else ())
    try:
        return _evaluate(items)
    finally:
        model_module.set_excluded(())


def _evaluate(items: list[dict]) -> dict:
    caught = missed = false_alarms = quiet = 0
    mistakes = []
    per_category = defaultdict(lambda: [0, 0])  # category -> [right, total]
    for n, item in enumerate(items):
        m = analyse_message({"index": n, "time": "", "sender": "Test", "text": item["text"]})
        flagged = m["level"] != "safe"
        right = flagged == (item["label"] == "scam")
        cat = item.get("category", "?")
        per_category[cat][0] += right
        per_category[cat][1] += 1
        if item["label"] == "scam":
            caught += flagged
            missed += not flagged
        else:
            false_alarms += flagged
            quiet += not flagged
        if not right:
            mistakes.append({**item, "probability": m["probability"], "color": m["color"]})
    scams, safes = caught + missed, false_alarms + quiet
    return {
        "scams": scams,
        "safe": safes,
        "caught": caught,
        "false_alarms": false_alarms,
        "catch_rate": round(100 * caught / scams, 1) if scams else 0.0,
        "false_alarm_rate": round(100 * false_alarms / safes, 1) if safes else 0.0,
        "accuracy": round(100 * (caught + quiet) / (scams + safes), 1) if items else 0.0,
        "per_category": {k: tuple(v) for k, v in sorted(per_category.items())},
        "mistakes": mistakes,
    }


def main(argv: list[str]) -> None:
    files = [a for a in argv if not a.startswith("--")]
    path = Path(files[0]) if files else LABELLED_FILE
    r = evaluate(load_labelled(path), measured_file=path.name)
    print(f"File: {path.name}")
    print(f"Labelled messages: {r['scams']} scams, {r['safe']} safe")
    print(f"Catches {r['caught']} of {r['scams']} scams ({r['catch_rate']}%)")
    print(f"False alarms on {r['false_alarms']} of {r['safe']} normal messages ({r['false_alarm_rate']}%)")
    print(f"Overall accuracy {r['accuracy']}%")
    if "--quiet" in argv:
        return
    print("\nBy category (right / total):")
    for cat, (right, total) in r["per_category"].items():
        print(f"  {cat:<24} {right}/{total}")
    if r["mistakes"]:
        print("\nMistakes:")
        for m in r["mistakes"]:
            kind = "MISSED SCAM " if m["label"] == "scam" else "FALSE ALARM "
            print(f"  {kind} {m['probability']:>2}% [{m.get('category', '?')}] {m['text'][:90]}")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main(sys.argv[1:])
