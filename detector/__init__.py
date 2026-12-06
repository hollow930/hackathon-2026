"""Bising detector package.

`analyse_chat(text)` is the single entry point used by app.py. It returns the
JSON structure described in CLAUDE.md ("API contract").
"""

LEVEL_DANGER = 60
LEVEL_WATCH = 30


def level_for(score: int) -> str:
    if score >= LEVEL_DANGER:
        return "danger"
    if score >= LEVEL_WATCH:
        return "watch"
    return "safe"


def analyse_chat(text: str) -> dict:
    """Parse a WhatsApp export and score every message.

    Step-1 skeleton: every non-empty line is a "safe" message. Replaced by the
    real parser / rules / replies in later steps.
    """
    messages = []
    for i, line in enumerate(l for l in text.splitlines() if l.strip()):
        messages.append({
            "index": i,
            "time": "",
            "sender": "",
            "text": line,
            "score": 0,
            "level": "safe",
            "reasons": [],
            "extracted": {"phones": [], "accounts": [], "links": []},
            "replies": {"en": "", "ms": "", "zh": ""},
        })
    return {
        "total_messages": len(messages),
        "flagged_count": 0,
        "messages": messages,
    }
