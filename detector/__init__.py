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


def analyse_message(message: dict) -> dict:
    from .replies import build_replies
    from .rules import score_message

    result = score_message(message)
    level = level_for(result["score"])
    # Safe messages are "noise": no reasons shown, nothing to reply to.
    reasons = result["reasons"] if level != "safe" else []
    return {
        "index": message["index"],
        "time": message["time"],
        "sender": message["sender"],
        "text": message["text"],
        "score": result["score"],
        "level": level,
        "reasons": reasons,
        "extracted": result["extracted"],
        "replies": build_replies(reasons),
    }


def analyse_chat(text: str) -> dict:
    """Parse a WhatsApp export and score every message."""
    from .parser import parse_chat

    messages = [analyse_message(m) for m in parse_chat(text)]
    return {
        "total_messages": len(messages),
        "flagged_count": sum(1 for m in messages if m["level"] != "safe"),
        "messages": messages,
    }
