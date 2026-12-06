"""Bising detector package.

`analyse_chat(text)` is the single entry point used by app.py. It returns the
JSON structure described in CLAUDE.md ("API contract").
"""

LEVEL_DANGER = 60
LEVEL_WATCH = 30

# Colour bands for the scam probability. Yellow matches the "watch" level;
# orange and red split "danger" so the strongest cases stand out.
COLOR_RED = 80
COLOR_ORANGE = 60
COLOR_YELLOW = LEVEL_WATCH
MAX_PROBABILITY = 99


def level_for(score: int) -> str:
    if score >= LEVEL_DANGER:
        return "danger"
    if score >= LEVEL_WATCH:
        return "watch"
    return "safe"


def color_for(probability: int) -> str:
    """"none" (looks safe), "yellow" (possible), "orange" (likely), "red" (very likely)."""
    if probability >= COLOR_RED:
        return "red"
    if probability >= COLOR_ORANGE:
        return "orange"
    if probability >= COLOR_YELLOW:
        return "yellow"
    return "none"


def _build(message: dict, result: dict) -> dict:
    """Turn a message and its score_message() result into the API shape."""
    from .replies import build_replies
    from .rescue import build_rescue_steps

    score = result["score"]
    level = level_for(score)
    # Safe messages are "noise": no reasons shown, nothing to reply to.
    reasons = result["reasons"] if level != "safe" else []
    return {
        "index": message["index"],
        "time": message["time"],
        "sender": message["sender"],
        "text": message["text"],
        "score": score,
        # % likely to be a scam, as shown to users. Rules are never 100% certain.
        "probability": min(score, MAX_PROBABILITY),
        "color": color_for(score),
        "level": level,
        "reasons": reasons,
        "extracted": result["extracted"],
        "replies": build_replies(reasons),
        "rescue_steps": build_rescue_steps(reasons),
        # True when the message warns people ABOUT a scam ("hati-hati, scam!").
        "warning": bool(result.get("warning")),
        # Indexes of other messages that belong to the same scam.
        "linked": list(result.get("linked", [])) if level != "safe" else [],
    }


def analyse_message(message: dict) -> dict:
    """Score one message on its own (no links to other messages)."""
    from .rules import score_message

    return _build(message, score_message(message))


def _analyse_parsed(parsed: list[dict]) -> dict:
    from .conversation import link_messages
    from .rules import score_message

    results = [score_message(m) for m in parsed]
    link_messages(parsed, results)
    for r in results:  # list positions -> the messages' own index values
        r["linked"] = [parsed[p]["index"] for p in r.get("linked", [])]
    return _summary([_build(m, r) for m, r in zip(parsed, results)])


def _summary(messages: list[dict]) -> dict:
    return {
        "total_messages": len(messages),
        "flagged_count": sum(1 for m in messages if m["level"] != "safe"),
        "messages": messages,
    }


def analyse_chat(text: str) -> dict:
    """Parse a WhatsApp export, score every message, then link messages that belong together."""
    from .parser import parse_chat

    return _analyse_parsed(parse_chat(text))


PASTED_SENDER = "Pasted message"


def analyse_text(text: str) -> dict:
    """Check pasted text: a WhatsApp export snippet, or else one single message."""
    from .parser import _finish, parse_chat

    parsed = parse_chat(text)
    if not parsed:
        parsed = [_finish({"index": 0, "time": "", "sender": PASTED_SENDER, "text": text})]
    return _analyse_parsed(parsed)
