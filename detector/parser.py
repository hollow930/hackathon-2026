"""Parse WhatsApp chat exports (Android and iOS formats).

Android:  06/12/2026, 08:15 - Name: text
          06/12/2026, 8:15 pm - Name: text
iOS:      [06/12/2026, 08:15:32] Name: text
          [6/12/26, 8:15:32 PM] Name: text

Lines that don't start a new message are continuation lines of the previous
message (multi-line messages). System lines ("Messages and calls are end-to-end
encrypted", "X added Y", ...) have no "Name:" part and are skipped.
"""
import re

# Invisible characters WhatsApp sprinkles into exports (LRM, RLM, NBSP, narrow NBSP, BOM).
_INVISIBLE = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_SPACES = re.compile("[\u00a0\u202f]")

_DATE = r"\d{1,4}[/.\-]\d{1,2}[/.\-]\d{1,4}"
_TIME = r"\d{1,2}[:.]\d{2}(?:[:.]\d{2})?(?:\s?[AaPp]\.?\s?[Mm]\.?)?"

ANDROID_RE = re.compile(rf"^(?P<date>{_DATE}),?\s+(?P<time>{_TIME})\s+-\s+(?P<rest>.*)$")
IOS_RE = re.compile(rf"^\[(?P<date>{_DATE}),?\s+(?P<time>{_TIME})\]\s+(?P<rest>.*)$")

# "Name: text". Names can't contain ": " so split on the first one.
_SENDER_RE = re.compile(r"^(?P<sender>[^:]{1,80}?):\s?(?P<text>.*)$", re.DOTALL)

MEDIA_OMITTED = {"<media omitted>", "<attached media omitted>", "image omitted",
                 "video omitted", "audio omitted", "sticker omitted", "gif omitted",
                 "document omitted", "media omitted"}


def _clean(line: str) -> str:
    return _SPACES.sub(" ", _INVISIBLE.sub("", line)).rstrip("\r")


def _match_header(line: str):
    return IOS_RE.match(line) or ANDROID_RE.match(line)


def _finish(msg: dict) -> dict:
    text = msg["text"].strip()
    lower = text.lower()
    msg["text"] = text
    msg["media_omitted"] = lower in MEDIA_OMITTED
    # "filename.apk (file attached)" (Android) / "<attached: 0001-filename.apk>" (iOS)
    att = re.search(r"([^\s<>]+\.[A-Za-z0-9]{1,5})\s*\(file attached\)", text, re.I) \
        or re.search(r"<attached:\s*([^>]+)>", text, re.I)
    msg["attachment"] = att.group(1).strip() if att else None
    return msg


def parse_chat(text: str) -> list[dict]:
    """Return [{index, time, sender, text, media_omitted, attachment}].

    `time` is "DD/MM/YYYY, HH:MM" as written in the export (seconds dropped for iOS).
    Only the first four keys are part of the API contract; the others are hints
    for the rules.
    """
    messages: list[dict] = []
    current = None  # message being built; None while inside system lines

    for raw_line in text.splitlines():
        line = _clean(raw_line)
        header = _match_header(line)
        if header:
            if current is not None:
                messages.append(_finish(current))
                current = None
            rest = header.group("rest")
            sender = _SENDER_RE.match(rest)
            if not sender:
                continue  # system line, e.g. "Ali added Siti"
            time = header.group("time").strip()
            if IOS_RE.match(line) and re.match(r"^\d{1,2}[:.]\d{2}[:.]\d{2}", time):
                time = re.sub(r"^(\d{1,2}[:.]\d{2})[:.]\d{2}", r"\1", time)
            current = {
                "index": len(messages),
                "time": f"{header.group('date')}, {time}",
                "sender": sender.group("sender").strip(),
                "text": sender.group("text"),
            }
        elif current is not None:
            current["text"] += "\n" + line  # continuation of a multi-line message

    if current is not None:
        messages.append(_finish(current))
    return messages
