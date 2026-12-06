from detector.parser import parse_chat

ANDROID = """06/12/2026, 08:10 - Messages and calls are end-to-end encrypted. No one outside of this chat can read them.
06/12/2026, 08:15 - Mak: Good morning everyone
Have a blessed Sunday
06/12/2026, 08:16 - Abang added Adik
06/12/2026, 8:17 pm - Uncle Lim: <Media omitted>
06/12/2026, 08:18 - Auntie May: PosLaju-Tracking.apk (file attached)
06/12/2026, 08:19 - Adik: Time: 9am ok?
"""

IOS = """\u200e[06/12/2026, 08:15:32] Mak: \u200eMessages and calls are end-to-end encrypted.
[06/12/2026, 08:15:32] Mak: Selamat pagi
semua
[6/12/26, 8:16:05\u202fPM] Uncle Lim: \u200eimage omitted
[06/12/2026, 08:17:00] Auntie May: \u200e<attached: 00000012-update.apk>
"""


def test_android_basic_fields():
    msgs = parse_chat(ANDROID)
    assert [m["sender"] for m in msgs] == ["Mak", "Uncle Lim", "Auntie May", "Adik"]
    assert [m["index"] for m in msgs] == [0, 1, 2, 3]
    assert msgs[0]["time"] == "06/12/2026, 08:15"


def test_android_multiline_and_system_lines():
    msgs = parse_chat(ANDROID)
    assert msgs[0]["text"] == "Good morning everyone\nHave a blessed Sunday"
    assert not any("added" in m["text"] for m in msgs)
    assert not any("end-to-end" in m["text"] for m in msgs)


def test_android_media_and_apk_attachment():
    msgs = parse_chat(ANDROID)
    assert msgs[1]["media_omitted"] is True
    assert msgs[2]["attachment"] == "PosLaju-Tracking.apk"


def test_colon_inside_message_text():
    assert parse_chat(ANDROID)[3]["text"] == "Time: 9am ok?"


def test_ios_format():
    msgs = parse_chat(IOS)
    assert msgs[1]["sender"] == "Mak"
    assert msgs[1]["time"] == "06/12/2026, 08:15"  # seconds dropped
    assert msgs[1]["text"] == "Selamat pagi\nsemua"
    assert msgs[2]["time"] == "6/12/26, 8:16 PM"
    assert msgs[2]["media_omitted"] is True
    assert msgs[3]["attachment"] == "00000012-update.apk"


def test_empty_input():
    assert parse_chat("") == []
