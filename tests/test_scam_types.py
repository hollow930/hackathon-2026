"""Stricter detection: each common scam shape is flagged, everyday chat is not."""
import pytest

from detector import analyse_message, color_for, level_for

RANK = {"none": 0, "yellow": 1, "orange": 2, "red": 3}


def check(text):
    return analyse_message({"index": 0, "time": "", "sender": "Test", "text": text})


def types(result):
    return {r["type"] for r in result["reasons"]}


@pytest.mark.parametrize("probability,color", [
    (0, "none"), (29, "none"), (30, "yellow"), (59, "yellow"),
    (60, "orange"), (79, "orange"), (80, "red"), (100, "red"),
])
def test_color_bands(probability, color):
    assert color_for(probability) == color


def test_colors_line_up_with_levels():
    for p in range(101):
        color, level = color_for(p), level_for(p)
        assert (color == "none") == (level == "safe")
        assert (color == "yellow") == (level == "watch")
        assert (color in ("orange", "red")) == (level == "danger")


# (message, reason type that must be found, minimum colour)
SCAMS = [
    ("Hi mum, this is my new number. My old phone broke. Save this number ya",
     "impersonation", "yellow"),
    ("Hi Ma, it's your son. I need RM900 right now, please reply ASAP",
     "impersonation", "red"),
    ("Sorry to bother you, I'm in a bit of trouble and need to borrow RM500 urgently",
     "money_request", "orange"),
    ("SECURITY ALERT: Unrecognized transaction of RM2,450 detected. Verify your account at https://bank-verify.example",
     "account_alert", "red"),
    ("Your bank account has been temporarily suspended. Verify your identity at bank-verify.example immediately.",
     "account_alert", "red"),
    ("Your subscription payment failed. Update your billing information within 24 hours to avoid cancellation.",
     "account_alert", "orange"),
    ("Maybank Alert: Unusual login detected from a new device. Your account is restricted. Call 03-5889 6730",
     "account_alert", "orange"),
    ("Maybank/CIMB Alert: Unusual login detected from a new device. Verify immediately or call 03-5889 6730",
     "account_alert", "red"),
    ("Parcel cannot be delivered due to an incomplete address. Update your details within 24 hours: www.parcel-help.com",
     "account_alert", "red"),
    ("Invest RM250 today and receive guaranteed returns of RM5,000 within seven days.",
     "investment", "orange"),
    ("Our trading team guarantees returns of up to 300% within seven days. Risk-free!",
     "investment", "orange"),
    ("You have been selected for a fully funded scholarship. A processing fee is required.",
     "prize_offer", "orange"),
    ("Congrats! You've been selected to receive 10,000 free game points. Claim at rewards.example.",
     "prize_offer", "red"),
    ("Financial assistance of RM800 for students. Personal banking information and a processing fee are required.",
     "prize_offer", "red"),
    ("PART-TIME JOB! Earn RM300-RM500 daily from home. No experience required. Limited slots! Paid by bank transfer.",
     "job_offer", "red"),
    ("URGENT HIRING: online assistants, salary RM300 per day, no interview. Registration fees apply.",
     "job_offer", "red"),
    ("We know what you did last summer. Send RM500 or we will tell your mother.",
     "threat", "red"),
    ("I am a prince with $45 million but my account is locked because I forgot my password. Kindly send RM50.",
     "money_request", "orange"),  # "my account" reads as his own story
    ("Send RM50 to unlock premium features.", "money_request", "yellow"),
]


@pytest.mark.parametrize("text,reason,min_color", SCAMS)
def test_scam_shapes_are_flagged(text, reason, min_color):
    r = check(text)
    assert reason in types(r), r["reasons"]
    assert RANK[r["color"]] >= RANK[min_color], (r["probability"], r["color"], r["reasons"])


@pytest.mark.parametrize("text", [
    "hello fam who would like to go to the mall tonight",
    "no university is giving him a scholarship la",
    "person who eats the most wins a prize",
    "Congrats on passing your driving test!",
    "I'm working from home today, call me later",
    "Got a new device for my birthday",
    pytest.param("I'll pay RM50 for the cake, you get the candles",
                 marks=pytest.mark.xfail(reason="known false alarm from the local model", strict=True)),
    "Are you free tonight?",
    "Meeting at 12.30 ok",
    "scam alert",
    "Read this https://www.thestar.com.my/news/nation",
    "Watch this https://youtu.be/abc123",
])
def test_everyday_messages_stay_safe(text):
    r = check(text)
    assert r["color"] == "none", (r["probability"], r["reasons"])


def test_unknown_link_alone_is_not_flagged():
    assert check("see www.my-cousin-blog.com")["color"] == "none"


def test_landline_extracted_for_semak_mule():
    assert check("Call 03—5889673 now")["extracted"]["phones"] == ["03—5889673"]
