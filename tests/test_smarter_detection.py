"""Warnings about scams, Malaysian scam types, text clean-up, and scams spread over several messages."""
import pytest

from detector import analyse_chat, analyse_message
from detector.rules import clean_text


def check(text):
    return analyse_message({"index": 0, "time": "", "sender": "Test", "text": text})


# ------------------------------------------------------------------ warnings about scams
@pytest.mark.parametrize("text", [
    "Careful, PDRM says don't click bit.ly links asking you to verify your account. It's a scam!",
    "Hati-hati semua, ada scam guna nama Maybank minta OTP. Jangan bagi!",
    "News: Maybank customers lost RM2 million to fake SMS. Never share your OTP with anyone.",
    "小心！有人冒充警察打电话，这是诈骗，不要相信",
    "Beware: scammers are pretending to be Pos Laju asking for RM1.50 delivery fees",
])
def test_warnings_about_scams_stay_safe(text):
    m = check(text)
    assert m["warning"] is True
    assert m["level"] == "safe" and m["reasons"] == []


@pytest.mark.parametrize("text", [
    "Beware of scams! Verify your account now at http://cimb-verify.xyz to stay safe",
    "Is this a scam? URGENT: your Maybank account is suspended, verify at http://maybank-secure.top/login",
    "Hati-hati, ini bukan scam. Download Bantuan.apk untuk mohon",
    "Don't share this with anyone, just transfer RM500 to 5123 4567 8901 today, it's not a scam",
])
def test_scams_dressed_up_as_warnings_are_still_flagged(text):
    m = check(text)
    assert m["warning"] is False
    assert m["level"] != "safe", (text, m["score"])


@pytest.mark.parametrize("text", [
    "Careful driving, the road is wet", "Aiyo Ben, be careful", "Ma don't tap it yet ok, I'll take a look",
    "Great! Be careful", "Hati-hati drive balik, hujan lebat",
])
def test_everyday_careful_is_not_marked_as_a_scam_warning(text):
    m = check(text)
    assert m["level"] == "safe" and m["warning"] is False


# ------------------------------------------------------------------ Malaysian scam types
@pytest.mark.parametrize("text", [
    "Aunty this one confirm can make money, put 5k get back 15k",
    "Join our USDT group, admin teach how to profit daily",
    "Bantuan Sumbangan Tunai RM500 boleh mohon di sumbangan-tunai.com",
    "my shipment stuck at customs, help with clearance cost",
    "Your Touch n Go eWallet refund of RM120 is ready, claim at tng-refund.click",
    "Please send me a photo of your MyKad front and back to process the loan",
])
def test_malaysian_scam_types_are_flagged(text):
    assert check(text)["level"] != "safe", text


@pytest.mark.parametrize("text", [
    "Mohon maaf semua, saya lambat sikit",
    "Bitcoin price dropped again lol",
    "My parcel is stuck at customs in Singapore, so annoying",
    "Can help pay for the durian later? I'll pass you back",
    "STR payment came in today, thank God",
    "Order GrabFood? https://grab.com/my/food",
    "Mum, here's the photo of your IC for the clinic form you asked me for",
    "Got 5k steps today, next week 15k",
    "4pm at SS2 ok? Then 10am tomorrow",
    "Lol that movie was a scam, so boring",
])
def test_everyday_messages_stay_safe(text):
    assert check(text)["level"] == "safe", text


# ------------------------------------------------------------------ text clean-up
def test_clean_text_joins_spaced_letters_and_undoes_digit_swaps():
    assert clean_text("S E G E R A: akaun anda d1bekukan") == "SEGERA: akaun anda dibekukan"
    assert clean_text("U.R.G.E.N.T") == "URGENT"
    # leaves normal numbers alone
    assert clean_text("RM500 at 4pm in SS2, parcel MY2026-000451") == "RM500 at 4pm in SS2, parcel MY2026-000451"


def test_disguised_words_are_caught():
    assert check("S E G E R A: akaun anda d1bekukan")["level"] != "safe"


# ------------------------------------------------------------------ across the chat
EARLY = "".join(f"06/12/2026, 08:0{i} - {who}: {txt}\n" for i, (who, txt) in enumerate([
    ("Mum", "Morning all"), ("Dad", "Morning"), ("Anne", "Who's coming Sunday?"),
    ("Mum", "Me"), ("Dad", "Me too"), ("Mum", "Bring the cake ok"),
]))
NEW_NUMBER = "+60 11-0000 1234"


def by_text(out, needle):
    return next(m for m in out["messages"] if needle in m["text"])


def test_new_number_then_money_links_both_messages():
    out = analyse_chat(EARLY
        + f"06/12/2026, 09:10 - {NEW_NUMBER}: Hi Ma, it's me Ben, using my friend's phone\n"
        + "06/12/2026, 09:11 - Mum: Oh ok Ben\n"
        + f"06/12/2026, 09:14 - {NEW_NUMBER}: Ma can help pay my rent first? Account 5123 4567 8901\n")
    claim, ask = by_text(out, "friend's phone"), by_text(out, "rent")
    assert ask["color"] == "red"
    assert claim["level"] == "danger"
    assert ask["linked"] == [claim["index"]] and claim["linked"] == [ask["index"]]
    assert ask["reasons"][0]["type"] == "linked_messages"
    assert "09:10" in ask["reasons"][0]["explanation"]
    # evidence is text from the message itself, so the page can highlight it
    for m in (claim, ask):
        assert all(r["evidence"] in m["text"] for r in m["reasons"])
    # the reply and rescue steps follow the scam's own type, not "linked"
    assert ask["replies"]["en"] and ask["rescue_steps"]["en"]


def test_money_from_a_different_sender_is_not_linked():
    out = analyse_chat(EARLY
        + f"06/12/2026, 09:10 - {NEW_NUMBER}: Hi Ma, this is my new number, save it\n"
        + "06/12/2026, 09:14 - Dad: Can help pay my rent first? I pay you back\n")
    assert by_text(out, "rent")["linked"] == []


def test_first_message_new_number_claim_is_raised():
    alone = check("Hi Ma, this is my new number, save it")["score"]
    out = analyse_chat(EARLY + f"06/12/2026, 09:10 - {NEW_NUMBER}: Hi Ma, this is my new number, save it\n")
    m = by_text(out, "new number")
    assert m["score"] > alone
    assert m["reasons"][0]["type"] == "linked_messages"


def test_number_from_a_scam_is_flagged_where_it_appears_again():
    out = analyse_chat(EARLY
        + "06/12/2026, 10:00 - Uncle Leo: GUARANTEED 30% monthly returns, no risk. WhatsApp Mr Taylor 012-000 8888\n"
        + "06/12/2026, 10:30 - Aunt Sarah: My friend says call 012-000 8888 to join, anyone tried?\n"
        + "06/12/2026, 11:00 - Anne: Hati-hati semua, ada scam guna nombor 012-000 8888. Jangan layan!\n")
    scam, again, warning = by_text(out, "GUARANTEED"), by_text(out, "anyone tried"), by_text(out, "Hati-hati")
    assert again["level"] != "safe"
    assert again["linked"] == [scam["index"]]
    assert again["reasons"][0]["evidence"] == "012-000 8888"
    assert warning["warning"] is True and warning["level"] == "safe" and warning["linked"] == []


def test_sample_chat_shows_linked_scams_and_a_safe_warning():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / "sample_data" / "family_chat_android.txt").read_text(encoding="utf-8")
    out = analyse_chat(text)
    assert out["total_messages"] == 322
    assert out["flagged_count"] == 12
    assert not any(m["warning"] for m in out["messages"] if m["level"] != "safe")
    # the split "new number" + rent scam
    claim, rent = by_text(out, "using my friend's phone"), by_text(out, "help pay my rent")
    assert rent["color"] == "red" and rent["linked"] == [claim["index"]]
    assert claim["level"] == "danger" and claim["linked"] == [rent["index"]]
    # the reused investment-scam number
    again, scam = by_text(out, "anyone tried"), by_text(out, "VIP Investment")
    assert again["level"] != "safe" and again["linked"] == [scam["index"]]
    # Anne's scam warning stays quiet
    warning = by_text(out, "Hati-hati everyone")
    assert warning["warning"] is True and warning["level"] == "safe"


# ------------------------------------------------------------------ labelled test set
def test_labelled_set_scores_do_not_get_worse():
    """The rules were tuned on this set, so it guards against regressions only; it is not
    an honest accuracy figure. The local model is trained without it here: 100% caught,
    6.7% false alarms when the model was added."""
    from detector.evaluate import evaluate, load_labelled
    r = evaluate(load_labelled(), measured_file="labelled_messages.json")
    assert r["scams"] >= 70 and r["safe"] >= 70
    assert r["catch_rate"] >= 97.0, r["mistakes"]
    assert r["false_alarm_rate"] <= 7.0, r["mistakes"]


# ------------------------------------------------------------------ scam types added after the first evaluation
@pytest.mark.parametrize("text", [
    "Grandpa it's me, I had a small accident and I'm at the hospital, my wallet is gone. Can you transfer RM900 to my friend's account? Explain later",
    "Ma I'm stranded at the airport in Bangkok, my card is not working. Please send RM1,500, I'll pay you back when I come back",
    "Hello my love, I am an offshore engineer in the North Sea. I have a parcel of gold to send you but customs need RM2,000 clearance first",
    "Darling, immigration requires me to pay a release fee before I can fly to KL. Help me just this one time",
    "Tuan, saman trafik tertunggak RM300. Jelaskan hari ini atau anda akan ditangkap. Bayar di jpj-saman.xyz",
    "This is the magistrate court. You have an outstanding summons, settle immediately or you will be arrested",
    "Your WhatsApp account will be deleted in 24 hours. Reply with the 6 digit code sent to your phone",
    "Sorry I sent my verification code to your number by mistake, can you send it back to me?",
    "Eh tolong bagi kod yang masuk tadi, tersalah hantar",
    "My colleague invested RM1,000 and withdrew RM4,000 after two weeks. Admin only accepts 20 members per round",
    "Robot trading app, never lose, I already got back 5x my money, you want link?",
    "Earn RM50 per review! Just like videos on TikTok for our clients. Simple tasks, paid daily",
    "Online task job: rate products on Shopee and earn commission, RM100 per order completed",
    "Kalau tak bayar hutang hari ni kami akan datang rumah kau malam ni",
    "Pay your debt today or we will come to your office and tell your boss",
    "Confirm legit bro, put RM1k get back RM3k in 7 days, no tipu one",
])
def test_more_scam_types_are_flagged(text):
    m = check(text)
    assert m["level"] != "safe" and m["warning"] is False, (text, m["score"])


@pytest.mark.parametrize("text", [
    "Dad is in the hospital for a check-up, visiting hours are 6-8pm",
    "My card is not working at the petrol station, so weird. Will call the bank",
    "Bought new badminton court shoes, the tennis court near us closed",
    "I'm looking for a part-time job near Bangsar, anyone hiring?",
    "Already paid the registration fee for the marathon, see you all there!",
    "Paid the RM1.50 delivery fee on Shopee checkout, arriving Thursday",
    "My account was suspended on Instagram for no reason lol, appealed already",
    "I forgot my password again, had to reset it",
    "Selected as class monitor this year, so proud of Adam",
    "Won the lucky draw at the CNY dinner, got an air fryer!",
    "Remember banks will never ask for your OTP. If someone calls asking, hang up",
    "The court case for the land is finally settled, thank God",
    "Simple tasks for today: groceries, laundry, pick up the kids",
    "Got back double the points from the 11.11 sale lol",
    "Explain later, driving now",
    "My daughter is stuck at the airport because the flight is delayed 3 hours",
    "The new trading app my bank launched has nicer charts",
    "Remember to pay the delivery fee when the furniture arrives",
    pytest.param("I sent the photos to you by mistake, meant for Anne",
                 marks=pytest.mark.xfail(reason="known false alarm from the local model", strict=True)),
    "Sweetheart, dinner is ready",
    "Bayar hutang kat Uncle Leo dah settle ke?",
])
def test_more_everyday_messages_stay_safe(text):
    assert check(text)["level"] == "safe", (text, check(text)["reasons"])


def test_clean_up_keeps_amounts_like_rm1k():
    assert clean_text("put RM1k get back RM3k") == "put RM1k get back RM3k"


# ------------------------------------------------------------------ scams split into quick pieces
def burst_chat(rows):
    return "".join(f"06/12/2026, {t} - {who}: {txt}\n" for t, who, txt in rows)


def test_word_by_word_money_request_is_read_together():
    words = ["hi", "mom", "can", "you", "pay", "me", "500", "rm"]
    out = analyse_chat(burst_chat([(f"09:0{i // 3}", NEW_NUMBER, w) for i, w in enumerate(words)]))
    assert out["flagged_count"] == len(words)
    for m in out["messages"]:
        assert m["level"] != "safe"
        assert len(m["linked"]) == len(words) - 1
        assert m["reasons"][0]["type"] == "linked_messages"
        assert "hi mom can you pay me 500 rm" in m["reasons"][0]["explanation"]


def test_two_texts_are_read_together():
    out = analyse_chat(burst_chat([("09:00", NEW_NUMBER, "hi mom can you pay"), ("09:01", NEW_NUMBER, "500 rm")]))
    assert [m["level"] for m in out["messages"]] == ["watch", "watch"]
    assert out["messages"][0]["linked"] == [out["messages"][1]["index"]]


def test_new_number_then_money_in_pieces_is_red():
    out = analyse_chat(burst_chat([("09:00", NEW_NUMBER, "Hi Ma this is my new number"), ("09:00", NEW_NUMBER, "can transfer"),
                                   ("09:01", NEW_NUMBER, "RM800"), ("09:01", NEW_NUMBER, "to 5123 4567 8901")]))
    assert all(m["color"] == "red" for m in out["messages"])


@pytest.mark.parametrize("rows", [
    [("09:00", NEW_NUMBER, "hi mom can you pay"), ("09:00", "Mum", "who is this?"), ("09:01", NEW_NUMBER, "500 rm")],
    [("09:00", NEW_NUMBER, "hi mom can you pay"), ("09:10", NEW_NUMBER, "500 rm")],
    [("19:00", "Dad", "ok"), ("19:00", "Dad", "dinner at 8"), ("19:01", "Dad", "bring the cake"), ("19:01", "Dad", "I pay for the durian")],
    [("07:05", "Grandma", "<Media omitted>"), ("07:05", "Grandma", "Good morning everybody")],
])
def test_pieces_are_not_joined_when_interrupted_slow_or_harmless(rows):
    assert analyse_chat(burst_chat(rows))["flagged_count"] == 0
