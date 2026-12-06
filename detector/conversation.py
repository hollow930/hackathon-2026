"""Look across the whole chat, not one message at a time.

Real scams play out over a conversation. After every message has been scored
on its own (detector.rules.score_message), this module links messages that
belong together and raises their scores:

1. "New number" then money: a sender claims to be family on a new number, and
   within the next few of their messages asks for money or sends a bank
   account. Both messages are linked; the money message is pushed to red.
2. First message is a "new number" claim: the sender has never written in this
   chat before, and their first message claims to be family.
3. Repeated numbers: a phone or bank account number from a likely scam shows
   up again in another message. That message is flagged and linked too.

Linked messages get a "linked_messages" reason and each other's indexes in
"linked". Messages that warn about scams are left alone.
"""
import re

LINKED = "linked_messages"
NEW_NUMBER_THEN_MONEY = 50   # added to the money message
CLAIM_THEN_MONEY = 25        # added to the earlier "new number" message
FIRST_MESSAGE_CLAIM = 15     # first ever message from this sender is a "new number" claim
REPEATED_NUMBER = 35         # a number already used in a likely scam
FOLLOW_UP_WINDOW = 25        # how many messages later a money ask still counts as a follow-up
LIKELY_SCAM = 60             # score that makes a message's numbers "scam numbers"
MIN_EARLIER_MESSAGES = 5     # only call a sender "new" if the chat had started before them


def _short_time(time: str) -> str:
    """'06/12/2026, 08:15' -> '08:15' (or the whole value if it has no comma)."""
    return time.split(", ")[-1] if time else ""


def _when(message: dict) -> str:
    t = _short_time(message.get("time", ""))
    return f" at {t}" if t else ""


def _evidence(result: dict, prefer: tuple) -> str:
    """Text from THIS message to highlight: the evidence of one of its own reasons."""
    for kind in prefer:
        for r in result["reasons"]:
            if r["type"] == kind:
                return r["evidence"]
    ex = result["extracted"]
    for key in ("accounts", "phones", "links"):
        if ex[key]:
            return ex[key][0]
    return result["reasons"][0]["evidence"] if result["reasons"] else ""


def _digits(number: str) -> str:
    d = re.sub(r"\D", "", number)
    return "0" + d[2:] if d.startswith("60") else d  # +6012... and 012... are the same phone


def _link(results, k, others, weight, evidence, explanation):
    res = results[k]
    linked = res.setdefault("linked", [])
    for o in others:
        if o != k and o not in linked:
            linked.append(o)
    linked.sort()
    current = next((r for r in res["reasons"] if r["type"] == LINKED), None)
    previous = res.get("_linked_weight", 0)
    if current is None or weight > previous:
        if current is not None:
            res["reasons"].remove(current)
        # shown first: "these messages belong together" is the strongest clue
        res["reasons"].insert(0, {"type": LINKED, "evidence": evidence, "explanation": explanation})
        res["score"] = min(100, res["score"] - previous + weight)
        res["_linked_weight"] = weight


def link_messages(messages: list[dict], results: list[dict]) -> None:
    """Add cross-message reasons to `results` (score_message outputs, same order as `messages`)."""
    n = len(messages)
    for res in results:
        res.setdefault("linked", [])
    active = [not r.get("warning") for r in results]

    # 1 + 2: "new number" claims
    first_seen: dict[str, int] = {}
    for i, m in enumerate(messages):
        first_seen.setdefault(m["sender"], i)
    for i, m in enumerate(messages):
        res = results[i]
        if not (active[i] and res.get("family_claim")):
            continue
        sender = m["sender"]
        claim_ev = _evidence(res, ("impersonation",))
        if first_seen[sender] == i and i >= MIN_EARLIER_MESSAGES:
            _link(results, i, [], FIRST_MESSAGE_CLAIM, claim_ev,
                  f"This is the first message from {sender} in this chat, and it claims to be family "
                  "on a new number. Call the person on the number you already know to check.")
        for j in range(i + 1, min(n, i + 1 + FOLLOW_UP_WINDOW)):
            if messages[j]["sender"] != sender or not active[j]:
                continue
            later = results[j]
            if not (later.get("money_ask") or later["extracted"]["accounts"]):
                continue
            _link(results, j, [i], NEW_NUMBER_THEN_MONEY, _evidence(later, ("money_request",)),
                  f"Earlier{_when(m)}, {sender} said they have a new number. Now they are asking for money. "
                  "That is exactly how \"new number\" scams work: call them on their old number first.")
            _link(results, i, [j], CLAIM_THEN_MONEY, claim_ev,
                  f"A few messages later{_when(messages[j])}, {sender} asks for money. A \"new number\" "
                  "followed by a money request is a classic scam.")
            break

    # 3: numbers that also appear in a likely scam
    where: dict[str, list[int]] = {}
    shown: dict[str, str] = {}
    for i, res in enumerate(results):
        if not active[i]:
            continue
        for num in res["extracted"]["phones"] + res["extracted"]["accounts"]:
            key = _digits(num)
            if len(key) < 9:
                continue
            if i not in where.setdefault(key, []):
                where[key].append(i)
            shown.setdefault(f"{key}:{i}", num)
    for key, idxs in where.items():
        if len(idxs) < 2:
            continue
        scams = [i for i in idxs if results[i]["score"] >= LIKELY_SCAM]
        if not scams:
            continue
        for k in idxs:
            others = [i for i in idxs if i != k]
            if k in scams:
                # already flagged: just point at the other messages
                for o in others:
                    if o not in results[k]["linked"]:
                        results[k]["linked"].append(o)
                results[k]["linked"].sort()
                continue
            src = messages[scams[0]]
            _link(results, k, others, REPEATED_NUMBER, shown[f"{key}:{k}"],
                  f"This number also appears in a message that looks like a scam (sent{_when(src)} by "
                  f"{src['sender']}). Don't call, pay or save it until you've checked it on Semak Mule.")
