# CLAUDE.md — Bising

## What we're building
**Bising** — spot the scam in any group chat.
Theme: "Signal in the noise" — build a tool that helps someone spot, understand or respond to a security risk.
Users: anyone in a WhatsApp group (family, friends, neighbours, work) in Malaysia; our main story is
young adults protecting older relatives in the family group.
Flow: upload a WhatsApp chat export → most messages fade out as noise → risky ones are highlighted →
click one to see plain-English reasons → copy a polite reply (EN / BM / 中文) → check numbers on Semak Mule.

## Stack
- Python 3 + Flask, Jinja templates, vanilla JS/CSS (no build step)
- Dependencies installed in a local `venv/` (git-ignored)
- No database. Deploy on Render with gunicorn (`gunicorn app:app`)
- Rule-based detection plus a small local model (detector/model.py, plain Python, trained on
  sample_data at startup). No paid AI API, no extra libraries, nothing sent anywhere.

## Privacy
- Uploaded chats are processed in memory and NEVER saved to disk or logged.
- Use only synthetic sample data. No real people, phone numbers or bank accounts.

## Layout
- `app.py` — Flask app (named `app`)
- `detector/parser.py` — WhatsApp export parser (Android + iOS formats)
- `detector/rules.py` — detection signals and scoring
- `detector/model.py` — small local model ("reads like a scam"), plain Python, trained at startup
- `detector/conversation.py` — links messages across the chat (new number + money, bursts, reused numbers)
- `detector/evaluate.py` — `python -m detector.evaluate [file]` measures accuracy on labelled messages
- `detector/replies.py` — builds EN/BM/中文 replies from templates
- `detector/reply_templates.json` — reply text per reason type
- `templates/`, `static/` — frontend
- `sample_data/` — synthetic chats
- `tests/` — pytest
- `pitch/` — pitch outline and demo script

## API contract (do not change without telling the team)
POST /analyse  (multipart file field "chat", max 2 MB)
GET  /analyse/sample  → same JSON, using sample_data/family_chat_android.txt
POST /analyse/text    (JSON {"text": str}, max 5,000 characters) → same JSON. Pasted WhatsApp
                      export lines are parsed as a chat; anything else is one message with
                      sender "Pasted message" and time "".

Response:
{
  "total_messages": int,
  "flagged_count": int,
  "messages": [
    {
      "index": int,
      "time": str,
      "sender": str,
      "text": str,
      "score": 0-100,
      "probability": 0-99,           (% likely to be a scam; the score, capped at 99)
      "color": "none" | "yellow" | "orange" | "red",
      "level": "safe" | "watch" | "danger",
      "reasons": [ { "type": str, "evidence": str, "explanation": str } ],
      "extracted": { "phones": [str], "accounts": [str], "links": [str] },
      "replies": { "en": str, "ms": str, "zh": str },
      "rescue_steps": { "en": [str], "ms": [str], "zh": [str] }   (what to do if already clicked
                      or paid; from detector/rescue_steps.json; empty lists for safe messages)
      "warning": bool,               (true when the message warns people ABOUT a scam, e.g.
                      "hati-hati, scam!"; such messages are kept safe)
      "linked": [int]                (indexes of other messages in the same scam, e.g. "new number"
                      then a money request from the same sender; empty for safe messages)
    }
  ]
}

Levels: danger >= 60, watch 30–59, safe < 30.
Colours: red >= 80 (very likely scam), orange 60–79 (likely), yellow 30–59 (possible), none < 30.
Reason types: link_lookalike, link_shortener, link_risky_tld, link_unknown, apk, urgency, impersonation,
money_request, investment, prize_offer, job_offer, account_alert, threat, linked_messages, sounds_like_scam
(linked_messages = part of a scam spread over several messages; detector/conversation.py.
sounds_like_scam = the local model thinks the wording reads like a scam; its evidence is "".
On its own it lifts a message to yellow at most, never orange or red.)

## Detection signals
- Lookalike / shortened links, raw IP links, punycode (xn--), risky TLDs (.top .xyz .click .icu .shop .live)
- .apk attachments or links (always danger)
- Urgency words in EN / BM / 中文 (urgent, segera, akaun dibekukan, 紧急, 马上 …)
- Impersonation: PDRM, polis, LHDN, Bank Negara, Pos Laju, Maybank, CIMB, mahkamah/court, Macau
- Impersonation of family: "this is my new number", "my phone broke", "it's your daughter"
- Money / credential requests: "send me RM…", "borrow RM…", processing/registration fees, TAC, OTP, PIN, password, banking details
- Investment promises: guaranteed returns, risk-free, "up to 300%"
- Prize / freebie bait: "you've been selected", "claim at…", free points, fully funded scholarship
- Job scams: part-time job, "earn RM300 daily", no experience / no interview
- Fake account or delivery alerts: security alert, unusual login, account suspended, payment failed, update your details
- Threats / blackmail: "we know what you did", "or we will tell…"
- Links on unknown sites, or with words like "verify" / "rewards" in the website name
- Malaysian scam types: fake government aid (STR, Sumbangan Tunai), customs fees, crypto/USDT groups,
  Touch 'n Go / Shopee refunds, requests for MyKad photos, Manglish money promises ("put 5k get back 15k")
- Text is cleaned first: "S E G E R A" -> "SEGERA", "d1bekukan" -> "dibekukan"
- Warnings about scams (scam / beware / hati-hati / jangan klik / 小心) are kept safe, unless they still
  carry a real scam link, an .apk, a bank account or a money request
- Across the chat: "new number" then money from the same sender, a sender's first message being a
  "new number" claim, and phone/account numbers that also appear in a likely scam

## Response guidance shown to users
- Check extracted phone numbers / bank accounts on Semak Mule: https://semakmule.rmp.gov.my
- Already clicked or paid? Call NSRC 997 immediately (24 hours) and contact your bank.

## Team, branches and file ownership
| Branch     | Owner      | Files |
|------------|------------|-------|
| `backend`  | Shahad     | app.py, requirements.txt, detector/*.py, tests/ |
| `frontend` | Aruba  | templates/, static/ |
| `extras`   | Hriday | sample_data/, detector/reply_templates.json, README.md, render.yaml, Procfile, pitch/ |

- Only edit files your branch owns. If you need a change in someone else's files, ask them.
- Never commit directly to `main`. Only Shahad merges into `main` (about once an hour).
- Commit after each working piece with a clear message, and push your branch.
- Before starting new work: `git fetch origin` and merge `origin/main` into your branch.

## Rules
- **Never commit `.env` or any API keys, tokens, or secrets.** Load them from environment variables (e.g. via `python-dotenv`), never hard-code them.
- Before committing, check `git status` / `git diff --cached` to make sure no secrets are staged.
- Keep `.gitignore` covering `.env`, `venv/` and `__pycache__/`.
- The repo is PUBLIC — assume anything committed is visible to everyone.
- Credit all libraries and AI tools (including Claude Code) in README.md.
- Keep explanations shown to users in plain, non-technical language.
