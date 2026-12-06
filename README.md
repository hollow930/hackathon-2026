# Bising — spot the scam in any group chat

> *Bising* (Malay: "noisy"). Family WhatsApp groups are full of noise: good-morning flowers,
> food photos, birthday wishes. Somewhere in that noise is the one message that empties
> Grandma's bank account. Bising finds the signal.

**Live demo:** https://hriday247.pythonanywhere.com

![Bising: 322 family messages, 10 need attention, with the colour key (8 very likely, 1 likely, 1 possible). The linked "it's me Ben, using my friend's phone" and "can help pay my rent" scam is visible, and Grandma's Wedding_Invitation.apk is open with why it was flagged and a kind reply in EN / BM / 中文](docs/screenshot.png)

## The problem

Scammers in Malaysia target people through the group chats they trust most, and hit older
people hardest in the family group chat:
fake wedding invitations that are really `.apk` malware, Pos Laju "unpaid fee" links,
LHDN "tax refund" pages, "guaranteed returns" investment groups, and Macau-scam calls
pretending to be PDRM. These messages often get *forwarded by a grandparent who trusts
them*, hidden among hundreds of harmless messages.

Younger relatives want to help, but:

- they can't read every message in a busy group,
- they don't always know *why* something is a scam, and
- correcting an elder in front of the whole family is awkward.

## What Bising does

1. **Upload** a WhatsApp chat export (`.txt`, Android or iOS format), or use
   **Or paste one suspicious message** → **Check message** for a single message you're unsure about.
2. **The noise fades.** Harmless messages go grey, and each risky one gets a
   **scam probability** with a colour key:
   - 🟡 **Yellow:** be careful, something looks off
   - 🟠 **Orange:** likely a scam
   - 🔴 **Red:** almost certainly a scam
   A summary panel lists the scams found ("10 possible scams in 322 messages") and the
   chat opens at the first one.
3. **Click a flagged message** (or one in the summary) to see plain-language reasons,
   e.g. "This file ends in .apk and can install a hidden app."
4. **Copy a polite reply** in English, Bahasa Melayu or 中文, written the way a
   grandchild would gently warn an elder without embarrassing anyone. Tap
   **🔊 Read aloud** to hear it, for relatives who find small text hard to read.
   **🖼️ Warn the group:** one click turns a flagged scam into a picture ("⚠️ This is a scam",
   why, and what to do) in EN / BM / 中文, ready to post back into the chat. Links are taken
   out of the picture so nobody types them in.
5. **Check numbers.** Extracted phone numbers and bank accounts link straight to
   [Semak Mule](https://semakmule.rmp.gov.my) (PDRM's mule-account checker).
6. **Already clicked or paid?** Each scam type has its own **rescue steps** in all
   three languages. For example, for an `.apk`: turn on airplane mode, don't open
   banking apps, call the bank on the number on the back of your card, then
   **NSRC 997** (24 hours).
7. **🎯 Test yourself: spot the scam.** A 10-question practice round: real-looking
   messages, you guess *scam* or *safe*, and Bising explains each answer. It's a gentle way to teach the
   whole family the warning signs.

### Reads the whole conversation, not one message at a time

- **Connects scams spread over several messages.** A new number says *"Hi Grandma, it's me
  Ben, using my friend's phone"*, and a few messages later the same number asks *"can help
  pay my rent first? RM800"*. Each message alone looks mild; together they're a classic
  "new number" scam. Bising links them, turns the money request red, and shows you the
  earlier message.
- **Reads messages sent in quick pieces together.** Scammers split a request to slip past
  checks: *"hi"* / *"mom"* / *"can you pay"* / *"500 rm"*. When one sender fires off pieces
  within two minutes and nobody else replies, Bising reads them as one message and flags
  every piece.
- **Spots reused scam numbers.** If a phone number or bank account from a scam shows up
  again (*"my friend says call 012-000 8888 to join"*), that message is flagged and linked
  to the original scam.
- **Ignores scam warnings.** When family members warn each other (*"Hati-hati everyone,
  there's a scam pretending to be Pos Laju… Don't click!"*), Bising recognises it as a
  warning and leaves it grey instead of raising a false alarm.

### What it looks for

Tuned for the scams Malaysian families actually see, in English, BM and 中文:

- Lookalike, shortened, unknown and raw-IP links, punycode, risky domains (`.top`, `.xyz`, `.click` …)
- `.apk` files or links (always treated as danger), e.g. fake wedding invitations
- Urgency words (*urgent*, *segera*, *akaun dibekukan*, 紧急 …)
- Impersonation of PDRM, LHDN, Bank Negara, Pos Laju, banks, courts (Macau scams), and of
  family on a "new number"
- Requests for money, TAC / OTP / PIN or deposits
- Investment and crypto/USDT bait ("guaranteed returns"), prizes, fake government aid and
  scholarships with a "processing fee", customs or parcel fees, easy-money part-time jobs,
  fake account / Touch 'n Go / subscription alerts, and threats

### How well it works

We measured Bising honestly. Rules alone missed most new scam wording, so we added a
small local model.

**Final result, on the holdout test** ([`labelled_holdout.json`](sample_data/labelled_holdout.json):
25 scams + 25 normal messages written blind by a teammate, never seen while building the
rules, never used to train the model, and run once):

| Detector | Scams caught | False alarms on normal messages |
|---|---|---|
| Rules alone | 21 of 25 (84%) | 0 of 25 (0%) |
| **Rules + small local model** | **23 of 25 (92%)** | **2 of 25 (8%)** |

The two scams it missed: a "Bukit Aman inspector" money-laundering call, and a "church friend"
asking you to forward an SMS code. The two false alarms: a reminder to pay RM50 for kenduri
food, and cheap durian at RM15 per kg.

Earlier, on a harder fresh set ([`labelled_fresh.json`](sample_data/labelled_fresh.json),
50 messages written in wording far from our rules; model trained without them), rules alone
caught only 5 of 25 scams and rules + model caught 22 of 25, with 4 of 25 false alarms. We
had looked at that set while building the model, so the holdout above is the number we quote.
How much the model adds depends on how unusual the wording is.

What the model changed: rules only match phrases they were written for, so a scam in new
wording (zakat refunds, phone-line cut-offs, gambling tips, "your son is detained") used to
slip through. The model learns how scam messages *read* in general, so it catches many of
those. The cost is some extra false alarms, mostly on normal messages that talk about
money, bills or banks. That's why the model can only raise a message to yellow
("possible scam") on its own, never to red, and every reason you see still comes from the
rules.

The tuned set ([`labelled_messages.json`](sample_data/labelled_messages.json), 76 scams +
75 normal) passes 100%, but that's **not** an accuracy figure: we built the rules while
looking at those exact messages. It's kept as a check that changes don't break anything.

Run it yourself:

```bash
python -m detector.evaluate                                     # the tuned set
python -m detector.evaluate sample_data/labelled_fresh.json     # fresh messages
python -m detector.evaluate sample_data/labelled_holdout.json   # the final, honest test (already run once)
```

### Under the hood

- **Rules** (`detector/rules.py`): warning signs with points, in EN / BM / 中文, plus
  conversation checks (`detector/conversation.py`).
- **Small local model** (`detector/model.py`): a logistic regression over word pieces
  (words, word pairs, 3-letter chunks, Chinese character pairs), trained on our synthetic
  labelled examples when the app starts. It's **plain Python with no extra libraries, runs
  locally on the Bising server, and sends nothing anywhere.** No AI service or API is used.
- **Flask** web app with vanilla JS/CSS, served by gunicorn or PythonAnywhere.

## Run it locally

Needs Python 3.10+.

```bash
git clone https://github.com/hollow930/hackathon-2026.git
cd hackathon-2026
python -m venv venv

# activate the virtual environment
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS / Linux

pip install -r requirements.txt
flask --app app run
```

Open http://127.0.0.1:5000 and click **Try a sample family chat**, or upload your own export
(WhatsApp → group → ⋮ → More → Export chat → *Without media*).

Sample chats live in [`sample_data/`](sample_data/):

| File | What it is |
|------|------------|
| `family_chat_android.txt` | ~320 messages, Android format, hidden scams in red, orange and yellow, including a "new number" scam split over several messages, a reused scam number, and a scam warning that should stay safe |
| `family_chat_ios.txt` | ~60 messages, iOS format, 2 scams |
| `clean_chat.txt` | ~75 harmless messages (tests for false alarms) |
| `labelled_messages.json` | 151 single messages labelled `scam` / `safe` with a category; the rules were tuned on these |
| `labelled_fresh.json` | 50 single messages written without looking at the rules, for an honest accuracy check |
| `labelled_holdout.json` | 50 messages written blind by a teammate; never trained on, run once for the final number |

## Deployment (PythonAnywhere, free)

The live demo runs on a free [PythonAnywhere](https://www.pythonanywhere.com) account
(no card needed). Render's free plan asked for payment, so `Procfile` / `render.yaml` are
kept only as an alternative.

**Update the live site after something is merged into `main`:**

1. Log in to PythonAnywhere → **Consoles** → open a **Bash** console and run:
   ```bash
   cd ~/hackathon-2026 && git pull
   source venv/bin/activate && pip install -r requirements.txt   # only if requirements.txt changed
   ```
2. **Web** tab → click the green **Reload** button.
3. Check https://hriday247.pythonanywhere.com/analyse/sample returns JSON, then the home page.

**Keep it running:** free sites stop after one month. On the **Web** tab, click
**Run until 1 month from today** before the date shown (and before judging day).

**Something broken?** **Web** tab → **Log files** → **Error log** (newest errors at the bottom).

<details>
<summary>First-time setup (already done, for reference)</summary>

1. Bash console:
   ```bash
   git clone https://github.com/hollow930/hackathon-2026.git
   cd hackathon-2026
   python3.12 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```
2. **Web** → **Add a new web app** → **Manual configuration** → **Python 3.12**.
3. Set **Source code** and **Working directory** to `/home/hriday247/hackathon-2026`,
   and **Virtualenv** to `/home/hriday247/hackathon-2026/venv`.
4. Replace the **WSGI configuration file** contents with:
   ```python
   import sys
   path = '/home/hriday247/hackathon-2026'
   if path not in sys.path:
       sys.path.insert(0, path)
   from app import app as application
   ```
5. Save, then **Reload**.

</details>

## Privacy

- Your chat is processed **in memory only**. It is **never saved to disk, stored in a
  database or written to logs**.
- No account, no tracking, no AI service: the chat never leaves the Bising server.
- The scam-wording model runs **locally in plain Python** on the same server. Your messages
  are only scored, never used for training, and nothing is sent anywhere.
- All sample data is **synthetic**. Every person, phone number, bank account and link in
  it is made up.

## Limitations

- Detection is **rules plus a small local model**. On our blind holdout test it caught 23 of
  25 scams and wrongly flagged 2 of 25 normal messages (see *How well it works*); on a harder
  set with unusual wording it flagged 4 of 25 normal messages. It can still miss scams and flag harmless money talk. Treat it as a second pair
  of eyes, not a guarantee.
- The model learned from a few hundred synthetic examples, not real chats, so its idea of
  "scam wording" is limited to what we wrote.
- Pieces of a split-up message are only joined when nobody else replies in between.
- It reads exported text only: it can't see images, voice notes or the contents of links.
- Rules are tuned for Malaysian scams in English, Bahasa Melayu and Chinese.
- Upload limit is 2 MB per chat.

## Team

| Name | Role |
|------|------|
| **Shahad** | Backend: Flask app, chat parser, detection rules, tests |
| **Aruba** | Frontend: upload page, noise-to-signal timeline, message detail panel |
| **Hriday** | Sample data, reply templates, docs, deployment, pitch |
| **Fatima** | Idea generation, and testing and verifying each build |

## Credits

- **[Flask](https://flask.palletsprojects.com/)**: web framework (BSD-3-Clause)
- **[Jinja](https://jinja.palletsprojects.com/)** and **[Werkzeug](https://werkzeug.palletsprojects.com/)**: templating and HTTP, installed with Flask
- **[gunicorn](https://gunicorn.org/)**: production web server (MIT)
- **[pytest](https://pytest.org/)**: testing (MIT)
- **[PythonAnywhere](https://www.pythonanywhere.com/)**: hosting
- **[Semak Mule](https://semakmule.rmp.gov.my)** (PDRM) and the **NSRC 997** hotline: the
  official help Bising points people to
- **[Claude Code](https://claude.com/claude-code)** by Anthropic: AI coding assistant
  used to help write code, sample data, reply templates and documentation
- **Synthetic data:** all chats, names, phone numbers (012-000 xxxx style), bank accounts
  and links in `sample_data/` are fictional and created for testing.

Built for Hackathon 2026 — theme: *Signal in the noise*.
