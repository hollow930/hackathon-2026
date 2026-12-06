# Bising — Pitch & Demo Script

Theme: **Signal in the noise** · Total: **4:00**

**Slides:** the Bising pitch deck (web slides, link in the team chat). 11 slides with short speaker
notes, built around what makes Bising different from other scam alerts:
cover → hook → problem → **what makes Bising different** (comparison) → #1 finds it for you →
#2 reads the conversation → #3 helps you respond → #4 a small local model that keeps learning →
blind test → vision: built into WhatsApp or any chat app → close. The slides take about 2 minutes,
leaving time for the live demo. Team: Shahad, Aruba, Hriday, Fatima.

Setup before going on stage: app open on the live URL (fallback: `flask --app app run`
on a laptop), `sample_data/family_chat_android.txt` ready to upload, browser zoom 125%,
phone on silent. Have a backup screen recording of the demo in case Wi-Fi fails.

---

## 1. Hook (0:00 – 0:30)

*(Slide 2: a WhatsApp bubble from "Grandma": `Wedding_Invitation.apk`)*

> "Imagine your grandma forwards this to the family group: a wedding invitation. She
> thinks it's from a cousin. It isn't a card. It's an app that, once installed, can read
> her bank SMS codes and empty her account.
>
> She didn't do anything wrong. She did what grandparents do: she shared it with family."

*(Only tell it as "my grandma" if it really happened to one of us.)*

## 2. Problem (0:30 – 1:00)

> "In just the first eleven months of 2025, Malaysians lost **more than RM2.7 billion** to
> online scams: over 67,000 police cases. The two biggest kinds are fake investments
> and Macau-style calls pretending to be police or banks, exactly the messages that
> end up in family groups. And only about 3 in 10 victims are estimated to report it at all.
>
> *(Sources: PDRM/CCID via Bernama, Dec 2025; BusinessToday, Dec 2025. A full-year 2025
> figure of RM2.97 billion was reported in June 2026. Use it only after confirming it on
> an official PDRM page.)*
>
> The scam message doesn't arrive alone. It arrives in a family group with 300 other
> messages: good-morning flowers, nasi lemak photos, birthday wishes. The younger people
> who *could* spot it don't read every message, don't always know *why* it's dangerous,
> and don't want to embarrass Grandma in front of everyone."

> "So we built **Bising**: it spots the scam in any group chat, starting with the one that matters most, the family group."

## 3. Live demo (1:00 – 3:00)

| Time | Do | Say |
|------|----|-----|
| 1:00 | Show the home page, click **Try a sample family chat** | "Export the family chat from WhatsApp, *without media*, and drop it in. Here's one: a month of a real-looking family group, 300+ messages of good-mornings, food photos and birthday plans." |
| 1:10 | Results load: noise fades. Point at the **colour key**, then the summary panel on the right ("10 possible scams in 322 messages") | "Watch the noise fade. What's left is the signal: 10 possible scams in 322 messages, each with a scam probability. Yellow means be careful, orange is likely a scam, red is almost certain." |
| 1:25 | Click Grandma's `Wedding_Invitation.apk` in the summary list | "Here's Grandma's wedding card. Bising explains in plain words: *this is an .apk file; it can install a hidden app that steals bank details.*" |
| 1:40 | Reply opens in **EN**; switch to **BM**, click **🔊 Read aloud** (let it play ~5 s), then **Copy** | "Now the hard part: telling Grandma without making her feel bad. Bising writes a gentle reply in English, Malay or Chinese, whichever she reads best, and can read it aloud for relatives who struggle with small text." |
| 1:50 | Scroll to **🖼️ Warn the group** → **Make a warning picture** (in BM, since that tab is open) | "Or warn everyone at once: one tap makes a picture, 'Ini scam', with the reasons and what to do, ready to post in the group. The link is taken out so nobody types it in." |
| 1:58 | Scroll to **Already clicked or paid?** | "And if she already tapped it? Step-by-step rescue: airplane mode, don't open banking apps, call the bank on the number on the back of your card, then NSRC 997." |
| 2:05 | Click **← All scams found**, then the **"Grandma can help pay my rent first? RM800…"** entry (15/11, from +60 11-0000 1234). Point at the reason that links it to the earlier **"it's me Ben, using my friend's phone"** message | "On its own, 'can you help pay my rent' could be anyone. But Bising reads the whole conversation, not one message at a time: an hour earlier this *new* number claimed to be Ben. 'New number', then money: that's the scam. And the real Ben replies right after: it wasn't him." |
| 2:20 | Click the red PDRM message → **Semak Mule** | "This one pretends to be PDRM and gives a 'safe account'. One click checks the account on PDRM's Semak Mule." |
| 2:30 | Click **🎯 Test yourself: spot the scam**, answer 2 of the 10 questions (~15 s) | "And to teach the family, a quick quiz: scam or safe? Each answer explains the warning sign." |
| 2:45 | **Check another chat** → in **Or paste one suspicious message**, paste *"Hi Ma, this is Ben new number. My old phone broke already. Save this number ya"* → **Check message** | "No export needed for a single message: just paste it. Yellow: the classic 'new number' opener, before they ask for money." |

> Demo tips: if the read-aloud voice is slow to start, skip it and say the line. Have the
> paste message ready in your clipboard before you go on stage. If time is short, drop the
> paste step, not the 2:05 linked-messages step: it's the strongest moment.
>
> Also worth pointing at if asked: Anne's *"Hati-hati everyone, there's a scam pretending to
> be Pos Laju…"* (16/11) stays grey. Bising recognises a warning ABOUT a scam and doesn't
> flag it. Aunt Sarah's *"call 012-000 8888 to join"* (27/11) is flagged because the same
> number appeared in the investment scam the day before.

## 4. How it works (3:00 – 3:15)

> "No black box. Bising parses Android and iOS exports, then scores each message on
> signals scammers can't avoid: lookalike and risky links like `.top` and `.xyz`, APK
> files, urgency words in three languages (*segera*, *akaun dibekukan*, 紧急), pretending
> to be PDRM, LHDN or Pos Laju, investment and job bait, and requests for money, TAC or
> OTP. The signals add up to a probability, and each one comes with a human explanation.
> Then it reads across messages: a 'new number' followed by a money request, or a phone
> number that already appeared in a scam. And it leaves people's scam warnings alone.
> On top of the rules, a small model that runs right on our server, in plain Python, learns
> how scam messages *read*, so it notices new wording the rules weren't written for."

*(Slide: **"Blind test: 23 of 25 scams caught (92%) · false alarms on 2 of 25 normal
messages (8%)"**. Small print: "50 messages written blind by a teammate, never used to build
the rules or train the model, run once. On a harder set with unusual wording, rules alone
caught 5 of 25; rules + model caught 22 of 25." Source: `python -m detector.evaluate
sample_data/labelled_holdout.json`; same numbers as the README.)*

> "We tested it honestly. Our first test showed rules alone miss new wording: just 5 of 25
> scams caught. So we added a small local model: no AI service, nothing leaves the server.
> Then a teammate wrote 50 messages we never saw, and we ran them once: 23 of 25 scams
> caught, and only 2 of 25 normal messages wrongly flagged. The model alone can only mark
> something yellow, never red, and every reason you see still comes from the rules."

## 5. Privacy (3:15 – 3:25)

> "Family chats are private. Bising processes the file in memory and throws it away:
> nothing saved, nothing logged, no AI service sees it. Even our model runs locally in plain
> Python and never learns from your chats. Our demo data is 100% synthetic."

## 6. Impact & next steps (3:25 – 4:00)

> "Bising turns every young adult into their family's scam filter, in seconds, and gives
> them the words to say something kindly.
>
> Next: a WhatsApp *share-to-Bising* shortcut so you don't need to export, scam rules
> updated from NSRC alerts, Tamil replies, and a weekly 'family safety check'.
>
> Scammers count on the noise. **Bising finds the signal.** Thank you."

---

## 3-minute demo video: shot list

| # | Time | Shot | Audio / caption |
|---|------|------|-----------------|
| 1 | 0:00–0:10 | Close-up phone: family group, Grandma sends `Wedding_Invitation.apk` | VO: "Grandma just forwarded a wedding invitation." |
| 2 | 0:10–0:25 | Fast scroll through hundreds of messages (flowers, food, emojis) | VO: "It's hidden in 300 messages of family noise." |
| 3 | 0:25–0:40 | Title card: **Bising — spot the scam in any group chat** | Music up |
| 4 | 0:40–0:55 | Screen capture: WhatsApp → Export chat → Without media | Caption: "Step 1: export the chat" |
| 5 | 0:55–1:10 | Upload to Bising, loading state | Caption: "Step 2: upload" |
| 6 | 1:10–1:22 | Noise fades; yellow, orange and red messages remain. Zoom on the colour key | VO: "The noise fades. The signal stays, coloured by how likely it's a scam." |
| 7 | 1:22–1:35 | Click red APK message → reasons panel | Highlight the plain-language reason |
| 8 | 1:35–1:50 | Toggle EN → BM → 中文 reply, play **🔊 Read aloud** in BM, click Copy | VO: "A kind reply, in her language, even read aloud." |
| 9 | 1:50–2:02 | Scroll to **Already clicked or paid?** rescue steps | Caption: "Already tapped it? Here's what to do" |
| 10 | 2:02–2:14 | Click the red "help pay my rent" message → show it's linked to the earlier "it's me Ben, using my friend's phone" message, then the real Ben's reply | VO: "It reads the whole conversation, not one message at a time." |
| 10b | (optional) | Click PDRM message → extracted account → Semak Mule opens | Caption: "Check numbers on Semak Mule" |
| 11 | 2:14–2:26 | **🎯 Test yourself: spot the scam** quiz: answer 2 of the 10 questions | VO: "Teach the whole family the warning signs." |
| 12 | 2:26–2:40 | **Check another chat** → paste the "Hi Ma, this is Ben new number" message → **Check message** → yellow | VO: "One suspicious message? Just paste it." |
| 13 | 2:40–2:48 | Upload `clean_chat.txt` → zero flags | VO: "Normal chats stay quiet: no false alarms." |
| 14 | 2:48–2:55 | Privacy card: "Processed in memory. Never saved." | VO line on privacy |
| 15 | 2:55–3:00 | End card: live URL, GitHub, team names | "Bising finds the signal." |

Recording tips: 1080p, browser zoom 125%, hide bookmarks bar, use only synthetic data,
record VO separately and keep it under 2:50 so the end card has room.

---

## Likely judge questions

**1. Why rules and a small model instead of an AI/LLM service?**
Rules are free, instant, and every flag comes with a clear reason a grandparent can
understand. The small model (logistic regression on word pieces, plain Python) adds
recall for new wording (5 → 22 of 25 on our hardest fresh set; 23 of 25 on the blind test), without sending private family
chats to any third party. It can only raise a message to yellow on its own; the
explanations always come from the rules.

**2. What about false positives? Families talk about banks and Pos Laju all the time.**
A single keyword never flags a message; scoring combines signals (e.g. Pos Laju + a
`.top` link + "pay within 24 hours"), and messages warning ABOUT scams are left alone.
`clean_chat.txt`, which mentions Pos Laju, Maybank and Bank Negara innocently, comes back
with zero flags. Honestly, the model adds a few: on the blind test, 2 of 25 normal messages
were wrongly flagged (a kenduri payment reminder and a durian price), against 0 with rules
alone. That's why it's capped at yellow ("possible scam") unless the rules agree.

**3. Scammers change wording. How does it keep up?**
That was our weak spot: rules alone caught only 5 of 25 fresh scams. The local model
learns how scams read rather than exact phrases, which brought our hardest fresh set from 5 to 22
of 25, and caught 23 of 25 on the blind holdout test. New examples, like each NSRC/PDRM alert, can be added to the
training data or turned into a rule in minutes.

**7. How do you know the 92% isn't just overfitting?**
A teammate wrote 50 messages without seeing the rules. We never looked at them while
building, the model never trains on any file with "holdout" in its name, and we ran the test
exactly once. We also tell you our worse number: on a harder set with unusual wording,
rules alone caught only 5 of 25.

**4. How do you handle privacy?**
The upload is processed in memory and discarded: no disk, no database, no logs, no
external API. Users can export *without media*, so photos never leave the phone.

**5. Exporting a chat is extra effort. Will people really do it?**
It takes about 15 seconds, and the target user (a worried grandchild) is motivated. The
next step is a share-sheet shortcut and a periodic "family safety check" reminder.

**6. Why is this better than existing tools like Semak Mule or bank warnings?**
They work *after* you already suspect something and know what to check. Bising finds
the suspicious message for you, explains why, gives you kind words to say, and then
hands off to Semak Mule and NSRC 997. It complements the official tools.
