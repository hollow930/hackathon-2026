# Bising — Pitch & Demo Script

Theme: **Signal in the noise** · Total: **4:00**

Setup before going on stage: app open on the live URL (fallback: `flask --app app run`
on a laptop), `sample_data/family_chat_android.txt` ready to upload, browser zoom 125%,
phone on silent. Have a backup screen recording of the demo in case Wi-Fi fails.

---

## 1. Hook (0:00 – 0:30)

*(Slide: a phone screen with a WhatsApp bubble from "Ah Ma": `Jemputan_Kahwin.apk`)*

> "This is my Ah Ma. Last month she forwarded this to our family group: a wedding
> invitation. She thought it was my cousin's. It isn't a card. It's an app that, once
> installed, can read her bank SMS codes and empty her account.
>
> She didn't do anything wrong. She did what grandparents do: she shared it with family."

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
> and don't want to embarrass Ah Ma in front of everyone."

> "So we built **Bising**: it finds the scam in the family group chat."

## 3. Live demo (1:00 – 2:45)

| Time | Do | Say |
|------|----|-----|
| 1:00 | Show the home page | "Export the family chat from WhatsApp, *without media*, and drop it in." |
| 1:10 | Upload `family_chat_android.txt` | "This is three weeks of a real-looking family group: 300 messages, English, BM, Manglish, Chinese." |
| 1:20 | Results load: noise fades | "Watch the noise fade. Everything harmless goes grey. What's left is the signal: five messages." |
| 1:35 | Click the `Jemputan_Kahwin.apk` message | "Here's Ah Ma's wedding card. Bising explains in plain words: *this is an .apk file; it can install a hidden app that steals bank details.*" |
| 1:55 | Switch reply to **BM**, click **Copy** | "Now the hard part: telling Ah Ma without making her feel bad. Bising writes a gentle reply in English, BM or Chinese, the way a grandchild would say it." |
| 2:10 | Click the Macau-scam message (PDRM) | "This one pretends to be PDRM and gives a 'safe account'. Bising pulls out the account number…" |
| 2:20 | Click **Semak Mule** | "…and one click checks it on PDRM's official Semak Mule database." |
| 2:35 | Point at the NSRC 997 banner | "And if someone already clicked or paid: call 997, the National Scam Response Centre, right away." |

## 4. How it works (2:45 – 3:10)

> "No black box. Bising parses Android and iOS exports, then scores each message on
> signals scammers can't avoid: lookalike and risky links like `.top` and `.xyz`, APK
> files, urgency words in three languages (*segera*, *akaun dibekukan*, 紧急), pretending
> to be PDRM, LHDN or Pos Laju, and requests for money, TAC or OTP. Each signal comes with
> a human explanation. Flask, Python, plain rules: fast, free and explainable."

## 5. Privacy (3:10 – 3:25)

> "Family chats are private. Bising processes the file in memory and throws it away:
> nothing saved, nothing logged, no AI service sees it. Our demo data is 100% synthetic."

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
| 1 | 0:00–0:10 | Close-up phone: family group, Ah Ma sends `Jemputan_Kahwin.apk` | VO: "Ah Ma just forwarded a wedding invitation." |
| 2 | 0:10–0:25 | Fast scroll through hundreds of messages (flowers, food, emojis) | VO: "It's hidden in 300 messages of family noise." |
| 3 | 0:25–0:40 | Title card: **Bising — find the scam in the family group chat** | Music up |
| 4 | 0:40–0:55 | Screen capture: WhatsApp → Export chat → Without media | Caption: "Step 1: export the chat" |
| 5 | 0:55–1:10 | Upload to Bising, loading state | Caption: "Step 2: upload" |
| 6 | 1:10–1:30 | Noise fades; five flagged messages remain (slow, satisfying) | VO: "The noise fades. The signal stays." |
| 7 | 1:30–1:50 | Click APK message → reasons panel | Highlight the plain-language reason |
| 8 | 1:50–2:05 | Toggle EN → BM → 中文 reply, click Copy, paste into WhatsApp | VO: "A kind reply, in her language." |
| 9 | 2:05–2:20 | Click PDRM message → extracted account → Semak Mule opens | Caption: "Check numbers on Semak Mule" |
| 10 | 2:20–2:30 | NSRC 997 banner | Caption: "Already paid? Call 997" |
| 11 | 2:30–2:45 | Upload `clean_chat.txt` → zero flags | VO: "Normal chats stay quiet: no false alarms on Pos Laju or bank talk." |
| 12 | 2:45–2:55 | Privacy card: "Processed in memory. Never saved." | VO line on privacy |
| 13 | 2:55–3:00 | End card: live URL, GitHub, team names | "Bising finds the signal." |

Recording tips: 1080p, browser zoom 125%, hide bookmarks bar, use only synthetic data,
record VO separately and keep it under 2:50 so the end card has room.

---

## Likely judge questions

**1. Why rules instead of AI/LLM?**
Rules are free, instant, work offline and every flag comes with a clear reason a
grandparent can understand. Nothing is sent to a third-party AI, which matters for
private family chats. An optional AI layer for unseen scam wording is a next step.

**2. What about false positives? Families talk about banks and Pos Laju all the time.**
A single keyword never flags a message; scoring combines signals (e.g. Pos Laju + a
`.top` link + "pay within 24 hours"). We test against `clean_chat.txt`, which mentions
Pos Laju, Maybank and Bank Negara innocently, and it should come back with no danger flags.

**3. Scammers change wording. How does it keep up?**
The core signals (APK files, lookalike/risky domains, requests for TAC/OTP/transfers,
pretending to be authorities) are structural and change slowly. Rules live in one file,
so new patterns from NSRC or PDRM alerts can be added in minutes.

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
