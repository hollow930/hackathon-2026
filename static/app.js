/* Bising: frontend logic. Vanilla JS, no dependencies. */
(function () {
  "use strict";

  // Flip to false once the Flask backend serves /analyse and /analyse/sample.
  const USE_MOCK = false;
  const MOCK_URL = "/static/mock_response.json";
  const MAX_BYTES = 2 * 1024 * 1024; // matches backend limit
  const SEMAK_MULE_URL = "https://semakmule.rmp.gov.my";

  const REASON_INFO = {
    link_lookalike: { label: "Fake-looking link", icon: "🔗" },
    link_shortener: { label: "Hidden (shortened) link", icon: "🔗" },
    link_risky_tld: { label: "Risky web address", icon: "🌐" },
    apk:            { label: "App file (.apk)", icon: "📦" },
    urgency:        { label: "Pressure to act fast", icon: "⏰" },
    impersonation:  { label: "Pretends to be official", icon: "🎭" },
    money_request:  { label: "Asks for money or codes", icon: "💸" },
    investment:     { label: "Promises guaranteed profits", icon: "📈" },
    prize_offer:    { label: "Too-good-to-be-true offer", icon: "🎁" },
    job_offer:      { label: "Easy-money job offer", icon: "💼" },
    account_alert:  { label: "Fake account or delivery alert", icon: "🚨" },
    threat:         { label: "Threat or blackmail", icon: "⚠️" },
    link_unknown:   { label: "Link to unknown website", icon: "🔗" },
    linked_messages: { label: "Part of a bigger scam", icon: "🧩" },
    sounds_like_scam: { label: "Reads like a scam", icon: "🤖" }, // local model; evidence is always ""
  };
  // Scam probability colours (match the backend: red >= 80, orange 60-79, yellow 30-59).
  const TONES = {
    red:    { label: "Very likely scam", short: "very likely" },
    orange: { label: "Likely scam", short: "likely" },
    yellow: { label: "Possible scam", short: "possible" },
  };
  const TONE_CLASSES = ["red", "orange", "yellow", "danger", "watch"];
  function colorFor(p) { return p >= 80 ? "red" : p >= 60 ? "orange" : p >= 30 ? "yellow" : "none"; }
  const LANGS = [
    { key: "en", label: "EN" },
    { key: "ms", label: "BM" },
    { key: "zh", label: "中文" },
  ];
  // Read aloud: preferred speech tag and voice-language prefix per reply language.
  const SPEECH = {
    en: { tag: "en-GB", prefix: "en" },
    ms: { tag: "ms-MY", prefix: "ms" },
    zh: { tag: "zh-CN", prefix: "zh" },
  };
  const SENDER_COLORS =["#0f6e64", "#7a3fb0", "#1f5fbf", "#b0451f", "#2f7d1f", "#a1307a", "#6b5a12", "#0b6f93"];

  // ---------- DOM ----------
  const $ = (id) => document.getElementById(id);
  const uploadView = $("upload-view");
  const loadingView = $("loading-view");
  const resultsView = $("results-view");
  const dropzone = $("dropzone");
  const fileInput = $("file-input");
  const sampleBtn = $("sample-btn");
  const errorEl = $("error");
  const timeline = $("timeline");
  const countTotal = $("count-total");
  const countFlagged = $("count-flagged");
  const countFlaggedLabel = $("count-flagged-label");
  const onlyFlagged = $("only-flagged");
  const resetBtn = $("reset-btn");
  const backBtn = $("back-btn");
  const detail = $("detail");
  const detailEmpty = $("detail-empty");
  const detailBody = $("detail-body");
  const backdrop = $("sheet-backdrop");
  const pasteForm = $("paste-form");
  const pasteInput = $("paste-input");
  const pasteCount = $("paste-count");
  const pasteBtn = $("paste-btn");
  const loadingText = $("loading-text");
  const countTotalLabel = $("count-total-label");
  const singleNote = $("single-note");
  const MAX_PASTE = 5000; // matches backend limit for /analyse/text
  const quizBtn = $("quiz-btn");
  const quizDialog = $("quiz");
  const quizBody = $("quiz-body");
  const quizClose = $("quiz-close");
  const summaryMobile = $("summary-mobile");

  let messages = [];
  let activeIndex = null;
  let currentLang = "en"; // reply / warning-picture language
  let posByIndex = new Map(); // message "index" (from the API) -> position in `messages`

  /** Positions of the messages linked to m that exist in the current results (never m itself). */
  function linkedPositions(m) {
    const self = messages.indexOf(m);
    return [...new Set(m.linked)]
      .map((idx) => posByIndex.get(idx))
      .filter((p) => p !== undefined && p !== self);
  }

  /** Flagged messages grouped by links (union-find), so a scam split into pieces is one group. */
  function scamGroups() {
    const flagged = messages.map((m, i) => (m.level !== "safe" ? i : -1)).filter((i) => i !== -1);
    const parent = new Map(flagged.map((i) => [i, i]));
    const find = (i) => { while (parent.get(i) !== i) { parent.set(i, parent.get(parent.get(i))); i = parent.get(i); } return i; };
    flagged.forEach((i) => {
      linkedPositions(messages[i]).forEach((p) => {
        if (parent.has(p)) parent.set(find(p), find(i));
      });
    });
    const groups = new Map();
    flagged.forEach((i) => {
      const r = find(i);
      if (!groups.has(r)) groups.set(r, []);
      groups.get(r).push(i);
    });
    return [...groups.values()];
  }

  /** First n characters (not UTF-16 units, so emoji aren't cut in half), with an ellipsis if longer. */
  function preview(text, n) {
    const chars = Array.from(String(text).replace(/\s+/g, " ").trim());
    return chars.length > n ? chars.slice(0, n).join("").trimEnd() + "…" : chars.join("");
  }
  const mobileQuery = window.matchMedia("(max-width: 860px)");
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  // ---------- Helpers ----------
  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  /** Return HTML for `text` with every occurrence of each evidence string wrapped in <mark>. */
  function highlight(text, evidences) {
    text = String(text || "");
    const lower = text.toLowerCase();
    const ranges = [];
    (evidences || []).forEach((ev) => {
      ev = String(ev || "").trim();
      if (!ev) return;
      const needle = ev.toLowerCase();
      let from = 0, at;
      while ((at = lower.indexOf(needle, from)) !== -1) {
        ranges.push([at, at + needle.length]);
        from = at + needle.length;
      }
    });
    if (!ranges.length) return escapeHtml(text);
    ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
    const merged = [ranges[0].slice()];
    for (const [s, e] of ranges.slice(1)) {
      const last = merged[merged.length - 1];
      if (s <= last[1]) last[1] = Math.max(last[1], e);
      else merged.push([s, e]);
    }
    let out = "", pos = 0;
    for (const [s, e] of merged) {
      out += escapeHtml(text.slice(pos, s)) + "<mark>" + escapeHtml(text.slice(s, e)) + "</mark>";
      pos = e;
    }
    return out + escapeHtml(text.slice(pos));
  }

  function senderColor(name) {
    let h = 0;
    for (const ch of String(name)) h = (h * 31 + ch.codePointAt(0)) >>> 0;
    return SENDER_COLORS[h % SENDER_COLORS.length];
  }

  /** Split "12/03/2026, 07:02" into date and time parts (falls back gracefully). */
  function splitTime(t) {
    t = String(t || "").replace(/^\[|\]$/g, "");
    const m = t.match(/^(.+?),\s*(.+)$/);
    return m ? { date: m[1], time: m[2] } : { date: "", time: t };
  }

  function reasonInfo(type) {
    return REASON_INFO[type] || { label: "Looks suspicious", icon: "⚠️" };
  }

  /** rescue_steps → { en: [str], ms: [str], zh: [str] }, dropping anything that isn't a non-empty string. */
  function normaliseSteps(rs) {
    const out = {};
    LANGS.forEach(({ key }) => {
      const list = rs && Array.isArray(rs[key]) ? rs[key] : [];
      out[key] = list.filter((s) => typeof s === "string" && s.trim());
    });
    return out;
  }

  /** Steps for a language, falling back to English if that language has none. */
  function rescueFor(m, key) {
    return m.rescue[key].length ? m.rescue[key] : m.rescue.en;
  }

  /** Make the response safe to render even if a field is missing. */
  function normalise(data) {
    const list = Array.isArray(data && data.messages) ? data.messages : [];
    const msgs = list.map((m, i) => {
      const ex = m.extracted || {};
      const rep = m.replies || {};
      const score = Math.max(0, Math.min(100, Number(m.score) || 0));
      let level = m.level;
      if (!["safe", "watch", "danger"].includes(level)) level = score >= 60 ? "danger" : score >= 30 ? "watch" : "safe";
      const probability = Math.max(0, Math.min(100, Math.round(Number(m.probability ?? score) || 0)));
      let color = m.color;
      if (!["none", "yellow", "orange", "red"].includes(color)) color = colorFor(probability);
      if (level === "safe") color = "none";
      else if (color === "none") color = "yellow";
      return {
        index: Number.isFinite(m.index) ? m.index : i,
        time: m.time || "",
        sender: m.sender || "Unknown",
        text: m.text || "",
        score,
        probability,
        color,
        level,
        reasons: Array.isArray(m.reasons) ? m.reasons : [],
        extracted: {
          phones: Array.isArray(ex.phones) ? ex.phones : [],
          accounts: Array.isArray(ex.accounts) ? ex.accounts : [],
          links: Array.isArray(ex.links) ? ex.links : [],
        },
        replies: { en: rep.en || "", ms: rep.ms || "", zh: rep.zh || "" },
        rescue: normaliseSteps(m.rescue_steps),
        warning: m.warning === true, // warns people ABOUT a scam; always safe
        linked: Array.isArray(m.linked) ? m.linked.filter((n) => Number.isInteger(n)) : [],
      };
    });
    const flagged = msgs.filter((m) => m.level !== "safe").length;
    return {
      total: Number.isFinite(data && data.total_messages) ? data.total_messages : msgs.length,
      flagged: Number.isFinite(data && data.flagged_count) ? data.flagged_count : flagged,
      messages: msgs,
    };
  }

  function show(view) {
    [uploadView, loadingView, resultsView].forEach((v) => { v.hidden = v !== view; });
    // Give the results their own history entry, so the browser or phone Back button
    // returns to the start screen instead of leaving the site.
    if (view === resultsView && !(history.state && history.state.bising === "results")) {
      history.pushState({ bising: "results" }, "");
    }
  }

  function showError(msg) {
    show(uploadView);
    errorEl.textContent = msg;
    errorEl.hidden = false;
  }

  // ---------- Read aloud (speechSynthesis) ----------
  const speech = ("speechSynthesis" in window && "SpeechSynthesisUtterance" in window) ? window.speechSynthesis : null;
  let currentUtterance = null;

  /** Best voice for a reply language: exact tag first (en-GB, ms-MY, zh-CN), then any voice with the prefix. */
  function voiceFor(key) {
    if (!speech) return null;
    const { tag, prefix } = SPEECH[key];
    const voices = speech.getVoices().map((v) => ({ v, lang: String(v.lang || "").replace(/_/g, "-").toLowerCase() }));
    const exact = voices.find((x) => x.lang === tag.toLowerCase());
    if (exact) return exact.v;
    const loose = voices.filter((x) => x.lang === prefix || x.lang.startsWith(prefix + "-"));
    return (loose.find((x) => x.v.localService) || loose[0] || {}).v || null;
  }

  function stopSpeech() {
    if (!speech) return;
    currentUtterance = null;
    if (speech.speaking || speech.pending) speech.cancel();
    updateSpeakButton();
  }

  function speakReply() {
    const box = detailBody.querySelector("#reply-box");
    if (!speech || !box) return;
    const key = box.dataset.lang;
    const voice = voiceFor(key);
    if (!voice || !box.textContent.trim()) return;
    speech.cancel();
    const u = new SpeechSynthesisUtterance(box.textContent);
    u.voice = voice;
    u.lang = voice.lang || SPEECH[key].tag;
    u.rate = 0.9;
    const done = () => {
      if (currentUtterance !== u) return; // a newer utterance (or a stop) took over
      currentUtterance = null;
      updateSpeakButton();
    };
    u.onend = done;
    u.onerror = done;
    currentUtterance = u;
    speech.speak(u);
    updateSpeakButton();
  }

  /** Sync the Read aloud button with speech support, voice availability and playing state. */
  function updateSpeakButton() {
    const btn = detailBody.querySelector("#speak-btn");
    const note = detailBody.querySelector("#speak-note");
    const box = detailBody.querySelector("#reply-box");
    if (!btn || !note) return;
    if (!speech || !box) { btn.hidden = true; note.textContent = ""; return; }
    const key = box.dataset.lang;
    const playing = currentUtterance !== null;
    const hasVoice = !!voiceFor(key);
    btn.hidden = false;
    btn.disabled = !hasVoice && !playing;
    btn.setAttribute("aria-pressed", String(playing));
    btn.innerHTML = playing
      ? '<span aria-hidden="true">⏹</span> Stop'
      : '<span aria-hidden="true">🔊</span> Read aloud';
    const label = (LANGS.find((l) => l.key === key) || LANGS[0]).label;
    note.textContent = hasVoice || playing ? "" : `No ${label} voice on this device`;
  }

  if (speech) {
    // Voices load asynchronously in most browsers.
    if (typeof speech.addEventListener === "function") speech.addEventListener("voiceschanged", updateSpeakButton);
    else speech.onvoiceschanged = updateSpeakButton;
    window.addEventListener("pagehide", stopSpeech);
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (_) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand("copy"); } catch (_) { /* ignore */ }
      ta.remove();
      return ok;
    }
  }

  // ---------- Data loading ----------
  async function readJson(res) {
    let body = null;
    try { body = await res.json(); } catch (_) { /* not JSON */ }
    if (!res.ok) {
      const msg = body && (body.error || body.message);
      throw new Error(msg || `Something went wrong (error ${res.status}). Please try again.`);
    }
    if (!body) throw new Error("The server sent back something we couldn't read. Please try again.");
    return body;
  }

  async function fetchMock() {
    const [res] = await Promise.all([fetch(MOCK_URL), new Promise((r) => setTimeout(r, 500))]);
    return readJson(res);
  }

  function showLoading(text) {
    loadingText.textContent = text;
    show(loadingView);
  }

  /** Check one pasted message with POST /analyse/text. */
  async function analysePasted() {
    errorEl.hidden = true;
    const text = pasteInput.value.trim();
    if (!text) {
      showError("Paste a message to check.");
      pasteInput.focus();
      return;
    }
    if (text.length > MAX_PASTE) {
      showError(`That's too long. Keep it under ${MAX_PASTE.toLocaleString("en")} characters, or upload the chat export instead.`);
      return;
    }
    showLoading("Checking the message…");
    try {
      const res = await fetch("/analyse/text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });
      render(normalise(await readJson(res)), { fromPaste: true });
    } catch (err) {
      showError(err.message || "Couldn't check that message.");
    }
  }

  function updatePasteCount() {
    const n = pasteInput.value.length;
    pasteCount.textContent = `${n.toLocaleString("en")} / ${MAX_PASTE.toLocaleString("en")}`;
    pasteCount.classList.toggle("near-limit", n >= MAX_PASTE * 0.9);
    pasteBtn.disabled = pasteInput.value.trim() === "";
  }

  async function loadSample() {
    errorEl.hidden = true;
    showLoading("Reading the chat…");
    try {
      const data = USE_MOCK ? await fetchMock() : await readJson(await fetch("/analyse/sample"));
      render(normalise(data));
    } catch (err) {
      showError(err.message || "Couldn't load the sample chat.");
    }
  }

  async function analyseFile(file) {
    errorEl.hidden = true;
    if (!file) return;
    if (!/\.txt$/i.test(file.name)) {
      showError("Please choose the .txt file from WhatsApp's \"Export chat\" (without media).");
      return;
    }
    if (file.size > MAX_BYTES) {
      showError("That file is over 2 MB. Try exporting the chat without media.");
      return;
    }
    if (file.size === 0) {
      showError("That file is empty. Please export the chat again.");
      return;
    }
    showLoading("Reading the chat…");
    try {
      let data;
      if (USE_MOCK) {
        data = await fetchMock();
      } else {
        const form = new FormData();
        form.append("chat", file);
        data = await readJson(await fetch("/analyse", { method: "POST", body: form }));
      }
      render(normalise(data));
    } catch (err) {
      showError(err.message || "Couldn't analyse that chat.");
    }
  }

  // ---------- Rendering ----------
  // ---------- Summary of the scams found ----------
  /** The most likely message in a group of linked messages. */
  function groupTop(g) {
    return g.reduce((a, p) => (messages[p].probability > messages[a].probability ? p : a), g[0]);
  }

  /** The reason that best describes a message (the model and "linked" reasons only if nothing else). */
  function mainReason(m) {
    const r = m.reasons.find((x) => x.type !== "linked_messages" && x.type !== "sounds_like_scam") || m.reasons[0];
    return reasonInfo(r ? r.type : "");
  }

  function summaryHtml(groups, total) {
    const n = groups.length;
    const flaggedMsgs = groups.reduce((s, g) => s + g.length, 0);
    const rest = Math.max(0, total - flaggedMsgs);
    const plural = (k, one, many) => `${k} ${k === 1 ? one : many}`;
    if (n === 0) {
      return `
        <div class="sum-icon" aria-hidden="true">🎉</div>
        <h2 class="sum-title">No scams found in ${plural(total, "message", "messages")}</h2>
        <p class="sum-sub">Bising can still miss things. If a message asks for money or codes,
          call the person on a number you already know before you do anything.</p>`;
    }
    const items = groups.map((g) => {
      const top = groupTop(g);
      const m = messages[top];
      const info = mainReason(m);
      return `<li><button class="sum-item ${m.color}" type="button" data-pos="${top}">
          <span class="sum-dot" aria-hidden="true"></span>
          <span class="sum-main">
            <span class="sum-head"><strong>${escapeHtml(m.sender)}</strong><span class="sum-prob">${m.probability}%</span></span>
            <span class="sum-why"><span aria-hidden="true">${info.icon}</span> ${escapeHtml(info.label)}${g.length > 1 ? ` · <span aria-hidden="true">🧩</span> ${g.length} messages` : ""}</span>
            <span class="sum-text">${escapeHtml(preview(m.text, 70))}</span>
          </span>
        </button></li>`;
    }).join("");
    return `
      <h2 class="sum-title"><span class="sum-num">${n}</span> ${n === 1 ? "possible scam" : "possible scams"} in ${plural(total, "message", "messages")}</h2>
      <p class="sum-sub">The other ${plural(rest, "message is", "messages are")} everyday chat, so we faded ${rest === 1 ? "it" : "them"} out as noise.</p>
      <ol class="sum-list">${items}</ol>
      <p class="sum-hint">Tap one to see why it was flagged and what to reply.</p>`;
  }

  function renderSummary(groups, total, fromPaste) {
    detailEmpty.innerHTML = summaryHtml(groups, total);
    detailEmpty.classList.add("has-summary");
    // Phones: a folded list above the chat (the side panel is a bottom sheet there).
    if (fromPaste || !groups.length) {
      summaryMobile.hidden = true;
      summaryMobile.innerHTML = "";
      return;
    }
    const n = groups.length;
    summaryMobile.innerHTML = `
      <details>
        <summary><strong>${n} ${n === 1 ? "possible scam" : "possible scams"}</strong> found. Show list</summary>
        <ol class="sum-list">${detailEmpty.querySelector(".sum-list").innerHTML}</ol>
      </details>`;
    summaryMobile.hidden = false;
  }

  /** Back from a message's details to the summary (desktop). */
  function showSummary() {
    closeDetail();
    activeIndex = null;
    detail.classList.remove(...TONE_CLASSES);
    detailBody.hidden = true;
    detailEmpty.hidden = false;
    detail.scrollTop = 0;
  }

  function onSummaryClick(e) {
    const item = e.target.closest(".sum-item");
    if (!item) return;
    const pos = Number(item.dataset.pos);
    openDetail(pos);
    if (!mobileQuery.matches) scrollToMessage(pos); // on phones the sheet stays on top
  }

  // ---------- Warning picture to post back into the group ----------
  const CARD_TEXT = {
    en: {
      sure: "This is a scam", maybe: "This looks like a scam", why: "Why",
      advice: "Don't click, don't pay, don't share any codes.",
      paid: "Already paid? Call NSRC 997 now.",
      check: "Check numbers at semakmule.rmp.gov.my", by: "Checked with Bising", link: "[link removed]",
    },
    ms: {
      sure: "Ini scam", maybe: "Ini nampak macam scam", why: "Sebab",
      advice: "Jangan klik, jangan bayar, jangan kongsi sebarang kod.",
      paid: "Sudah bayar? Hubungi NSRC 997 segera.",
      check: "Semak nombor di semakmule.rmp.gov.my", by: "Disemak dengan Bising", link: "[pautan dibuang]",
    },
    zh: {
      sure: "这是诈骗", maybe: "这看起来像诈骗", why: "原因",
      advice: "不要点击，不要付款，不要分享任何验证码。",
      paid: "已经付款？立即拨打 NSRC 997。",
      check: "在 semakmule.rmp.gov.my 查核号码", by: "由 Bising 检查", link: "[链接已删除]",
    },
  };
  const CARD_REASONS = {
    link_lookalike:   { en: "Fake-looking link", ms: "Pautan palsu", zh: "仿冒链接" },
    link_shortener:   { en: "Hidden (shortened) link", ms: "Pautan tersembunyi (dipendekkan)", zh: "隐藏的短链接" },
    link_risky_tld:   { en: "Risky web address", ms: "Alamat web berisiko", zh: "可疑网址" },
    link_unknown:     { en: "Link to an unknown website", ms: "Pautan ke laman web tidak dikenali", zh: "陌生网站链接" },
    apk:              { en: "Asks you to install an app file (.apk)", ms: "Minta pasang fail aplikasi (.apk)", zh: "要求安装应用文件 (.apk)" },
    urgency:          { en: "Pressures you to act fast", ms: "Desak anda bertindak segera", zh: "催促你马上行动" },
    impersonation:    { en: "Pretends to be someone they're not", ms: "Menyamar sebagai orang lain", zh: "冒充他人身份" },
    money_request:    { en: "Asks for money or codes", ms: "Minta wang atau kod", zh: "索取钱财或验证码" },
    investment:       { en: "Promises guaranteed profits", ms: "Janji untung terjamin", zh: "承诺保证获利" },
    prize_offer:      { en: "Too-good-to-be-true offer", ms: "Tawaran yang terlalu bagus", zh: "好得令人难以置信的优惠" },
    job_offer:        { en: "Easy-money job offer", ms: "Tawaran kerja duit mudah", zh: "轻松赚钱的工作" },
    account_alert:    { en: "Fake account or delivery alert", ms: "Amaran akaun atau penghantaran palsu", zh: "虚假账户或快递通知" },
    threat:           { en: "Threats or blackmail", ms: "Ugutan atau peras ugut", zh: "威胁或勒索" },
    linked_messages:  { en: "Part of a scam spread over several messages", ms: "Sebahagian scam dalam beberapa mesej", zh: "分多条信息进行的诈骗" },
    sounds_like_scam: { en: "Reads like a typical scam", ms: "Bunyinya seperti scam biasa", zh: "读起来像典型的诈骗" },
  };
  const CARD_FONT = '"Plus Jakarta Sans", system-ui, -apple-system, "Segoe UI", "Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC", sans-serif';
  let cardUrl = null;
  let cardBlob = null;

  /** Split text into lines that fit `maxWidth` (words for Latin text, characters for Chinese). */
  function wrapText(ctx, text, maxWidth) {
    const tokens = String(text).match(/[⺀-鿿豈-﫿＀-￯]|[^\s⺀-鿿豈-﫿＀-￯]+|\s+/g) || [];
    const lines = [];
    let line = "";
    tokens.forEach((tok) => {
      const next = line + tok;
      if (ctx.measureText(next).width <= maxWidth || !line.trim()) { line = next; return; }
      lines.push(line.trimEnd());
      line = /^\s+$/.test(tok) ? "" : tok;
    });
    if (line.trim()) lines.push(line.trimEnd());
    return lines;
  }

  /** The scam text for the picture, with links taken out so nobody types them in. */
  function cardQuote(m, lang) {
    let text = String(m.text).replace(/\s+/g, " ").trim();
    [...m.extracted.links].sort((a, b) => b.length - a.length).forEach((l) => {
      text = text.split(l).join(CARD_TEXT[lang].link);
    });
    return preview(text, 160);
  }

  function cardReasons(m, lang) {
    const types = [...new Set(m.reasons.map((r) => r.type))];
    // The rules' reasons first, then "spread over several messages", then the model's.
    const rank = (x) => (x === "sounds_like_scam" ? 2 : x === "linked_messages" ? 1 : 0);
    const pick = types.sort((a, b) => rank(a) - rank(b)).slice(0, 3);
    return pick.map((x) => (CARD_REASONS[x] || CARD_REASONS.sounds_like_scam)[lang]);
  }

  /** Draw the warning picture for message m in language lang; resolves to a PNG blob. */
  function drawCard(m, lang) {
    const T = CARD_TEXT[lang];
    const W = 1080, PAD = 72, INNER = W - PAD * 2;
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d");
    const font = (weight, size) => `${weight} ${size}px ${CARD_FONT}`;
    const tone = { red: "#d92d20", orange: "#ea6a0a", yellow: "#c99700" }[m.color] || "#d92d20";
    const sure = m.color === "red" || m.color === "orange";

    // Measure first so the picture is exactly as tall as it needs to be.
    ctx.font = font(500, 40);
    const quoteLines = wrapText(ctx, `“${cardQuote(m, lang)}”`, INNER - 64);
    ctx.font = font(600, 40);
    const reasons = cardReasons(m, lang);
    const reasonLines = reasons.map((r) => wrapText(ctx, r, INNER - 56));
    ctx.font = font(700, 40);
    const adviceLines = wrapText(ctx, T.advice, INNER);
    const HEAD = 230;
    const quoteH = quoteLines.length * 56 + 64;
    const reasonsH = 70 + reasonLines.reduce((s, l) => s + l.length * 54 + 14, 0);
    const adviceH = adviceLines.length * 54 + 120;
    ctx.font = font(500, 30);
    const checkW = ctx.measureText(T.check).width;
    ctx.font = font(800, 30);
    const footTwoLines = checkW + ctx.measureText(T.by).width + 40 > INNER;
    const H = HEAD + 56 + quoteH + 48 + reasonsH + 24 + adviceH + 110 + (footTwoLines ? 44 : 0);
    canvas.width = W;
    canvas.height = H;

    // Background and red banner
    ctx.fillStyle = "#f6f4ef";
    ctx.fillRect(0, 0, W, H);
    ctx.fillStyle = tone;
    ctx.fillRect(0, 0, W, HEAD);
    // Warning triangle (drawn, so it looks the same on every phone)
    const tx = PAD, ty = 58, ts = 116;
    ctx.fillStyle = "#fff";
    ctx.beginPath();
    ctx.moveTo(tx + ts / 2, ty);
    ctx.lineTo(tx + ts, ty + ts * 0.9);
    ctx.lineTo(tx, ty + ts * 0.9);
    ctx.closePath();
    ctx.lineJoin = "round";
    ctx.lineWidth = 14;
    ctx.strokeStyle = "#fff";
    ctx.stroke();
    ctx.fill();
    ctx.fillStyle = tone;
    ctx.font = font(800, 64);
    ctx.textAlign = "center";
    ctx.textBaseline = "alphabetic";
    ctx.fillText("!", tx + ts / 2, ty + ts * 0.82);
    ctx.textAlign = "left";
    ctx.fillStyle = "#fff";
    let size = 76;
    ctx.font = font(800, size);
    const title = sure ? T.sure : T.maybe;
    while (ctx.measureText(title).width > INNER - ts - 36 && size > 44) { size -= 4; ctx.font = font(800, size); }
    ctx.textBaseline = "middle";
    ctx.fillText(title, tx + ts + 36, ty + ts * 0.52);

    // The message, in a white bubble
    let y = HEAD + 56;
    ctx.fillStyle = "#fff";
    ctx.beginPath();
    if (ctx.roundRect) ctx.roundRect(PAD, y, INNER, quoteH, 28); else ctx.rect(PAD, y, INNER, quoteH);
    ctx.fill();
    ctx.fillStyle = tone;
    ctx.fillRect(PAD, y + 24, 8, quoteH - 48);
    ctx.fillStyle = "#4a5468";
    ctx.font = font(500, 40);
    ctx.textBaseline = "top";
    quoteLines.forEach((l, i) => ctx.fillText(l, PAD + 40, y + 32 + i * 56));
    y += quoteH + 48;

    // Why
    ctx.fillStyle = "#1d2433";
    ctx.font = font(800, 44);
    ctx.fillText(`${T.why}:`, PAD, y);
    y += 70;
    ctx.font = font(600, 40);
    reasonLines.forEach((lines) => {
      ctx.fillStyle = tone;
      ctx.beginPath();
      ctx.arc(PAD + 14, y + 24, 10, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = "#1d2433";
      lines.forEach((l, i) => ctx.fillText(l, PAD + 56, y + i * 54));
      y += lines.length * 54 + 14;
    });
    y += 24;

    // What to do
    ctx.fillStyle = "#e3f2ef";
    ctx.beginPath();
    if (ctx.roundRect) ctx.roundRect(PAD, y, INNER, adviceH, 28); else ctx.rect(PAD, y, INNER, adviceH);
    ctx.fill();
    ctx.fillStyle = "#0a4d46";
    ctx.font = font(700, 40);
    adviceLines.forEach((l, i) => ctx.fillText(l, PAD + 36, y + 30 + i * 54));
    ctx.font = font(600, 34);
    ctx.fillText(T.paid, PAD + 36, y + 40 + adviceLines.length * 54);
    y += adviceH + 40;

    // Footer
    ctx.fillStyle = "#8a93a5";
    ctx.font = font(500, 30);
    ctx.fillText(T.check, PAD, y);
    ctx.textAlign = "right";
    ctx.fillStyle = "#0f6e64";
    ctx.font = font(800, 30);
    ctx.fillText(T.by, W - PAD, footTwoLines ? y + 44 : y);
    ctx.textAlign = "left";

    return new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
  }

  async function makeCard() {
    const m = messages[activeIndex];
    if (!m) return;
    const out = detailBody.querySelector("#card-out");
    const btn = detailBody.querySelector("#make-card");
    if (!out) return;
    const lang = currentLang;
    if (document.fonts && document.fonts.ready) await document.fonts.ready;
    const blob = await drawCard(m, lang);
    if (!blob || messages[activeIndex] !== m) return;
    if (cardUrl) URL.revokeObjectURL(cardUrl);
    cardBlob = blob;
    cardUrl = URL.createObjectURL(blob);
    const img = out.querySelector("#card-img");
    img.src = cardUrl;
    img.alt = `Warning picture: ${CARD_TEXT[lang][m.color === "yellow" ? "maybe" : "sure"]}`;
    const dl = out.querySelector("#card-dl");
    dl.href = cardUrl;
    dl.download = `bising-scam-warning-${lang}.png`;
    const share = out.querySelector("#card-share");
    const file = new File([blob], `bising-scam-warning-${lang}.png`, { type: "image/png" });
    share.hidden = !(navigator.canShare && navigator.canShare({ files: [file] }));
    out.hidden = false;
    out.dataset.lang = lang;
    if (btn) btn.textContent = "🔄 Make it again";
  }

  async function shareCard() {
    if (!cardBlob) return;
    const lang = detailBody.querySelector("#card-out").dataset.lang || "en";
    const file = new File([cardBlob], `bising-scam-warning-${lang}.png`, { type: "image/png" });
    try {
      await navigator.share({ files: [file] });
    } catch (err) {
      /* the person closed the share sheet */
    }
  }

  let renderToken = 0;

  function render(result, opts = {}) {
    const token = ++renderToken;
    messages = result.messages;
    posByIndex = new Map(messages.map((m, i) => [m.index, i]));
    activeIndex = null;
    closeDetail();
    detailEmpty.hidden = false;
    detailBody.hidden = true;
    detail.classList.remove(...TONE_CLASSES);
    onlyFlagged.checked = false;

    timeline.className = "timeline";
    timeline.innerHTML = "";

    if (!messages.length) {
      timeline.innerHTML = '<li class="timeline-empty">We couldn\'t find any messages in this file. Make sure it\'s a WhatsApp chat export.</li>';
    }

    const n = messages.length;
    const spread = Math.min(1600, 40 * n); // total stagger time in ms
    const frag = document.createDocumentFragment();
    let lastDate = null;

    messages.forEach((m, i) => {
      const { date, time } = splitTime(m.time);
      if (date && date !== lastDate) {
        const sep = document.createElement("li");
        sep.className = "day-sep";
        sep.textContent = date;
        frag.appendChild(sep);
        lastDate = date;
      }

      const flagged = m.level !== "safe";
      const li = document.createElement("li");
      li.className = flagged ? `msg ${m.color} flagged` : "msg safe";
      li.dataset.i = String(i);

      const delay = n > 1 ? Math.round((i / (n - 1)) * spread) : 0;
      const label = flagged
        ? `${m.probability}% · ${TONES[m.color].label}`
        : "";
      const evidences = m.reasons.map((r) => r.evidence);

      li.innerHTML = `
        <div class="bubble-wrap">
          <div class="bubble" style="--d:${delay}ms;--s-color:${senderColor(m.sender)}"
               ${flagged ? `role="button" tabindex="0" aria-label="${escapeHtml(label)}: message from ${escapeHtml(m.sender)}. Show details."` : ""}>
            <div class="bubble-head">
              <span class="sender">${escapeHtml(m.sender)}</span>
              <span class="time">${escapeHtml(time)}</span>
            </div>
            <p class="text">${flagged ? highlight(m.text, evidences) : escapeHtml(m.text)}</p>
            ${flagged ? `<span class="flag-label">${escapeHtml(label)}</span>` : ""}
            ${linkedPositions(m).length ? `<span class="chip link-chip" title="Part of a bigger scam"><span aria-hidden="true">🧩</span><span class="sr-only">Part of a bigger scam</span></span>` : ""}
            ${m.warning ? `<span class="chip warn-chip"><span aria-hidden="true">👍</span> Scam warning</span>` : ""}
          </div>
        </div>`;
      frag.appendChild(li);
    });

    timeline.appendChild(frag);
    timeline.parentElement.scrollTop = 0;
    show(resultsView);

    // Counter
    countTotal.textContent = "0";
    countFlagged.textContent = "0";
    countTotalLabel.textContent = result.total === 1 ? "message" : "messages";
    // A pasted message that looks safe gets a reassuring (but careful) note,
    // or a thank-you when it's a warning about a scam rather than a scam.
    singleNote.hidden = !(opts.fromPaste && result.flagged === 0 && messages.length > 0);
    const isWarning = !!opts.fromPaste && messages.some((m) => m.warning);
    singleNote.classList.toggle("warning-note", isWarning);
    singleNote.textContent = isWarning
      ? "This looks like a warning about a scam, not a scam. Thanks for looking out for the family! 👍"
      : "✅ Looks fine, but if it asks for money or codes, check with the person by phone.";
    // One scam split into linked pieces counts once.
    const groups = scamGroups();
    const flaggedMsgs = groups.reduce((n, g) => n + g.length, 0);
    const attention = messages.length ? groups.length : result.flagged;
    let label = attention === 1 ? "needs attention" : "need attention";
    if (attention === 0) label = "need attention. Looks clean 🎉";
    else if (flaggedMsgs > attention) label += ` (${flaggedMsgs} messages)`;
    countFlaggedLabel.textContent = label;
    renderSummary(groups, messages.length, !!opts.fromPaste);
    countFlagged.closest(".counter").classList.toggle("all-clear", attention === 0);
    quizBtn.hidden = flaggedMsgs === 0;
    const legend = $("risk-legend");
    if (legend) {
      // Each group takes the colour of its most likely piece.
      const counts = { red: 0, orange: 0, yellow: 0 };
      groups.forEach((g) => {
        const top = g.reduce((a, p) => (messages[p].probability > messages[a].probability ? p : a), g[0]);
        if (counts[messages[top].color] !== undefined) counts[messages[top].color] += 1;
      });
      legend.innerHTML = Object.keys(TONES).map((c) =>
        `<span class="legend-item ${c}"><span class="legend-dot" aria-hidden="true"></span>${counts[c]} ${TONES[c].short}</span>`).join("");
      legend.hidden = attention === 0;
    }

    // The demo moment: show the raw noise briefly, then fade it away.
    const pause = reducedMotion.matches ? 0 : 700;
    void timeline.offsetHeight; // commit the un-revealed styles first
    setTimeout(() => {
      timeline.classList.add("revealed");
      countUp(countTotal, result.total, spread + 400);
      countUp(countFlagged, attention, spread + 400);
      setTimeout(() => {
        timeline.classList.add("settled");
        scrollToFirstFlagged();
        // Pasted message flagged? Go straight to the explanation.
        if (opts.fromPaste && token === renderToken && !resultsView.hidden) {
          const first = messages.findIndex((m) => m.level !== "safe");
          if (first !== -1) openDetail(first);
        }
      }, reducedMotion.matches ? 0 : spread + 900);
    }, pause);
  }

  function countUp(el, target, ms) {
    if (reducedMotion.matches || target <= 0) { el.textContent = String(target); return; }
    const start = performance.now();
    const step = (now) => {
      // rAF timestamps can be slightly earlier than `start`; clamp so the count never goes negative.
      const t = Math.min(1, Math.max(0, (now - start) / ms));
      const eased = 1 - Math.pow(1 - t, 3);
      el.textContent = String(Math.round(target * eased));
      if (t < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  /** Bring the first flagged message into view if it's hidden (card scroll on desktop, page scroll on mobile). */
  function scrollToFirstFlagged() {
    const first = timeline.querySelector(".msg.flagged");
    if (!first) return;
    if (mobileQuery.matches) {
      const r = first.getBoundingClientRect();
      if (r.top >= 0 && r.bottom <= window.innerHeight) return;
      window.scrollTo({ top: window.scrollY + r.top - window.innerHeight / 3, behavior: "smooth" });
      return;
    }
    const card = timeline.parentElement;
    const cardRect = card.getBoundingClientRect();
    const r = first.getBoundingClientRect();
    if (r.top >= cardRect.top && r.bottom <= cardRect.bottom) return;
    card.scrollTo({ top: card.scrollTop + (r.top - cardRect.top) - 60, behavior: "smooth" });
  }

  // ---------- Detail panel ----------
  function openDetail(i) {
    const m = messages[i];
    if (!m || m.level === "safe") return;
    stopSpeech();
    activeIndex = i;

    timeline.querySelectorAll(".msg.active").forEach((el) => el.classList.remove("active"));
    const li = timeline.querySelector(`.msg[data-i="${i}"]`);
    if (li) li.classList.add("active");

    // Dashed outline on the other messages in the same scam.
    const linked = linkedPositions(m);
    timeline.querySelectorAll(".msg.linked-active").forEach((el) => el.classList.remove("linked-active"));
    linked.forEach((p) => {
      const el = timeline.querySelector(`.msg[data-i="${p}"]`);
      if (el) el.classList.add("linked-active");
    });

    detail.classList.remove(...TONE_CLASSES);
    detail.classList.add(m.color);

    const evidences = m.reasons.map((r) => r.evidence);
    const checkable = [
      ...m.extracted.phones.map((v) => ({ kind: "Phone number", v })),
      ...m.extracted.accounts.map((v) => ({ kind: "Bank account", v })),
    ];
    const hasReplies = LANGS.some((l) => m.replies[l.key]);
    const firstLang = (LANGS.find((l) => m.replies[l.key]) || LANGS[0]).key;

    detailBody.innerHTML = `
      <button class="sheet-close" type="button" aria-label="Close details">×</button>
      ${messages.length > 1 ? `<button class="to-summary" type="button"><span aria-hidden="true">&larr;</span> All scams found</button>` : ""}

      <div class="d-top">
        <div class="score-ring ${m.color}" style="--p:${m.probability}" role="img" aria-label="${m.probability} percent likely to be a scam">
          <span>${m.probability}%</span>
        </div>
        <div class="d-meta">
          <span class="level-badge ${m.color}">${TONES[m.color].label}</span>
          <p class="d-prob">${m.probability}% likely to be a scam</p>
          <p class="d-from">From <strong>${escapeHtml(m.sender)}</strong>${m.time ? ` · ${escapeHtml(m.time)}` : ""}</p>
        </div>
      </div>

      <section class="d-section">
        <h3>The message</h3>
        <p class="d-text">${highlight(m.text, evidences)}</p>
      </section>

      ${m.reasons.length ? `
      <section class="d-section">
        <h3>Why it was flagged</h3>
        <ul class="reasons">
          ${m.reasons.map((r) => {
            const info = reasonInfo(r.type);
            return `<li><span class="r-ico" aria-hidden="true">${info.icon}</span>
              <div><strong>${escapeHtml(info.label)}</strong><p>${escapeHtml(r.explanation || "")}</p></div></li>`;
          }).join("")}
        </ul>
      </section>` : ""}

      ${linked.length ? `
      <section class="d-section">
        <h3><span aria-hidden="true">🧩</span> Connected messages</h3>
        <ul class="connected">
          ${linked.map((p) => {
            const o = messages[p];
            return `<li><button class="linked-msg ${o.level === "safe" ? "" : o.color}" type="button" data-pos="${p}">
              <span class="lm-head"><strong>${escapeHtml(o.sender)}</strong>${o.time ? ` · ${escapeHtml(o.time)}` : ""}</span>
              <span class="lm-text">${escapeHtml(preview(o.text, 60))}</span>
            </button></li>`;
          }).join("")}
        </ul>
      </section>` : ""}

      ${checkable.length ? `
      <section class="d-section">
        <h3>Check before you trust</h3>
        <ul class="checks">
          ${checkable.map((c) => `
            <li>
              <div><span class="kind">${c.kind}</span><span class="val">${escapeHtml(c.v)}</span></div>
              <a class="btn btn-outline btn-small semak" href="${SEMAK_MULE_URL}" target="_blank" rel="noopener noreferrer"
                 data-copy="${escapeHtml(c.v)}">Check on Semak Mule ↗</a>
            </li>`).join("")}
        </ul>
        <p class="links-note" id="semak-hint">Semak Mule is the police's free scam checker. We copy the number for you. Just paste it there.</p>
      </section>` : ""}

      ${m.extracted.links.length ? `
      <section class="d-section">
        <h3>Links in this message</h3>
        <p class="links-note">Don't open these: ${m.extracted.links.map((l) => `<code>${escapeHtml(l)}</code>`).join(" ")}</p>
      </section>` : ""}

      ${hasReplies ? `
      <section class="d-section">
        <h3>Send a kind reply</h3>
        <div class="tabs" role="tablist" aria-label="Reply language">
          ${LANGS.map((l) => `<button class="tab" type="button" role="tab" data-lang="${l.key}"
              aria-selected="${l.key === firstLang}" ${m.replies[l.key] ? "" : "disabled"}>${l.label}</button>`).join("")}
        </div>
        <p class="reply-box" id="reply-box" role="tabpanel"></p>
        <div class="reply-actions">
          <button class="btn btn-primary btn-small" id="copy-reply" type="button">Copy reply</button>
          <button class="btn btn-outline btn-small speak-btn" id="speak-btn" type="button" aria-pressed="false" hidden><span aria-hidden="true">🔊</span> Read aloud</button>
          <span class="copied" id="copied" aria-live="polite">Copied!</span>
        </div>
        <p class="speak-note" id="speak-note" aria-live="polite"></p>
      </section>` : ""}

      <section class="d-section">
        <h3><span aria-hidden="true">🖼️</span> Warn the group</h3>
        <p class="links-note">Turn this into a picture you can post back into the chat${hasReplies ? ", in the language picked above" : ""}. Links are taken out of the picture.</p>
        <button class="btn btn-outline btn-small" id="make-card" type="button">Make a warning picture</button>
        <div class="card-out" id="card-out" hidden>
          <img id="card-img" class="card-img" alt="">
          <div class="reply-actions">
            <a class="btn btn-primary btn-small" id="card-dl" href="#" download>Save picture</a>
            <button class="btn btn-outline btn-small" id="card-share" type="button" hidden>Share…</button>
          </div>
        </div>
      </section>

      <div class="help-box">
        <h3>Already clicked or paid?</h3>
        <ol class="rescue-steps" id="rescue-steps" hidden></ol>
        <p>Call <a href="tel:997">NSRC 997</a> immediately (24 hours) and contact your bank.</p>
      </div>`;

    setLang(firstLang);

    detailEmpty.hidden = true;
    detailBody.hidden = false;
    detail.scrollTop = 0;

    if (mobileQuery.matches) {
      detail.classList.add("open");
      backdrop.classList.add("show");
      document.body.style.overflow = "hidden";
      const closeBtn = detailBody.querySelector(".sheet-close");
      if (closeBtn) closeBtn.focus({ preventScroll: true });
    }
  }

  function setLang(key) {
    const m = messages[activeIndex];
    if (!m) return;
    currentLang = key;
    const cardOut = detailBody.querySelector("#card-out");
    if (cardOut && !cardOut.hidden && cardOut.dataset.lang !== key) makeCard();
    detailBody.querySelectorAll(".tab").forEach((t) => t.setAttribute("aria-selected", String(t.dataset.lang === key)));
    const box = detailBody.querySelector("#reply-box");
    if (box) {
      box.textContent = m.replies[key] || "";
      box.lang = key;
      box.dataset.lang = key;
    }

    // Rescue steps follow the reply language; with none, the generic NSRC line stays on its own.
    const list = detailBody.querySelector("#rescue-steps");
    const steps = rescueFor(m, key);
    list.innerHTML = steps.map((s) => `<li>${escapeHtml(s)}</li>`).join("");
    list.lang = m.rescue[key].length ? key : "en";
    list.hidden = steps.length === 0;

    stopSpeech(); // changing language stops any reading in progress
    updateSpeakButton();
  }

  function closeDetail() {
    stopSpeech();
    detail.classList.remove("open");
    backdrop.classList.remove("show");
    document.body.style.overflow = "";
    timeline.querySelectorAll(".msg.active, .msg.linked-active").forEach((el) => el.classList.remove("active", "linked-active"));
  }

  /** Bring a message into view in the timeline (the card scrolls on desktop, the page on mobile). */
  function scrollToMessage(pos) {
    const el = timeline.querySelector(`.msg[data-i="${pos}"]`);
    if (!el) return;
    if (mobileQuery.matches) {
      const r = el.getBoundingClientRect();
      window.scrollTo({ top: window.scrollY + r.top - window.innerHeight / 4, behavior: "smooth" });
      return;
    }
    const card = timeline.parentElement;
    const r = el.getBoundingClientRect();
    const c = card.getBoundingClientRect();
    if (r.top >= c.top && r.bottom <= c.bottom) return;
    card.scrollTo({ top: card.scrollTop + (r.top - c.top) - c.height / 3, behavior: "smooth" });
  }

  // ---------- "Spot the scam" quiz ----------
  const QUIZ_MAX_SCAMS = 5;
  const QUIZ_MAX = 10;
  const quiz = { items: [], i: 0, correct: 0, answered: false };

  function shuffle(list) {
    const a = list.slice();
    for (let i = a.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [a[i], a[j]] = [a[j], a[i]];
    }
    return a;
  }

  /** Safe messages worth asking about: real sentences, not media placeholders or deleted messages. */
  function isQuizzableSafe(m) {
    const t = m.text.trim();
    if (/<\s*media omitted\s*>/i.test(t)) return false;
    if (/\b(image|video|audio|sticker|gif|document) omitted\b/i.test(t)) return false;
    if (/this message was deleted/i.test(t)) return false;
    return t.split(/\s+/).filter(Boolean).length >= 4;
  }

  /** All flagged (max 5) plus as many safe messages, shuffled, max 10. Built from the current results only. */
  function buildQuiz() {
    const scams = shuffle(messages.filter((m) => m.level !== "safe")).slice(0, QUIZ_MAX_SCAMS);
    // Scam warnings make the best "not a scam" questions, so they go first.
    const safePool = messages.filter((m) => m.level === "safe" && isQuizzableSafe(m));
    const safe = [
      ...shuffle(safePool.filter((m) => m.warning)),
      ...shuffle(safePool.filter((m) => !m.warning)),
    ].slice(0, scams.length);
    quiz.items = shuffle([...scams, ...safe]).slice(0, QUIZ_MAX);
    quiz.i = 0;
    quiz.correct = 0;
    quiz.answered = false;
  }

  function quizBubble(m, revealed) {
    const isScam = m.level !== "safe";
    const tone = revealed ? (isScam ? m.color : "safe") : "";
    const text = revealed && isScam ? highlight(m.text, m.reasons.map((r) => r.evidence)) : escapeHtml(m.text);
    return `
      <div class="quiz-bubble ${tone}" style="--s-color:${senderColor(m.sender)}">
        <span class="sender">${escapeHtml(m.sender)}</span>
        <p class="text">${text}</p>
      </div>`;
  }

  function renderQuestion() {
    const m = quiz.items[quiz.i];
    const n = quiz.items.length;
    quiz.answered = false;
    quizBody.innerHTML = `
      <div class="quiz-progress">
        <span>Question ${quiz.i + 1} of ${n}</span>
        <span class="quiz-bar" aria-hidden="true"><span style="width:${(quiz.i / n) * 100}%"></span></span>
      </div>
      <p class="quiz-ask" id="quiz-ask" tabindex="-1">Is this message a scam?</p>
      <div id="quiz-msg">${quizBubble(m, false)}</div>
      <div class="quiz-answers" role="group" aria-label="Your answer">
        <button class="quiz-ans" type="button" data-ans="scam"><span aria-hidden="true">🚩</span> Scam</button>
        <button class="quiz-ans" type="button" data-ans="fine"><span aria-hidden="true">👍</span> Looks fine</button>
      </div>
      <div id="quiz-result" class="quiz-result" aria-live="polite"></div>`;
    quizBody.querySelector("#quiz-ask").focus();
  }

  function answerQuestion(ans) {
    if (quiz.answered) return;
    quiz.answered = true;
    const m = quiz.items[quiz.i];
    const isScam = m.level !== "safe";
    const right = (ans === "scam") === isScam;
    if (right) quiz.correct += 1;

    quizBody.querySelectorAll(".quiz-ans").forEach((b) => {
      b.disabled = true;
      if (b.dataset.ans === ans) b.classList.add("chosen");
      if ((b.dataset.ans === "scam") === isScam) b.classList.add("truth");
    });
    quizBody.querySelector("#quiz-msg").innerHTML = quizBubble(m, true);

    const top = m.reasons[0];
    const truth = isScam
      ? `<span class="quiz-pill ${m.color}">${m.probability}% · ${escapeHtml(TONES[m.color].label)}</span>`
      : `<span class="quiz-pill safe">${m.probability}% · Looks safe</span>`;
    const why = isScam
      ? escapeHtml((top && (top.explanation || reasonInfo(top.type).label)) || "This message has warning signs of a scam.")
      : m.warning
        ? "This is a warning about a scam, not a scam. Messages like this help keep the family safe."
        : "This is everyday chat.";
    const last = quiz.i === quiz.items.length - 1;

    quizBody.querySelector("#quiz-result").innerHTML = `
      <p class="quiz-verdict ${right ? "ok" : "no"}">${right ? "✅ Correct!" : "❌ Not quite"}</p>
      <p class="quiz-truth">${truth}</p>
      <p class="quiz-why">${why}</p>
      <button class="btn btn-primary quiz-next" id="quiz-next" type="button">${last ? "See my score" : "Next →"}</button>`;
    quizBody.querySelector("#quiz-next").focus();
  }

  function renderQuizEnd() {
    const n = quiz.items.length;
    const x = quiz.correct;
    const cheer = x === n ? "Perfect! You'd catch these scams in any chat. 🎉"
      : x >= n / 2 ? "Well done. Remember: links, app files and money requests deserve a second look."
      : "Scams can look very real. When in doubt, ask family before you click or pay.";
    quizBody.innerHTML = `
      <div class="quiz-end">
        <p class="quiz-score" id="quiz-score" tabindex="-1">You spotted <strong>${x}</strong> of <strong>${n}</strong></p>
        <p class="quiz-cheer">${cheer}</p>
        <div class="quiz-end-actions">
          <button class="btn btn-primary quiz-big" id="quiz-again" type="button">Try again</button>
          <button class="btn btn-ghost quiz-big" id="quiz-back" type="button">Back to results</button>
        </div>
      </div>`;
    quizBody.querySelector("#quiz-score").focus();
  }

  function openQuiz() {
    stopSpeech();
    buildQuiz();
    if (!quiz.items.length) return;
    if (typeof quizDialog.showModal === "function") quizDialog.showModal();
    else quizDialog.setAttribute("open", "");
    renderQuestion();
  }

  /** Tidy up after the quiz closes (by button, backdrop or Esc) and return focus to the quiz button. */
  function afterQuizClosed() {
    // A late "close" event can arrive after the quiz was reopened; leave the new quiz alone.
    if (quizDialog.open || !quizBody.innerHTML) return;
    quizBody.innerHTML = "";
    if (!quizBtn.hidden) quizBtn.focus({ preventScroll: true });
  }

  function closeQuiz() {
    if (typeof quizDialog.close === "function") quizDialog.close();
    else quizDialog.removeAttribute("open");
    afterQuizClosed();
  }

  quizBtn.addEventListener("click", openQuiz);
  quizClose.addEventListener("click", closeQuiz);
  quizDialog.addEventListener("close", afterQuizClosed); // Esc closes the dialog natively
  // Clicking the dimmed area outside the card closes the quiz.
  quizDialog.addEventListener("click", (e) => { if (e.target === quizDialog) closeQuiz(); });
  quizBody.addEventListener("click", (e) => {
    const ans = e.target.closest(".quiz-ans");
    if (ans && !ans.disabled) { answerQuestion(ans.dataset.ans); return; }
    if (e.target.closest("#quiz-next")) {
      quiz.i += 1;
      if (quiz.i < quiz.items.length) renderQuestion();
      else renderQuizEnd();
      return;
    }
    if (e.target.closest("#quiz-again")) { buildQuiz(); renderQuestion(); return; }
    if (e.target.closest("#quiz-back")) closeQuiz();
  });

  // ---------- Events ----------
  sampleBtn.addEventListener("click", loadSample);

  pasteInput.addEventListener("input", updatePasteCount);
  pasteForm.addEventListener("submit", (e) => { e.preventDefault(); analysePasted(); });
  pasteInput.addEventListener("keydown", (e) => {
    // Ctrl/Cmd + Enter checks the message; plain Enter keeps adding lines.
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); analysePasted(); }
  });
  updatePasteCount();
  fileInput.addEventListener("change", () => analyseFile(fileInput.files[0]));

  ["dragenter", "dragover"].forEach((ev) =>
    dropzone.addEventListener(ev, (e) => { e.preventDefault(); dropzone.classList.add("drag"); }));
  ["dragleave", "dragend"].forEach((ev) =>
    dropzone.addEventListener(ev, (e) => {
      if (e.target === dropzone && !dropzone.contains(e.relatedTarget)) dropzone.classList.remove("drag");
    }));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("drag");
    const file = e.dataTransfer && e.dataTransfer.files[0];
    analyseFile(file);
  });
  // Dropping a file outside the zone shouldn't navigate away from the page.
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => e.preventDefault());

  timeline.addEventListener("click", (e) => {
    const li = e.target.closest(".msg.flagged");
    if (li) openDetail(Number(li.dataset.i));
  });
  timeline.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const li = e.target.closest(".msg.flagged");
    if (li) { e.preventDefault(); openDetail(Number(li.dataset.i)); }
  });

  detailBody.addEventListener("click", async (e) => {
    const tab = e.target.closest(".tab");
    if (tab && !tab.disabled) { setLang(tab.dataset.lang); return; }

    if (e.target.closest(".sheet-close")) {
      closeDetail();
      const li = timeline.querySelector(`.msg[data-i="${activeIndex}"] .bubble`);
      if (li) li.focus({ preventScroll: true });
      return;
    }

    if (e.target.closest(".to-summary")) { showSummary(); return; }
    if (e.target.closest("#make-card")) { makeCard(); return; }
    if (e.target.closest("#card-share")) { shareCard(); return; }

    const linkedBtn = e.target.closest(".linked-msg");
    if (linkedBtn) {
      const pos = Number(linkedBtn.dataset.pos);
      const target = messages[pos];
      if (target && target.level !== "safe") {
        openDetail(pos);
        if (!mobileQuery.matches) scrollToMessage(pos); // on phones the sheet stays on top
      } else {
        closeDetail();
        scrollToMessage(pos);
      }
      return;
    }

    if (e.target.closest("#speak-btn")) {
      if (currentUtterance) stopSpeech();
      else speakReply();
      return;
    }

    if (e.target.closest("#copy-reply")) {
      const box = detailBody.querySelector("#reply-box");
      const ok = await copyText(box.textContent);
      const msg = detailBody.querySelector("#copied");
      msg.textContent = ok ? "Copied!" : "Couldn't copy. Select the text instead.";
      msg.classList.add("show");
      clearTimeout(msg._t);
      msg._t = setTimeout(() => msg.classList.remove("show"), 2000);
      return;
    }

    const semak = e.target.closest(".semak");
    if (semak) {
      // Let the link open in a new tab; also copy the number so it can be pasted.
      const ok = await copyText(semak.dataset.copy);
      const hint = detailBody.querySelector("#semak-hint");
      if (hint && ok) hint.textContent = `Copied ${semak.dataset.copy}. Paste it into the search box on Semak Mule.`;
    }
  });

  backdrop.addEventListener("click", closeDetail);
  detailEmpty.addEventListener("click", onSummaryClick);
  summaryMobile.addEventListener("click", onSummaryClick);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !quizDialog.open && detail.classList.contains("open")) closeDetail();
  });
  mobileQuery.addEventListener("change", () => {
    if (!mobileQuery.matches) closeDetail();
  });

  onlyFlagged.addEventListener("change", () => {
    timeline.classList.toggle("only-flagged", onlyFlagged.checked);
    if (onlyFlagged.checked) timeline.parentElement.scrollTo({ top: 0, behavior: "smooth" });
  });

  function goHome() {
    renderToken++; // cancel any pending auto-open from the last results
    if (quizDialog.open) closeQuiz();
    closeDetail();
    fileInput.value = "";
    errorEl.hidden = true;
    show(uploadView);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  /** "Back" and "Check another chat": step back through history when we added an entry. */
  function goBack() {
    if (history.state && history.state.bising === "results") history.back(); // -> popstate -> goHome
    else goHome();
  }

  resetBtn.addEventListener("click", goBack);
  backBtn.addEventListener("click", goBack);
  window.addEventListener("popstate", () => {
    if (uploadView.hidden) goHome();
  });
})();
