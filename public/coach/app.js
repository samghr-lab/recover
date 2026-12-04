const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const CFG = window.IP_CONFIG || {};

const state = {
  token: safeGet("ip_token"),
  mode: "register",
  tab: "auth",
  q: null,          // current question {question, tip, followup}
  next: null,       // follow-up question that came back with the last evaluation
  asked: [],
  recording: false,
  rec: null,
  speakMs: 0,
  startedAt: 0,
  timerId: null,
  base: "",
  lastRes: null,    // time of the last speech-recognition result
  pauses: 0,
  longest: 0,
  interrupting: false,
  interruptions: 0,
  flags: {},
  rated: false,
};

function safeGet(k) { try { return localStorage.getItem(k); } catch { return null; } }
function safeSet(k, v) { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch {} }

async function api(path, body) {
  const res = await fetch("/api/" + path, {
    method: body ? "POST" : "GET",
    headers: { "content-type": "application/json", ...(state.token ? { authorization: "Bearer " + state.token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && state.token) {
      logout();
      const el = $("#auth-error");
      if (el) el.textContent = "Your session has ended. Please log in again."; // after logout(): the tab switch must not clear it
    }
    throw new Error(data.error || `Something went wrong (code ${res.status}). Please try again.`);
  }
  return data;
}

/* ---------- Auth ---------- */
function setAuthMode(mode) {
  state.mode = mode;
  $("#tab-register").classList.toggle("active", mode === "register");
  $("#tab-login").classList.toggle("active", mode === "login");
  $("#name-row").hidden = mode === "login";
  $("#f-name").required = mode === "register";
  $("#auth-submit").textContent = mode === "register" ? "Create free account" : "Log in";
  $("#f-pass").autocomplete = mode === "register" ? "new-password" : "current-password";
  $("#auth-error").textContent = "";
  $("#auth-ok").hidden = true;
  $("#forgot").hidden = mode !== "login";
}
// "Email us" link: opens the person's mail app with the message already written.
function updateForgotMail() {
  const to = CFG.contactEmail || "";
  const who = $("#f-email").value.trim();
  $("#forgot-mail").href = `mailto:${to}?subject=${encodeURIComponent("Password reset - Velodesk IT AI Coach")}&body=${encodeURIComponent(`Hello,\nI forgot my password. Please send me a reset link.\nMy account email: ${who}\n`)}`;
  $("#forgot-mail").textContent = to ? `Email us at ${to}` : "Email us";
}
$("#f-email").addEventListener("input", updateForgotMail);
updateForgotMail();

/* ---------- Reset password (opened from the link we send) ---------- */
// The reset link keeps the token in the URL FRAGMENT (#reset=...): a fragment is never sent to the server or in Referer. Links issued before this change used ?reset= and still work.
const resetToken = new URLSearchParams(location.hash.replace(/^#/, "")).get("reset") || new URLSearchParams(location.search).get("reset") || "";
if (resetToken) history.replaceState(null, "", location.pathname); // the token leaves the address bar and history immediately; it stays in memory for the form
$("#r-show").onchange = (e) => { $("#r-pass").type = e.target.checked ? "text" : "password"; };
$("#reset-form").onsubmit = async (e) => {
  e.preventDefault();
  $("#reset-error").textContent = "";
  try {
    await api("reset-password", { token: resetToken, password: $("#r-pass").value });
    $("#reset-ok").hidden = false;
    $("#reset-form").querySelector("button").hidden = true;
    setTimeout(() => { setAuthMode("login"); setTab("auth"); }, 2500);
  } catch (err) { $("#reset-error").textContent = err.message; }
};

$("#show-pass").onchange = (e) => { $("#f-pass").type = e.target.checked ? "text" : "password"; };
$("#tab-register").onclick = () => setAuthMode("register");
$("#tab-login").onclick = () => setAuthMode("login");

$("#auth-form").onsubmit = async (e) => {
  e.preventDefault();
  const btn = $("#auth-submit");
  btn.disabled = true;
  $("#auth-error").textContent = "";
  try {
    const body = { email: $("#f-email").value, password: $("#f-pass").value };
    if (state.mode === "register") body.name = $("#f-name").value;
    const out = await api(state.mode, body);
    if (state.mode === "register") {
      // Ask the new user to log in once with the password they just chose.
      setAuthMode("login");
      $("#f-pass").value = "";
      $("#auth-ok").textContent = "✅ Done. Now log in with your email and password. If this email already had an account, use that account's password (forgot it? use the link below).";
      $("#auth-ok").hidden = false;
      $("#f-pass").focus();
      return;
    }
    state.token = out.token;
    safeSet("ip_token", out.token);
    enterApp();
  } catch (err) {
    $("#auth-error").textContent = err.message;
  } finally {
    btn.disabled = false;
  }
};

function logout() {
  state.token = null;
  safeSet("ip_token", null);
  stopRec();
  if ("speechSynthesis" in window) speechSynthesis.cancel();
  updateNav();
  setTab("auth");
}
$("#logout").onclick = logout;
// "Log out on all devices": the server ends every session of this account, then this device logs out too.
$("#logout-all").onclick = async () => {
  let failed = false;
  try { await api("sessions", { action: "logout_all" }); } catch (e) { failed = !/session has ended|log in again/i.test(String(e.message)); } // a 401 means it is already ended
  logout();
  if (failed) $("#auth-error").textContent = "You are logged out here, but we could not end your other sessions. Log in and try again."; // never claim success
};

function show(id) {
  for (const s of ["auth", "practice", "progress", "about", "feedback", "verify", "reset"]) $("#" + s).hidden = s !== id;
}

// Signed-out visitors see Sign in / About / Feedback; signed-in users see everything.
function updateNav() {
  const on = !!state.token;
  document.querySelectorAll(".auth-only").forEach((e) => (e.hidden = !on));
  document.querySelectorAll(".guest-only").forEach((e) => (e.hidden = on));
}

function enterApp() {
  updateNav();
  setTab("practice");
}

document.querySelectorAll("nav [data-tab]").forEach((b) => (b.onclick = () => setTab(b.dataset.tab)));
function setTab(tab) {
  if (!state.token && (tab === "practice" || tab === "progress")) tab = "auth";
  if (tab !== "verify" && tab !== "reset" && /[?&](verify|reset)=/.test(location.search)) history.replaceState(null, "", location.pathname);
  state.tab = tab;
  document.querySelectorAll("nav [data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  show(tab);
  if (tab === "progress") loadProgress();
  if (tab === "practice") refreshQuota();
  window.scrollTo({ top: 0 });
}

// Any element with data-go="about" / "feedback" / ... jumps to that page.
document.querySelectorAll("[data-go]").forEach((el) => el.addEventListener("click", (e) => { e.preventDefault(); setTab(el.dataset.go); }));

async function refreshQuota() {
  try {
    const p = await api("progress");
    $("#quota").textContent = `Hi ${p.user.name}! ${p.stats.remainingToday} of ${p.stats.limit} AI requests left today · ${p.stats.streak}-day streak 🔥`;
    renderBonus(p.stats.bonus, p.stats.bonusPerNetwork);
  } catch {}
}

/* ---------- Follow bonus (honor system) ---------- */
const bonusTimers = {};
function renderBonus(bonus, per) {
  const S = CFG.social || {};
  const box = $("#bonus");
  if (!box || !per) return;
  $("#bonus-n").textContent = per;
  const nets = [["facebook", "Facebook"], ["linkedin", "LinkedIn"], ["instagram", "Instagram"]].filter(([k]) => /^https:\/\//.test(String(S[k] || "")));
  box.hidden = !nets.length;
  $("#bonus-rows").innerHTML = nets.map(([k, n]) => bonus && bonus[k]
    ? `<div class="bonus-row"><span>${n}</span><span class="done">✅ +${per} per day unlocked</span></div>`
    : `<div class="bonus-row" data-net="${k}"><span>${n}</span><span class="btns"><button type="button" data-act="follow">Follow on ${n}</button><button type="button" data-act="claim" disabled>I followed</button></span><span class="small-note" data-msg></span></div>`).join("");
  $("#bonus-rows").querySelectorAll(".bonus-row[data-net]").forEach((row) => {
    const net = row.dataset.net, msg = row.querySelector("[data-msg]"), claim = row.querySelector('[data-act="claim"]');
    row.querySelector('[data-act="follow"]').addEventListener("click", async () => {
      window.open(S[net], "_blank", "noopener,noreferrer");
      try { await api("bonus", { network: net, step: "start" }); } catch (e) { msg.textContent = e.message; return; }
      let left = 15;
      clearInterval(bonusTimers[net]);
      msg.textContent = `Follow us, then press "I followed" in ${left}s`;
      bonusTimers[net] = setInterval(() => {
        left--;
        if (left <= 0) { clearInterval(bonusTimers[net]); claim.disabled = false; msg.textContent = ""; }
        else msg.textContent = `Follow us, then press "I followed" in ${left}s`;
      }, 1000);
    });
    claim.addEventListener("click", async () => {
      claim.disabled = true;
      try {
        const out = await api("bonus", { network: net, step: "claim" });
        $("#quota").textContent = `${out.remaining} of ${out.limit} AI requests left today`;
        renderBonus(out.bonus, out.perNetwork);
      } catch (e) { msg.textContent = e.message; claim.disabled = false; }
    });
  });
}

/* ---------- Languages: speech codes, filler words, interruption lines ---------- */
const LANGS = {
  en: {
    speech: "en-US",
    fillers: ["um+", "uh+", "er+", "erm", "you know", "i mean", "basically", "kind of", "sort of"],
    say: { idle: "I'm still waiting. Please continue.", long: "Let's wrap up. Can you give me the key point in one sentence?", filler: "You're using a lot of filler words. Take a breath and be more direct." },
  },
  fr: {
    speech: "fr-FR",
    fillers: ["euh+", "heu+", "hum+", "ben", "du coup", "genre", "voilà", "en fait", "quoi"],
    say: { idle: "J'attends toujours votre réponse. Continuez, s'il vous plaît.", long: "Concluons. Pouvez-vous me donner l'essentiel en une phrase ?", filler: "Vous utilisez beaucoup de mots de remplissage. Respirez et soyez plus direct." },
  },
  ar: {
    speech: "ar-SA",
    fillers: ["يعني", "ام+", "اه+", "آه+", "طيب"],
    say: { idle: "ما زلت أنتظر إجابتك. تفضل بالمتابعة.", long: "لنختم. هل يمكنك تلخيص الفكرة الأساسية في جملة واحدة؟", filler: "أنت تستخدم كلمات حشو كثيرة. خذ نفسًا وكن أكثر مباشرة." },
  },
  es: {
    speech: "es-ES",
    fillers: ["eh+", "em+", "mmm+", "o sea", "digamos", "básicamente", "pues nada"],
    say: { idle: "Sigo esperando su respuesta. Continúe, por favor.", long: "Vamos a cerrar. ¿Puede darme lo esencial en una frase?", filler: "Está usando muchas muletillas. Respire y sea más directo." },
  },
  de: {
    speech: "de-DE",
    fillers: ["äh+", "ähm+", "öhm+", "sozusagen", "quasi", "halt", "irgendwie"],
    say: { idle: "Ich warte noch auf Ihre Antwort. Bitte fahren Sie fort.", long: "Kommen wir zum Schluss. Können Sie das Wesentliche in einem Satz sagen?", filler: "Sie benutzen viele Füllwörter. Atmen Sie durch und werden Sie direkter." },
  },
  ja: {
    speech: "ja-JP",
    unbounded: true, // Japanese has no spaces between words
    fillers: ["えっと", "えーと", "ええと", "あのー", "あの", "うーん", "そのー", "まあ"],
    say: { idle: "まだお答えをお待ちしています。続けてください。", long: "そろそろまとめましょう。要点を一文で言えますか？", filler: "フィラーが多いです。深呼吸して、もっと端的に話してください。" },
  },
};
for (const L of Object.values(LANGS)) {
  const body = L.fillers.join("|");
  L.re = L.unbounded
    ? new RegExp(`(?:${body})`, "gu")
    : new RegExp(`(^|[^\\p{L}\\p{N}])(?:${body})(?![\\p{L}\\p{N}])`, "giu");
}

const lang = () => $("#s-lang").value;
// Japanese is written without spaces, so count about 2 characters per "word".
const unitsOf = (t, l) => (l === "ja" ? Math.round(t.replace(/\s/g, "").length / 2) : (t.trim().match(/\S+/g) || []).length);
const countWords = (t) => unitsOf(t, lang());
const fillersIn = (t, l) => (t.match(LANGS[l].re) || []).length;
const countFillers = (t) => fillersIn(t, lang());

/* ---------- Voice ---------- */
const SR = window.SpeechRecognition || window.webkitSpeechRecognition;

let VOICES = [];
function loadVoices() { if ("speechSynthesis" in window) VOICES = speechSynthesis.getVoices(); }
loadVoices();
if ("speechSynthesis" in window) speechSynthesis.onvoiceschanged = loadVoices;
const normLang = (c) => String(c || "").replace("_", "-").toLowerCase();
function voiceFor(code) {
  const c = normLang(code), same = VOICES.filter((v) => normLang(v.lang).startsWith(c.slice(0, 2)));
  return same.find((v) => normLang(v.lang) === c) || same[0] || null;
}
// Shown when the device has voices but none for the chosen language (common for Arabic on some PCs).
function voiceNote() {
  const note = $("#voice-note");
  const missing = VOICES.length > 0 && !voiceFor(LANGS[lang()].speech);
  note.hidden = !missing;
  if (missing) note.textContent = `🔇 This device has no ${$("#s-lang").selectedOptions[0].textContent} voice installed, so you can read the question but not hear it. To hear it, add that voice in your phone or computer's language / text-to-speech settings.`;
  return missing;
}
$("#s-lang").addEventListener("change", () => { loadVoices(); voiceNote(); });

function speak(text, done) {
  if (!("speechSynthesis" in window)) { done?.(); return; }
  speechSynthesis.cancel();
  loadVoices();
  if (voiceNote()) { done?.(); return; } // never read Arabic (etc.) with a wrong-language voice
  const code = LANGS[lang()].speech;
  const u = new SpeechSynthesisUtterance(text);
  u.lang = code;
  const v = voiceFor(code);
  try { if (v) u.voice = v; } catch {}
  u.rate = 0.96;
  if (done) { u.onend = done; u.onerror = done; }
  speechSynthesis.speak(u);
}

function updateMeters() {
  const t = $("#transcript").value;
  const ms = state.speakMs + (state.recording ? Date.now() - state.startedAt : 0);
  const s = Math.floor(ms / 1000);
  $("#timer").textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
  $("#live-words").textContent = `${countWords(t)} words`;
  $("#live-fillers").textContent = `${countFillers(t)} fillers`;
  $("#live-pauses").textContent = `${state.pauses} pauses`;
}

// Pressure mode: simple rules, no AI call, so it costs no quota.
function monitor() {
  if (!state.recording || state.interrupting || !$("#s-pressure").checked || state.interruptions >= 2) return;
  const now = Date.now();
  const text = $("#transcript").value;
  const elapsed = (state.speakMs + now - state.startedAt) / 1000;
  const idle = state.lastRes ? (now - state.lastRes) / 1000 : 0;
  let key = null;
  if (countWords(text) > 0 && idle >= 8) key = "idle";
  else if (elapsed >= 90 && !state.flags.long) key = "long";
  else if (countFillers(text) >= 6 && !state.flags.filler) key = "filler";
  if (key) { state.flags[key] = true; interrupt(key); }
}

function interrupt(key) {
  const text = LANGS[lang()].say[key];
  state.interrupting = true;
  state.interruptions++;
  const box = $("#interrupt");
  box.textContent = "🛑 " + text;
  box.hidden = false;
  try { state.rec?.stop(); } catch {}
  const resume = () => {
    if (!state.interrupting) return;
    state.interrupting = false;
    state.lastRes = null;
    if (state.recording) { try { state.rec.start(); } catch {} }
  };
  speak(text, resume);
  setTimeout(resume, 12000);
}

function startRec() {
  if (!SR) { $("#no-speech").hidden = false; $("#transcript").focus(); return; }
  if (state.recording) return;
  if ("speechSynthesis" in window) speechSynthesis.cancel();
  $("#interrupt").hidden = true;
  const r = new SR();
  r.lang = LANGS[lang()].speech;
  r.continuous = true;
  r.interimResults = true;
  state.base = $("#transcript").value.trim();
  state.lastRes = null;
  let finals = "";
  r.onresult = (e) => {
    const now = Date.now();
    if (state.lastRes && now - state.lastRes > 3500) {
      state.pauses++;
      state.longest = Math.max(state.longest, (now - state.lastRes) / 1000);
    }
    state.lastRes = now;
    let interim = "";
    for (let i = e.resultIndex; i < e.results.length; i++) {
      const t = e.results[i][0].transcript;
      if (e.results[i].isFinal) finals += (finals ? " " : "") + t.trim();
      else interim += t;
    }
    $("#transcript").value = [state.base, finals, interim].filter(Boolean).join(" ").trim();
    updateMeters();
  };
  r.onerror = (e) => {
    if (e.error === "not-allowed" || e.error === "service-not-allowed") {
      $("#coach-error").textContent = "Microphone blocked. Allow microphone access for this site, or type your answer.";
      state.recording = false;
      clearInterval(state.timerId);
      setMicUi(false);
    }
  };
  r.onend = () => {
    if (state.recording && !state.interrupting) { try { r.start(); } catch {} }
  };
  state.rec = r;
  state.recording = true;
  state.startedAt = Date.now();
  state.timerId = setInterval(() => { updateMeters(); monitor(); }, 500);
  try { r.start(); } catch {}
  setMicUi(true);
}

function stopRec() {
  if (!state.recording) return;
  state.recording = false;
  state.interrupting = false;
  state.speakMs += Date.now() - state.startedAt;
  clearInterval(state.timerId);
  try { state.rec?.stop(); } catch {}
  setMicUi(false);
  updateMeters();
}

function setMicUi(on) {
  $("#mic").classList.toggle("rec", on);
  $("#mic-label").textContent = on ? "Tap to stop" : "Tap to answer";
}
$("#mic").onclick = () => (state.recording ? stopRec() : startRec());
$("#transcript").oninput = updateMeters;
if (!SR) $("#no-speech").hidden = false;

/* ---------- Questions ---------- */
function settings() {
  return {
    lang: lang(),
    role: $("#s-role-custom").value.trim() || $("#s-role").value,
    mode: $("#s-mode").value,
    difficulty: $("#s-level").value,
    persona: $("#s-persona").value,
    targetWeak: $("#s-weak").checked,
  };
}

function showQuestion(q) {
  state.q = q;
  state.asked.push(q.question);
  state.pauses = 0; state.longest = 0; state.interruptions = 0; state.flags = {}; state.speakMs = 0; state.lastRes = null;
  $("#qtext").textContent = q.question;
  $("#qtip").textContent = q.tip ? "💡 " + q.tip : "";
  $("#followtag").hidden = !q.followup;
  $("#interrupt").hidden = true;
  $("#transcript").value = "";
  $("#coach-error").textContent = "";
  $("#result").hidden = true;
  updateMeters();
  $("#stage").hidden = false;
  $("#start").textContent = "Change settings & restart";
  speak(q.question);
}

async function newQuestion() {
  stopRec();
  state.next = null;
  $("#coach-error").textContent = "";
  $("#result").hidden = true;
  $("#loading").hidden = false;
  $("#loading p").textContent = "Your interviewer is preparing a question…";
  $("#stage").hidden = true;
  try {
    const out = await api("coach", { action: "question", ...settings(), asked: state.asked.slice(-8) });
    showQuestion({ question: out.question, tip: out.tip, followup: false });
    $("#quota").textContent = `${out.remaining} AI requests left today`;
  } catch (err) {
    $("#quota").textContent = err.message;
    if (state.q) $("#stage").hidden = false;
  } finally {
    $("#loading").hidden = true;
  }
}

// The next question normally arrives together with the feedback, so it costs no extra AI request.
function nextQuestion() {
  const wantsFollow = $("#s-follow").checked || $("#s-mode").value === "case";
  if (wantsFollow && state.next?.question) {
    stopRec();
    showQuestion({ question: state.next.question, tip: "", followup: true });
    state.next = null;
    window.scrollTo({ top: 0, behavior: "smooth" });
  } else {
    newQuestion();
  }
}

$("#start").onclick = () => { state.asked = []; state.q = null; newQuestion(); };
$("#skip").onclick = newQuestion;
$("#listen").onclick = () => state.q && speak(state.q.question);

// Swipe: right = answer now, left = skip
(() => {
  const card = $("#qcard");
  let x0 = null;
  card.addEventListener("pointerdown", (e) => { x0 = e.clientX; });
  card.addEventListener("pointermove", (e) => {
    if (x0 == null) return;
    const dx = e.clientX - x0;
    card.style.transform = `translateX(${dx}px) rotate(${dx / 30}deg)`;
    card.style.opacity = String(1 - Math.min(Math.abs(dx) / 400, 0.5));
  });
  const end = (e) => {
    if (x0 == null) return;
    const dx = e.clientX - x0;
    x0 = null;
    card.style.transform = ""; card.style.opacity = "";
    if (dx < -100) newQuestion();
    else if (dx > 100) { $("#mic").scrollIntoView({ behavior: "smooth", block: "center" }); startRec(); }
  };
  card.addEventListener("pointerup", end);
  card.addEventListener("pointercancel", () => { x0 = null; card.style.transform = ""; card.style.opacity = ""; });
})();

/* ---------- Delivery confidence (estimated from pace, pauses and filler words) ---------- */
function confidence(words, wpm, fillers, pauses, longest) {
  let c = 10;
  const per100 = words ? (fillers / words) * 100 : 0;
  c -= Math.min(3, per100 * 0.6);
  c -= Math.min(3, (pauses || 0) * 0.75);
  if (wpm) {
    if (wpm < 100) c -= 1.5; else if (wpm < 115) c -= 0.7;
    else if (wpm > 190) c -= 1.5; else if (wpm > 175) c -= 0.7;
  }
  if (longest > 8) c -= 1;
  return Math.max(0, Math.round(c * 10) / 10);
}

/* ---------- Evaluate ---------- */
$("#submit").onclick = async () => {
  stopRec();
  const answer = $("#transcript").value.trim();
  const err = $("#coach-error");
  err.textContent = "";
  const tooShort = lang() === "ja" ? answer.length < 15 : countWords(answer) < 5;
  if (tooShort) { err.textContent = "Say or type a bit more (at least a few words)."; return; }
  const words = countWords(answer);
  const secs = state.speakMs / 1000;
  const wpm = secs > 5 ? Math.round(words / (secs / 60)) : null;
  const fillers = countFillers(answer);
  const pauses = state.pauses;
  const longest = state.longest;

  $("#loading").hidden = false;
  $("#loading p").textContent = "Your coach is reviewing your answer…";
  $("#submit").disabled = true;
  try {
    const out = await api("coach", { action: "evaluate", ...settings(), question: state.q.question, answer, wpm, fillers, pauses });
    state.next = out.next_question ? { question: out.next_question } : null;
    renderResult(out, { wpm, fillers, words, pauses, longest });
    $("#quota").textContent = `${out.remaining} AI requests left today`;
  } catch (e) {
    err.textContent = e.message;
  } finally {
    $("#loading").hidden = true;
    $("#submit").disabled = false;
  }
};

function gauge(score, label) {
  const pct = Math.max(0, Math.min(10, score)) / 10;
  const c = 2 * Math.PI * 34;
  const col = score >= 7.5 ? "var(--good)" : score >= 5 ? "var(--warn)" : "var(--bad)";
  return `<div class="gauge"><svg viewBox="0 0 84 84" role="img" aria-label="${esc(label)} ${score} out of 10">
    <circle cx="42" cy="42" r="34" fill="none" stroke="var(--line)" stroke-width="8"/>
    <circle cx="42" cy="42" r="34" fill="none" stroke="${col}" stroke-width="8" stroke-linecap="round"
      stroke-dasharray="${(c * pct).toFixed(1)} ${c.toFixed(1)}" transform="rotate(-90 42 42)"/>
    <text x="42" y="48" text-anchor="middle" font-size="20" font-weight="700" fill="var(--text)">${score}</text></svg><b>${esc(label)}</b></div>`;
}

function paceNote(wpm) {
  if (!wpm) return "Speak for at least 5 seconds to measure pace.";
  if (wpm < 110) return `${wpm} wpm: a bit slow. Aim for 120-160.`;
  if (wpm > 175) return `${wpm} wpm: fast. Slow down so the interviewer can follow.`;
  return `${wpm} wpm: a clear, natural pace.`;
}

function followHtml() {
  const S = CFG.social || {};
  return [["Facebook", S.facebook], ["LinkedIn", S.linkedin], ["Instagram", S.instagram]]
    .filter(([, u]) => /^https:\/\//.test(String(u || "")))
    .map(([n, u]) => `<a class="pill" href="${esc(u)}" target="_blank" rel="noopener noreferrer">${n}</a>`)
    .join("");
}

function ratingBox() {
  return `<div class="rate" id="rate"><p class="small-note center">How was this session? Your rating helps us improve (optional).</p>
    <div class="stars" role="radiogroup" aria-label="Rate this session">${[1, 2, 3, 4, 5].map((n) => `<button type="button" class="star" data-v="${n}" role="radio" aria-checked="false" aria-label="${n} star${n > 1 ? "s" : ""}">★</button>`).join("")}</div>
    <textarea id="rate-msg" rows="2" maxlength="300" placeholder="Leave a quick comment (optional)"></textarea>
    <button class="ghost" id="rate-send" type="button" disabled>Send rating</button>
    <p class="error" id="rate-err" role="alert"></p></div>`;
}
function bindRating() {
  if (!$("#rate")) return;
  let stars = 0;
  const all = document.querySelectorAll("#rate .star");
  all.forEach((b) => (b.onclick = () => {
    stars = +b.dataset.v;
    all.forEach((x) => { x.classList.toggle("on", +x.dataset.v <= stars); x.setAttribute("aria-checked", String(+x.dataset.v === stars)); });
    $("#rate-send").disabled = false;
  }));
  $("#rate-send").onclick = async () => {
    $("#rate-err").textContent = "";
    try {
      await api("feedback", { type: "rating", rating: stars, message: $("#rate-msg").value, context: { tab: "practice", lang: lang(), mode: $("#s-mode").value, persona: $("#s-persona").value } });
      state.rated = true;
      $("#rate").innerHTML = '<p class="ok center">Thank you for your rating! 💙</p>';
    } catch (e) { $("#rate-err").textContent = e.message; }
  };
}

function renderResult(r, m) {
  const t = r.technical, l = r.language;
  const conf = confidence(m.words, m.wpm, m.fillers, m.pauses, m.longest);
  const star = ["situation", "task", "action", "result"].map((k) => `<span class="chip ${t.star[k] ? "ok" : "no"}">${t.star[k] ? "✓" : "✗"} ${k}</span>`).join("");
  const li = (a) => a.map((x) => `<li dir="auto">${esc(x)}</li>`).join("") || "<li>-</li>";
  const fol = followHtml();
  const follow = $("#s-follow").checked || $("#s-mode").value === "case";
  $("#result").innerHTML = `
    <div class="card">
      ${r.reaction ? `<blockquote class="react" dir="auto">${esc(r.reaction)}</blockquote>` : ""}
      <div class="scores">${gauge(t.score, "Technical")}${gauge(l.score, "Language")}${gauge(conf, "Delivery")}
        <div class="gauge"><div class="gauge-num">${m.fillers}</div><b>filler words</b></div>
        <div class="gauge"><div class="gauge-note">${esc(paceNote(m.wpm))}</div><b>speaking pace · ${m.pauses} long pauses</b></div>
      </div>
      <p class="small-note">Delivery is an estimate from pace, pauses and filler words. It is not a voice or face analysis.</p>
      <div class="cols">
        <div><h3>🛠️ Technical</h3><p dir="auto">${esc(t.relevance)}</p><div class="chips">${star}</div>
          <h3>Strengths</h3><ul class="clean">${li(t.strengths)}</ul><h3>To improve</h3><ul class="clean">${li(t.gaps)}</ul></div>
        <div><h3>🗣️ Language</h3>
          ${l.corrections.map((c) => `<p class="fix" dir="auto"><del>${esc(c.original)}</del> → <ins>${esc(c.fixed)}</ins><br><span class="muted small">${esc(c.why)}</span></p>`).join("") || "<p>No corrections needed. Nice!</p>"}
          <h3>Pro vocabulary</h3><div class="chips">${l.vocab_upgrades.map((v) => `<span class="chip" dir="auto">${esc(v.from)} → <b>${esc(v.to)}</b></span>`).join("") || "-"}</div></div>
      </div>
      <h3>✨ A stronger version of your answer</h3>
      <div class="ideal" dir="auto">${esc(r.ideal_answer)}</div>
      <p><button class="ghost" id="hear-ideal">🔊 Listen to it</button></p>
      <h3>📚 Terms to learn</h3>
      <ul class="clean">${r.key_terms.map((k) => `<li class="term" dir="auto"><b>${esc(k.term)}</b>: ${esc(k.meaning)}</li>`).join("")}</ul>
      ${r.next_tip ? `<p class="tip" dir="auto">🎯 Next time: ${esc(r.next_tip)}</p>` : ""}
      ${t.score >= 8 && fol ? `<p class="small-note center">🎉 Great answer! Help us keep free education growing: follow us.</p><div class="social">${fol}</div>` : ""}
      ${state.rated ? "" : ratingBox()}
      <button class="primary wide" id="next-q">${follow && r.next_question ? "Next question (follow-up)" : "Next question"}</button>
    </div>`;
  $("#result").hidden = false;
  $("#hear-ideal").onclick = () => speak(r.ideal_answer);
  bindRating();
  $("#next-q").onclick = nextQuestion;
  $("#result").scrollIntoView({ behavior: "smooth" });
}

/* ---------- Progress ---------- */
function lineChart(series) {
  if (series.length < 2) return `<p class="muted">Complete at least 2 answers to see your trend.</p>`;
  const W = 600, H = 180, P = 24;
  const x = (i) => P + (i * (W - 2 * P)) / (series.length - 1);
  const y = (v) => H - P - (v / 10) * (H - 2 * P);
  const path = (k) => series.map((s, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(s[k]).toFixed(1)}`).join(" ");
  const grid = [0, 5, 10].map((v) => `<line x1="${P}" x2="${W - P}" y1="${y(v)}" y2="${y(v)}" stroke="var(--line)"/><text x="2" y="${y(v) + 4}" font-size="10" fill="var(--muted)">${v}</text>`).join("");
  return `<svg viewBox="0 0 ${W} ${H}" class="trend" role="img" aria-label="Score trend over your last answers">${grid}
    <path d="${path("tech")}" fill="none" stroke="var(--accent)" stroke-width="3"/><path d="${path("lang")}" fill="none" stroke="var(--accent2)" stroke-width="3"/></svg>
    <div class="legend"><span class="lg-tech">● Technical</span><span class="lg-lang">● Language</span></div>`;
}

const avgOf = (a) => (a.length ? Math.round((a.reduce((x, y) => x + y, 0) / a.length) * 10) / 10 : 0);
const confOf = (h) => confidence(unitsOf(h.answer || "", h.lang || "en"), h.wpm, h.fillers || 0, h.pauses || 0, 0);
const uniqLatest = (arr, n) => [...new Set(arr.filter(Boolean))].slice(0, n);

function weakCard(p) {
  const miss = Object.entries(p.weak?.miss || {});
  const gaps = p.weak?.gaps || [];
  if (p.stats.total < 5) {
    return `<div class="card"><h2>🎯 Your weak spots</h2><p class="muted">After 5 answers the coach finds your recurring weak spots and tests them again in your next questions.</p></div>`;
  }
  if (!miss.length && !gaps.length) return "";
  return `<div class="card"><h2>🎯 Your recurring weak spots</h2>
    ${miss.map(([k, pct]) => `<div class="weakrow">STAR step <b>${esc(k)}</b> is missing in ${pct}% of your recent answers<div class="bar"><i data-w="${pct}"></i></div></div>`).join("")}
    ${gaps.length ? `<h3>Recent gaps</h3><ul class="clean">${gaps.map((g) => `<li dir="auto">${esc(g)}</li>`).join("")}</ul>` : ""}
    <p class="small-note">The coach keeps testing these in your next questions (you can turn this off before starting).</p></div>`;
}

async function loadProgress() {
  const box = $("#progress");
  box.innerHTML = `<div class="card center"><div class="spinner"></div></div>`;
  try {
    const p = await api("progress");
    state.progress = p;
    const s = p.stats;
    const conf = avgOf(p.history.map(confOf));
    const fol = followHtml();
    box.innerHTML = `
      <div class="stats">
        <div class="stat"><strong>${s.total}</strong><span>answers practiced</span></div>
        <div class="stat"><strong>${s.avgTech || "-"}</strong><span>avg technical</span></div>
        <div class="stat"><strong>${s.avgLang || "-"}</strong><span>avg language</span></div>
        <div class="stat"><strong>${conf || "-"}</strong><span>avg delivery</span></div>
        <div class="stat"><strong>${s.streak}🔥</strong><span>day streak</span></div>
        <div class="stat"><strong>${s.avgWpm || "-"}</strong><span>avg words/min</span></div>
      </div>
      <div class="row-actions"><button class="primary" id="pdf"${s.total ? "" : " disabled"}>📄 Download my PDF report</button></div>
      <p class="small-note">Your browser's print window opens: choose "Save as PDF". With 5 or more answers the report gets a verification number and QR code. Anyone who has that link can see your name and average scores.</p>
      <div class="card"><h2>Your trend</h2>${lineChart(p.series)}</div>
      ${weakCard(p)}
      <div class="card"><h2>📚 Your vocabulary bank</h2><div class="chips">${p.terms.map((t) => `<span class="chip" dir="auto">${esc(t.term)}${t.count > 1 ? " ×" + t.count : ""}</span>`).join("") || '<span class="muted">Terms you learn will collect here.</span>'}</div></div>
      <div class="card"><h2>History</h2>${p.history.map((h) => `
        <details class="hist"><summary><span dir="auto">${esc(h.question)}</span><span class="muted small">${new Date(h.ts).toLocaleDateString()} · ${h.tech}/${h.langScore}</span></summary>
          <p class="muted small">Your answer</p><p dir="auto">${esc(h.answer)}</p><p class="muted small">Stronger version</p><div class="ideal" dir="auto">${esc(h.ideal)}</div></details>`).join("") || '<p class="muted">No sessions yet. Go practice!</p>'}</div>
      ${fol ? `<div class="card center"><p>Enjoying Velodesk IT AI Coach? The best free way to support us is to follow us and share it with a friend.</p><div class="social">${fol}</div></div>` : ""}`;
    box.querySelectorAll("i[data-w]").forEach((el) => { el.style.width = Math.max(0, Math.min(100, Number(el.dataset.w) || 0)) + "%"; }); // CSSOM, not a style attribute: allowed by the CSP
    $("#pdf").onclick = () => printReport(p);
  } catch (err) {
    box.innerHTML = `<div class="card"><p class="error">${esc(err.message)}</p></div>`;
  }
}

/* ---------- PDF report (uses the browser's "Save as PDF", so it is free and needs no library) ---------- */
async function printReport(p) {
  const btn = $("#pdf");
  btn.disabled = true;
  let rec = null, verifyErr = "";
  if (p.stats.total >= 5) { try { rec = await api("verify", {}); } catch (e) { verifyErr = e.message; } }
  btn.disabled = false;
  const vurl = rec ? `${location.origin}/coach/?verify=${rec.id}` : "";
  let qr = "";
  try { if (rec && window.QR) qr = QR.svg(vurl, { border: 1 }); } catch {}
  const verifyHtml = rec
    ? `<div class="verify-box">${qr ? `<div class="qr">${qr}</div>` : ""}<div><p><b>Report number: ${esc(rec.id)}</b></p><p>Verify at: ${esc(vurl)}</p><p class="muted">Scan the QR code or open the link to check that Velodesk IT issued this report.</p></div></div>`
    : `<p class="muted">${p.stats.total < 5 ? "A verifiable report number is created once you have practiced 5 answers." : esc(verifyErr || "")}</p>`;
  const iss = CFG.issuer || {};
  const issuerHtml = iss.company
    ? `<div class="issuer"><p>Issued by <b>${esc(iss.company)}</b></p>${iss.signatory ? `<p><b>${esc(iss.signatory)}</b></p><p class="muted">${esc(iss.title || "")}</p>` : ""}</div>`
    : "";
  const s = p.stats;
  const h = p.history; // newest first
  const ser = p.series;
  const first3 = ser.slice(0, 3), last3 = ser.slice(-3);
  const trend = ser.length >= 6
    ? `<p>Technical: <b>${avgOf(first3.map((x) => x.tech))}</b> → <b>${avgOf(last3.map((x) => x.tech))}</b> &nbsp;·&nbsp; Language: <b>${avgOf(first3.map((x) => x.lang))}</b> → <b>${avgOf(last3.map((x) => x.lang))}</b> <span class="muted">(average of your first 3 vs your latest 3 of the last ${ser.length} answers)</span></p>`
    : `<p class="muted">Complete at least 6 answers to see your before/after comparison.</p>`;
  const strengths = uniqLatest(h.flatMap((x) => x.strengths || []), 6);
  const gaps = uniqLatest(h.flatMap((x) => x.gaps || []), 6);
  const li = (a) => a.map((x) => `<li dir="auto">${esc(x)}</li>`).join("") || "<li>-</li>";
  const rows = h.slice(0, 10).map((x) => `<tr><td>${new Date(x.ts).toLocaleDateString()}</td><td>${esc(x.role || "")}</td><td dir="auto">${esc(String(x.question || "").slice(0, 110))}</td><td>${x.tech}</td><td>${x.langScore}</td></tr>`).join("");
  $("#report").innerHTML = `
    <h1>Velodesk IT AI Coach · Practice report</h1>
    <p><b>${esc(p.user.name)}</b> · generated ${new Date().toLocaleDateString()}</p>
    <p class="muted">AI-generated practice report based on the user's own mock interviews. It is not an official certification or a hiring assessment.</p>${verifyHtml}
    <table class="kv"><tr><td>Answers practiced</td><td><b>${s.total}</b></td><td>Current streak</td><td><b>${s.streak} days</b></td></tr>
      <tr><td>Average technical score</td><td><b>${s.avgTech || "-"} / 10</b></td><td>Average language score</td><td><b>${s.avgLang || "-"} / 10</b></td></tr>
      <tr><td>Average delivery (estimate)</td><td><b>${avgOf(h.map(confOf)) || "-"} / 10</b></td><td>Average speaking pace</td><td><b>${s.avgWpm || "-"} words/min</b></td></tr></table>
    <h2>Progress</h2>${trend}${lineChart(ser)}
    <div class="two"><div><h2>Strengths</h2><ul>${li(strengths)}</ul></div><div><h2>Areas being worked on</h2><ul>${li(gaps)}</ul></div></div>
    <h2>Professional vocabulary practiced</h2><p dir="auto">${p.terms.slice(0, 15).map((t) => esc(t.term)).join(" · ") || "-"}</p>
    <h2>Recent answers</h2><table class="grid"><thead><tr><th>Date</th><th>Role</th><th>Question</th><th>Tech</th><th>Lang</th></tr></thead><tbody>${rows}</tbody></table>${issuerHtml}`;
  const old = document.title;
  document.title = `Velodesk IT AI Coach report - ${p.user.name}`;
  window.addEventListener("afterprint", () => { document.title = old; }, { once: true });
  window.print();
}

/* ---------- Verification page (opened from the QR code / link on a PDF report) ---------- */
const LANG_NAMES = { en: "English", fr: "French", ar: "Arabic", es: "Spanish", de: "German", ja: "Japanese" };
async function loadVerify(id) {
  const box = $("#verify-body");
  box.innerHTML = '<div class="spinner"></div>';
  try {
    const r = await api("verify?id=" + encodeURIComponent(id));
    const d = (x) => new Date(x).toLocaleDateString();
    box.innerHTML = `<div class="verified"><div class="badge">✔ Valid report</div>
      <p class="muted small">Issued by Velodesk IT AI Coach</p>
      <h1 dir="auto">${esc(r.name)}</h1>
      <p class="muted small">The name was typed by the user when signing up; it is not verified.</p>
      <p>Report number <b>${esc(r.id)}</b><br>Issued ${d(r.issuedAt)}</p>
      <div class="stats"><div class="stat"><strong>${r.total}</strong><span>answers practiced</span></div>
        <div class="stat"><strong>${r.avgTech}</strong><span>avg technical /10</span></div>
        <div class="stat"><strong>${r.avgLang}</strong><span>avg language /10</span></div></div>
      <p class="small">Languages: ${r.languages.map((l) => esc(LANG_NAMES[l] || l)).join(", ")}<br>Roles practiced: ${r.roles.map(esc).join(", ")}<br>Practice period: ${d(r.from)} to ${d(r.to)}</p>
      <p class="small-note">What this means: these are results of mock interviews with an AI on the Velodesk IT AI Coach platform, and this page confirms that Velodesk IT issued the report. It is not an accredited qualification, an exam, or an assessment by an employer.</p></div>`;
  } catch (e) {
    box.innerHTML = `<div class="badge bad">✖ Not found</div><p class="error">${esc(e.message)}</p><p class="small-note">Check the report number, or ask the person for a new report.</p>`;
  }
}

/* ---------- Feedback form ---------- */
$("#fb-form").onsubmit = async (e) => {
  e.preventDefault();
  const btn = $("#fb-submit");
  $("#fb-error").textContent = "";
  $("#fb-ok").hidden = true;
  btn.disabled = true;
  try {
    await api("feedback", {
      type: $("#fb-type").value,
      message: $("#fb-msg").value,
      contact: $("#fb-contact").value,
      hp: $("#fb-hp").value,
      context: { tab: state.prevTab || state.tab, lang: lang(), mode: $("#s-mode").value, persona: $("#s-persona").value },
    });
    $("#fb-msg").value = "";
    $("#fb-ok").hidden = false;
  } catch (err) {
    $("#fb-error").textContent = err.message;
  } finally {
    btn.disabled = false;
  }
};
// remember which page the person came from, so we know where a problem happened
const _setTab = setTab;
setTab = function (tab) { if (tab === "feedback" && state.tab !== "feedback") state.prevTab = state.tab; _setTab(tab); };

/* ---------- Boot ---------- */
if ("speechSynthesis" in window) speechSynthesis.getVoices();
document.querySelectorAll("[data-social]").forEach((el) => (el.innerHTML = followHtml()));
setAuthMode("register");
updateNav();
const vparam = (new URLSearchParams(location.search).get("verify") || "").toUpperCase();
if (resetToken) setTab("reset");
else if (/^VD-\d{4}-[A-Z2-9]{6}$/.test(vparam)) { setTab("verify"); loadVerify(vparam); }
else if (state.token) enterApp(); else setTab("auth");
