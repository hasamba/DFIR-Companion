// Watson: the per-case investigation chat agent. One panel pinned to the right of every section and
// view, in three states: rail (a thin strip), open (360px) and full (the whole content area, with the
// Key Questions board beside the chat). It is not a dashboard section: no view profile hides it.
//
// This file owns the state and the server calls; the markup is built by dashboard-watson-view.js, which escapes every
// model, analyst and evidence string. The running state (working line, stop icon, send key) is in dashboard-watson-run.js.
// Actions ride on data-act="watsonAct" + data-w-verb. Each request goes to the case it started on; another open case drops its answer.
(function () {
  const PANEL_KEY = "dfir.watson.panel";
  const STATES = ["rail", "open", "full"];
  const PASTE_LIMIT_BYTES = 50 * 1024 * 1024;
  const TEXT_EXTS = [".csv", ".log", ".txt", ".json", ".xml", ".tsv"];
  const TEXT_TYPES = ["application/json", "application/xml"];
  const STORED_HEADER = "x-watson-paste-stored";

  let wChat = null;
  let wQuestions = [];
  let wEarlier = []; // older turns paged back from the history file, oldest first, read-only
  let wMore = null; // true/false once a history page said whether older turns remain; null = not asked yet
  let wCase = null; // the owner: the case the panel belongs to (the reset hook moves it at every switch)
  let wLoaded = null; // the case whose chat read was started (loadWatson's onlyIfNew)
  let wSeq = 0, wGen = 0, wSeen = 0; // wGen: the owner generation an action's answer must still be in (#2943)
  let wNotice = null; // { text } — a warning shown under the log
  const wCardErr = new Map(); // proposal id (or "t:"+turn id for an add) -> the refusal message, shown on the card
  let wEmpty = false; // the case has no forensic events and no findings (#2468)
  let wNoAi = false; // the server has no Watson provider: the panel is hidden
  let wState = null; // "rail" | "open" | "full", seeded from storage on first use (a blocked store still switches)
  const wBusy = new Map(); // case id -> the generation of its request in flight
  const CHAT_CAP = 400; // the server keeps this many turns in the chat file (WATSON_MAX_TURNS)

  const currentCase = () => String((document.getElementById("caseId") || {}).value || "").trim();
  const all = (sel) => Array.from(document.querySelectorAll(sel));
  const api = (caseId, path) => `/cases/${encodeURIComponent(caseId)}/watson${path}`;
  // The answer to a request started on `caseId` may still be shown: that case is still the open one.
  if (typeof addEventListener === "function") addEventListener("dfir:panel-requests-abandoned", () => (wLoaded = null)); // #3620 a pooled read that never settles: reload
  const live = (caseId) => caseId === currentCase() && (!wCase || wCase === caseId);
  const act = (caseId, gen = wGen) => () => gen === wGen && live(caseId); // captured when an action starts

  // ── Rendering ──────────────────────────────────────────────────────────────────────────
  function pendingCount() {
    return wChat ? wChat.proposals.filter((p) => p.status === "pending" && wChat.turns.some((t) => t.id === p.turnId)).length : 0;
  }

  function logHtml() {
    if (!wChat) return watsonNoCaseHtml(wNotice); // dashboard-watson-run.js
    const older = wEarlier.map((t) => watsonTurnHtml(t, [], true)).join("");
    const more = wMore === true || (wMore === null && wChat.turns.length >= CHAT_CAP);
    const props = wCardErr.size ? wChat.proposals.map((p) => (wCardErr.has(p.id) ? { ...p, uiError: wCardErr.get(p.id) } : p)) : wChat.proposals;
    const turns = (more ? watsonEarlierButtonHtml() : "") + older + wChat.turns.map((t) => watsonTurnHtml(t, props, false, { questions: wQuestions, addError: wCardErr.get("t:" + t.id) })).join("");
    const hint = wChat.turns.length
      ? ""
      : wEmpty
        ? watsonEmptyCaseHtml(wChat) // dashboard-watson-status.js: suggests the Best Practice bundle
        : `<div class="watson-empty">Ask Watson about this case, or paste evidence.</div>`;
    const warn = wNotice ? `<div class="watson-turn watson-warn"><div class="watson-text">${esc(wNotice.text)}</div></div>` : "";
    const thinking = watsonWorkingHtml(wChat, wBusy.has(currentCase()));
    return hint + turns + watsonPausedHtml(wChat.reactionsPaused) + warn + thinking;
  }

  function footHtml() {
    if (!wChat) return "";
    const calls = Number(wChat.calls) || 0;
    const usd = Number(wChat.costUSD) || 0;
    const tail = usd === 0 && calls > 0 ? `${Number(wChat.tokens) || 0} tokens` : `$${usd.toFixed(2)}`;
    return `This case: ${calls} calls · ${tail}` + (typeof watsonModelFoot === "function" ? watsonModelFoot(wChat) : ""); // the model (dashboard-watson-status.js)
  }

  function setHtml(sel, html) {
    all(sel).forEach((el) => { el.innerHTML = html; });
  }

  function renderWatson(next) {
    if (next) wChat = next;
    if (wChat && wCase) watsonQChangeSync(wCase, wChat.proposals); // which Watson question changes are still unseen (dashboard-watson-qchange.js)
    watsonMarksSet(wChat ? wChat.proposals : []); // the sections' "Watson" badges follow the applied proposals
    const grew = wChat && wChat.turns.length > wSeen;
    setHtml('[data-w="log"]', logHtml());
    setHtml('[data-w="board"]', watsonBoardHtml(wQuestions));
    setHtml('[data-w="foot"]', footHtml());
    watsonVeloChipSync(wChat);
    watsonStopSync(wChat, wBusy.has(currentCase())); // the stop icon (dashboard-watson-run.js)
    watsonModeSync(wChat); // the Approve / Auto switch and the rail's "A" (dashboard-watson-mode.js)
    const n = pendingCount();
    setHtml('[data-w="count"]', n ? esc(String(n)) : "");
    const collapsed = panelState() === "rail";
    if (wChat && !collapsed) wSeen = wChat.turns.length;
    const unread = wChat && collapsed && wChat.turns.length > wSeen;
    all('[data-w="dot"]').forEach((el) => el.classList.toggle("watson-on", !!unread));
    if (grew) all('[data-w="log"]').forEach((el) => { el.scrollTop = el.scrollHeight; });
  }

  // ── Panel state ────────────────────────────────────────────────────────────────────────
  // Never chosen (or a blocked store): the rail. No provider: hidden, whatever the analyst chose.
  function panelState() {
    if (wState === null) {
      let v = null;
      try { v = localStorage.getItem(PANEL_KEY); } catch { /* blocked store: the default */ }
      wState = STATES.includes(v) ? v : "rail";
    }
    return wState;
  }
  function applyPanel() {
    const panel = document.getElementById("watsonPanel");
    if (!panel) return;
    const s = panelState();
    panel.classList.toggle("watson-collapsed", s === "rail");
    panel.classList.toggle("watson-fullscreen", s === "full");
    panel.classList.toggle("watson-hidden", wNoAi);
    if (s === "full" && typeof watsonSyncTop === "function") watsonSyncTop(); // dashboard-watson-layout.js
    const b = document.body.classList;
    b.toggle("watson-rail-open", !wNoAi && s === "rail");
    b.toggle("watson-panel-open", !wNoAi && s === "open");
    b.toggle("watson-full-open", !wNoAi && s === "full");
  }
  function setWatsonPanelState(next) {
    if (!STATES.includes(next)) return;
    wState = next;
    try { localStorage.setItem(PANEL_KEY, next); } catch { /* a blocked store must not break the switch */ }
    applyPanel();
    renderWatson();
    const panel = document.getElementById("watsonPanel");
    const to = panel && panel.querySelector ? panel.querySelector(next === "rail" ? ".watson-rail" : ".watson-input") : null;
    if (to && to.focus) to.focus();
  }
  const toggleWatsonPanel = () => setWatsonPanelState(panelState() === "rail" ? "open" : "rail");
  function setNoAi(on) {
    if (wNoAi === on) return;
    wNoAi = on;
    applyPanel();
  }
  // ── Server calls ───────────────────────────────────────────────────────────────────────
  function loadWatson(caseId, onlyIfNew) {
    const id = caseId || currentCase();
    if (!id || id !== currentCase()) return Promise.resolve(); // never for a case that is not selected (F8)
    if (onlyIfNew && wLoaded === id) return Promise.resolve();
    if (wCase !== id) newOwner(id, wCase !== null); // a first owner (none known yet) retires nothing
    wLoaded = id;
    const seq = ++wSeq;
    return fetch(api(id, ""))
      .then((r) => {
        if (seq !== wSeq) return null;
        if (r.status === 501) setNoAi(true);
        return r.ok ? r.json() : null;
      })
      .then((c) => {
        if (seq !== wSeq || !c || id !== currentCase()) return;
        setNoAi(c.providerConfigured === false);
        renderWatson(c);
        if (typeof watsonMirrorRefresh === "function") (window.watsonPooled || ((k, i, f) => f()))("watsonMirrors", id, () => watsonMirrorRefresh(id)); // #2647
      })
      .catch(() => {});
  }

  // The owner changed: every answer, read and busy mark of the previous owner retires; the chat waits for this case's GET.
  function newOwner(id, retire) {
    const stale = !!(wCase && wChat) || (retire && wBusy.size > 0);
    if (retire) { wGen++; wSeq++; wBusy.clear(); } // the send guard, stop icon and working line drop the old requests
    wCase = id; wLoaded = null; wChat = null;
    wEarlier = []; wMore = null; wSeen = 0; wNotice = null;
    wCardErr.clear();
    watsonCaseReset(); // the chip, the mode and the launch locks wait for this case's GET (G15, G19)
    if (retire && typeof watsonStopReset === "function") watsonStopReset(); // dashboard-watson-run.js
    if (retire && typeof watsonMirrorReset === "function") watsonMirrorReset(); // dashboard-watson-mirror.js
    if (stale) renderWatson(); // the old case's run line and stop icon go now, not when the GET returns
  }
  // DfirPanelDefer.reset: every case open (with its id) and a cancel (null). A reopen of the owner moves nothing.
  function onWatsonReset(caseId) {
    if (caseId !== null && caseId === wCase) return;
    newOwner(caseId, true);
  }

  async function failure(r, action, stored, caseId, ppg) {
    const body = await r.json().catch(() => ({}));
    const why = body.error ? String(body.error) : "The Watson request failed (HTTP " + r.status + ")";
    if (r.status === 409 && body.error === "presidio_approval_required") {
      if (typeof setPresidioPending === "function") setPresidioPending(body.findings, caseId, ppg); // #2904/#2933: dropped if the case changed
      return stored
        ? "The case keeps the paste as evidence. Presidio found new values that wait for approval. Approve or reject them in Anonymization. Then send a message, and Watson reads the paste."
        : "Presidio found new values that wait for approval. Approve or reject them in Anonymization. Then send again.";
    }
    if (action !== "paste") return why;
    return stored
      ? "The case keeps the paste as evidence, but Watson could not read it: " + why + " Watson reads it after your next message."
      : "The companion did not keep the paste: " + why;
  }

  // POST to the case the action started on. { ok, stored, transport }: stored is true once the server kept a paste; transport is "lost" when no readable answer came back.
  async function post(caseId, path, payload, action, headers, ok = act(caseId)) {
    const out = { ok: false, stored: false, transport: "response" }, gen = wGen;
    let answered = false, ppg = typeof presidioPendingGen === "function" ? presidioPendingGen() : undefined; // #2933
    if (!caseId) { wNotice = { text: "No case is open. Open a case first." }; renderWatson(); }
    if (!caseId || wBusy.has(caseId)) return out;
    wBusy.set(caseId, gen);
    if (ok()) {
      wNotice = null;
      renderWatson();
    }
    try {
      const r = await fetch(api(caseId, path), {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify(payload),
      });
      answered = true;
      out.stored = action === "paste" && !!r.headers && r.headers.get(STORED_HEADER) === "1";
      if (r.ok) {
        const chat = await r.json().catch((e) => { answered = false; throw e; });
        out.ok = true;
        if (ok()) {
          wNotice = null;
          renderWatson(chat);
        }
      } else {
        const text = await failure(r, action, out.stored, caseId, ppg);
        if (ok()) wNotice = { text };
      }
    } catch (e) {
      if (!answered) out.transport = "lost";
      if (ok()) wNotice = { text: "Watson request failed: " + (e && e.message ? e.message : "network error") };
    } finally {
      if (wBusy.get(caseId) === gen) wBusy.delete(caseId); // an older owner's request never clears a newer mark
      if (ok()) renderWatson();
    }
    // a stored paste or a held round still changed the chat
    if (!out.ok && action && ok()) loadWatson(caseId);
    return out;
  }

  const composerText = (el) => (el.closest(".watson-root") || document).querySelector(".watson-input");
  function send(el) {
    const input = composerText(el);
    const text = input ? input.value.trim() : "";
    const caseId = currentCase();
    if (!text || wBusy.has(caseId)) return;
    input.value = "";
    const ok = act(caseId), headers = watsonSendHeaders(caseId, text);
    return post(caseId, "/message", { text }, "message", headers, ok).then((r) => {
      watsonSendSettled(caseId, r.transport === "lost", headers["Idempotency-Key"]); // only this send's key
      // a failed send keeps what the analyst typed, in the case they typed it for
      if (!r.ok && !input.value && (ok() || !caseId)) input.value = text;
    });
  }
  function sendPaste(el) {
    const area = el.closest(".watson-root").querySelector(".watson-paste-text");
    const text = area ? area.value : "";
    const caseId = currentCase();
    if (!text.trim() || wBusy.has(caseId)) return;
    const box = el.closest(".watson-root").querySelector(".watson-paste-box");
    const bytes = typeof TextEncoder === "function" ? new TextEncoder().encode(text).length : text.length;
    if (bytes > PASTE_LIMIT_BYTES) {
      wNotice = { text: "That text is larger than 50 MB. Use a smaller paste." };
      return renderWatson();
    }
    area.value = "";
    box.classList.remove("watson-on");
    const ok = act(caseId);
    return post(caseId, "/paste", { text }, "paste", undefined, ok).then((r) => {
      // A stored paste is evidence already: putting it back would invite a duplicate.
      if (!r.ok && !r.stored && !area.value && (ok() || !caseId)) area.value = text;
    });
  }

  const isTextFile = ({ name = "", type = "" }) =>
    String(type).startsWith("text/") || TEXT_TYPES.includes(String(type)) || TEXT_EXTS.some((x) => String(name).toLowerCase().endsWith(x));
  async function attach(el) {
    const f = el.files && el.files[0];
    el.value = "";
    if (!f) return;
    const caseId = currentCase(), ok = act(caseId); // before the file is read: the paste goes to this case; its answer paints only in this visit
    const refuse = !isTextFile(f) ? "Watson reads only text files (text, JSON, XML, CSV, TSV or log). Choose a different file."
      : f.size > PASTE_LIMIT_BYTES ? "That file is larger than 50 MB. Use a smaller file." : "";
    // The bytes, not decoded text (#3243): the server hashes them as they are and decodes a BOM or UTF-16 file itself.
    const fileBase64 = refuse ? "" : await fileToBase64(f).catch(() => "");
    if (!fileBase64) {
      if (!refuse && !ok()) return; // a failed read is shown only while this case is still open
      wNotice = { text: refuse || "Watson could not read that file." };
      return renderWatson();
    }
    return post(caseId, "/paste", { fileBase64, filename: f.name }, "paste", undefined, ok);
  }

  // A write that answers { chat, state?: { keyQuestions } } (a proposal decision, an added answer).
  async function decide(path, pid, el) {
    const caseId = currentCase(), ok = act(caseId), ppg = typeof presidioPendingGen === "function" ? presidioPendingGen() : undefined;
    wNotice = null;
    try {
      const r = await fetch(api(caseId, path), { method: "POST" });
      if (!ok()) return;
      if (!r.ok) {
        const text = await failure(r, "proposal", false, caseId, ppg);
        if (!ok()) return;
        if (pid) wCardErr.set(pid, text);
        if (!pid || watsonSectionRefused(el, text)) wNotice = { text }; // a section's Undo: shown where the analyst is
        return renderWatson();
      }
      if (pid) wCardErr.delete(pid);
      const body = await r.json();
      if (!ok()) return;
      if (body.state && Array.isArray(body.state.keyQuestions)) wQuestions = body.state.keyQuestions;
      renderWatson(body.chat);
    } catch (e) {
      if (!ok()) return;
      wNotice = { text: "Watson request failed: " + (e && e.message ? e.message : "network error") };
      renderWatson();
    }
  }

  const proposal = (el, verb) => decide(`/proposals/${encodeURIComponent(el.dataset.pid)}/${verb}`, el.dataset.pid, el);
  const addQuestion = (el) => decide(`/turns/${encodeURIComponent(el.dataset.tid)}/add-question`, "t:" + el.dataset.tid, el);
  // Older turns from the full history file, above the oldest one shown. Read-only.
  async function loadEarlier() {
    const caseId = currentCase();
    const oldest = wEarlier[0] || (wChat && wChat.turns[0]);
    if (!caseId || !oldest || wBusy.has(caseId)) return;
    const ok = act(caseId), gen = wGen;
    wBusy.set(caseId, gen);
    try {
      const r = await fetch(api(caseId, `/history?before=${encodeURIComponent(oldest.id)}&limit=100`));
      if (!r.ok) throw new Error("HTTP " + r.status);
      const page = await r.json();
      if (!ok()) return;
      wEarlier = [...(Array.isArray(page.turns) ? page.turns : []), ...wEarlier];
      wMore = page.more === true;
    } catch (e) {
      if (ok()) wNotice = { text: "Watson could not load earlier messages: " + (e && e.message ? e.message : "network error") };
    } finally {
      if (wBusy.get(caseId) === gen) wBusy.delete(caseId);
      if (ok()) renderWatson();
    }
  }
  const newThread = () => post(currentCase(), "/new-thread", {}, "thread");

  const VERBS = {
    send,
    stop: (el, ok = act(currentCase())) => watsonStop(currentCase(), ok).then((t) => { if (t && ok()) { wNotice = { text: t }; renderWatson(); } }),
    copy: (el) => watsonCopyQuery(el), // dashboard-watson-layout.js
    collapse: () => setWatsonPanelState("rail"),
    open: () => setWatsonPanelState("open"),
    fullScreen: () => setWatsonPanelState("full"),
    exitFullScreen: () => setWatsonPanelState("open"),
    pasteToggle: (el) => el.closest(".watson-root").querySelector(".watson-paste-box").classList.toggle("watson-on"),
    pasteSend: sendPaste,
    attachPick: (el) => el.closest(".watson-root").querySelector(".watson-file").click(),
    file: attach,
    apply: (el) => proposal(el, "apply"), reject: (el) => proposal(el, "reject"), undo: (el) => proposal(el, "undo"),
    qSeen: (el) => { if (watsonQChangeSeen(el)) renderWatson(); },
    // A "Wrote:" link: leave the full view first (it covers the sections), then scroll and flash.
    jump: (el) => {
      if (panelState() === "full") setWatsonPanelState("open");
      watsonJump(el);
    },
    addQuestion,
    loadEarlier,
    newThread,
    setMode: (el) => watsonModeSwitch(el),
    resolveLaunch: (el) => watsonVeloResolve(el),
    riskArm: (el) => watsonVeloRiskArm(el), // a risky launch's inline second confirmation (Task 9)
    riskCancel: (el) => watsonVeloRiskCancel(el),
    applyRisk: (el) => watsonVeloApplyRisk(el),
    mirrorOff: (el) => watsonMirrorOff(el), // #2647
  };
  // data-act="watsonAct": a fixed table, never a lookup of a DOM-supplied name on window.
  function watsonAct(el) {
    const fn = Object.prototype.hasOwnProperty.call(VERBS, el.dataset.wVerb) ? VERBS[el.dataset.wVerb] : null;
    if (fn) return fn(el);
  }

  // ── Shell ──────────────────────────────────────────────────────────────────────────────
  function initWatson() {
    const panel = document.getElementById("watsonPanel");
    if (panel) panel.innerHTML = watsonPanelHtml();
    if (panel) panel.addEventListener("click", (e) => watsonCitationClick(e, () => panelState() === "full" && setWatsonPanelState("open"))); // citations [n] (#3137)
    applyPanel();
    if (typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function") DfirPanelDefer.onReset(onWatsonReset);
    if (typeof watsonWatchHeader === "function") watsonWatchHeader();
    if (typeof DfirState !== "undefined" && DfirState.onLastStateChange) {
      DfirState.onLastStateChange((st) => {
        wQuestions = st && Array.isArray(st.keyQuestions) ? st.keyQuestions : [];
        wEmpty = watsonCaseIsEmpty(st);
        renderWatson();
        if (wLoaded !== currentCase()) (window.watsonPooled || ((k, id, f) => f()))("watson", currentCase(), () => loadWatson(null, true)); // a case opened with no push still loads its chat
      });
    }
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !e.defaultPrevented && !wNoAi && wState === "full") setWatsonPanelState("open");
      const k = e.target && e.target.classList && e.target.classList.contains("watson-input") ? watsonComposerKey(e) : null;
      if (k) e.preventDefault();
      if (k === "send") send(e.target);
      else if (k === "newline") watsonInsertNewline(e.target);
    });
    renderWatson();
  }
  window.initWatson = initWatson;
  window.renderWatson = renderWatson;
  window.toggleWatsonPanel = toggleWatsonPanel;
  window.setWatsonPanelState = setWatsonPanelState;
  window.loadWatson = loadWatson;
  window.watsonAct = watsonAct;
  window.watsonActionLive = (caseId) => act(caseId); // the helper modules' POST answers (velo, mode)
})();
