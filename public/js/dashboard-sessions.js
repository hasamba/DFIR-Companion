// Attacker Sessions story view (#341 / #229) (#415 tier 3).
//
// `sessionsCollapsed` was left in the page on the grounds that the collapse-all control reads it,
// "so it is shared state". That was wrong, and re-reading its one reader is what showed it: the
// control IS this feature's — it toggles .ses-collapsed on #sec-sessions and relabels its own
// button, and nothing else touches the flag. It read as shared only because it sits in the page's
// delegated-click block, forty features deep. An element's address is not its owner; the state it
// touches is. The binding is here now, and the page asks through toggleSessionsCollapse().
//
// AN IIFE, unlike js/dashboard-tagger.js and js/dashboard-kev.js. Those hold no state, so their
// top-level declarations were harmless. This feature owns state, and a top-level `let` in a
// classic script joins the global LEXICAL environment — reachable by name from every other script
// on the page, which is the hazard js/dashboard-state.js sets out at length. Wrapping it is what
// makes "feature-local" true rather than merely intended.
//
// NOT AN ES MODULE: the inline script calls the published names below by bare name.
(function () {
  // #1713: a debounced reload fires through the page's shared request cap
  // (js/case-load-progress.js), so a burst of them cannot fill the connection pool. Without that
  // module it runs at once, as before — a reload must never be dropped.
  const panelReload = (key, caseId, run) => {
    const clp = window.DfirCaseLoadProgress;
    return clp && typeof clp.runPanelReload === "function"
      ? clp.runPanelReload(key, caseId, run)
      : run();
  };
  // Purely visual, no refetch: collapse every session card to its one-line header for a
  // high-level read of the intrusion, expand for the detail.
  let sessionsCollapsed = false;
  function toggleSessionsCollapse(btn) {
    sessionsCollapsed = !sessionsCollapsed;
    const sec = document.getElementById("sec-sessions");
    if (sec) sec.classList.toggle("ses-collapsed", sessionsCollapsed);
    if (btn) btn.textContent = sessionsCollapsed ? "⇕ Expand all" : "⇕ Collapse all";
  }

  // ── Attacker Sessions story view (#341 / #229) ────────────────────────────────────────
  // The timeline re-threaded as per-host chapters. Derived server-side (GET /cases/:id/sessions)
  // from the raw forensic timeline; re-derived (debounced) on each state change like the panels
  // above. Clicking a card filters the Forensic Timeline below to exactly that session's events.
  let sessionsData = [];
  const SESSIONS_FIRST = 10; // cards shown before "Show N more sessions"
  let sessionsAllFor = null; // the case whose whole list the analyst asked for; survives redraws of that case
  let sessionsTimer = null;
  const sessionSummaries = new Map();   // sessionId → markdown, for the current segmentation only

  // #3502: only the newest read paints, and only for the case on screen. A failure keeps this case's
  // sessions and says so in the shared line (dashboard-load-error.js; without it a failure keeps the
  // screen as it is); another case's sessions are never shown as this case's "last successful load".
  let sessionsSeq = 0, sessionsCase = null;
  const sesLE = (fn, ...a) => typeof DfirLoadError !== "undefined" && DfirLoadError[fn]("sessionsLoadErr", ...a);
  const sesRead = (u) => (typeof DfirLoadError !== "undefined" ? DfirLoadError.read(u) : fetch(u).then(r => r.json().then(d => ({ r, d }))));
  function sessionsFailed(caseId, res) {
    if (sessionsCase !== caseId) {
      (sessionsData = []), (sessionsCase = null), sessionSummaries.clear();
      const el = document.getElementById("sessions"), countEl = document.getElementById("sessionsCount");
      if (el) el.innerHTML = "";
      if (countEl) countEl.textContent = "";
    }
    sesLE("show", "the attacker sessions", res, { hasList: sessionsCase === caseId, panel: "sessions", onRetry: () => loadSessions(caseId) });
  }
  function loadSessions(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("sessions", caseId)) return; // #2854 hidden: load on reveal
    const seq = ++sessionsSeq;
    sesLE("busy");
    sesRead(`/cases/${caseId}/sessions`).then(res => {
      const shown = document.getElementById("caseId");
      if (seq !== sessionsSeq || (shown && shown.value.trim() !== caseId)) return;
      const d = res.d;
      if (!(res.r && res.r.ok && d && Array.isArray(d.sessions))) return sessionsFailed(caseId, res);
      (sessionsCase = caseId), sesLE("clear");
      const next = d.sessions;
      // Session ids are POSITIONAL within a segmentation run, so a re-derive can silently reassign
      // "session-3" to a different sitting. Drop cached summaries whose session no longer has the
      // same identity, or a card would show another session's account under its own heading.
      for (const [id, cached] of [...sessionSummaries]) {
        const still = next.find(s => s.id === id);
        if (!still || still.label !== cached.label) sessionSummaries.delete(id);
      }
      sessionsData = next;
      renderSessions();
    }).catch(() => {});
  }
  function scheduleSessionsReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(sessionsTimer);
    sessionsTimer = setTimeout(() => panelReload("sessions", caseId, () => loadSessions(caseId)), 800);
  }

  function renderSessions() {
    const el = document.getElementById("sessions");
    if (!el) return;
    const countEl = document.getElementById("sessionsCount");
    if (!sessionsData.length) {
      el.innerHTML = "<span data-safe-style='color:var(--text-muted)'>No attacker sessions — sessions are derived from dated timeline events.</span>";
      if (countEl) countEl.textContent = "";
      return;
    }
    const hosts = new Set(sessionsData.map(s => s.host));
    if (countEl) countEl.textContent = `(${sessionsData.length} session${sessionsData.length !== 1 ? "s" : ""} across ${hosts.size} host${hosts.size !== 1 ? "s" : ""})`;

    const hiddenCount = sessionsAllFor === sessionsCase ? 0 : Math.max(0, sessionsData.length - SESSIONS_FIRST);
    el.innerHTML = sessionsData.slice(0, sessionsData.length - hiddenCount).map((s, i) => {
      const worst = (s.severityRange && s.severityRange[0]) || "Info";
      // The server's unknown-host bucket is events whose asset was never recorded — possibly from
      // several machines. Render it as a stated absence, never as a hostname.
      const unknown = s.host === "(unknown host)";
      const hostCell = unknown
        ? `<span class="ses-host ses-unknown" title="These events' source tool did not report an affected asset. They are grouped by time alone and may span more than one machine.">host not recorded</span>`
        : `<span class="ses-host">${esc(s.host)}</span>`;
      const acct = s.account ? `<span class="ses-acct" title="Account established by a successful logon inside this session">${esc(s.account)}</span>` : "";
      const tactic = s.dominantTactic ? `<span class="ses-tactic" title="Most common ATT&amp;CK tactic across this session's events">${esc(s.dominantTactic)}</span>` : "";
      const sum = sessionSummaries.get(s.id);
      const summaryBlock = sum ? `<div class="ses-summary">${esc(sum.markdown)}</div>` : "";
      const rows = (s.eventIds || []).length;
      return `<div class="ses-card sevr-${esc(worst)}" data-sesid="${escAttr(s.id)}" data-evids="${escAttr((s.eventIds || []).join(","))}" data-label="${escAttr(s.label || "")}" title="Click to filter the Forensic Timeline to this session's events">`
        + `<div class="ses-head"><span class="ses-num">#${i + 1}</span>${hostCell}${acct}${tactic}`
        + `<span class="ses-when">${esc(s.startTime)}${s.endTime === s.startTime ? "" : ` → ${esc(s.endTime)}`}</span></div>`
        // Rows vs occurrences: eventCount sums aggregated `count`, so a single collapsed row can
        // report 14 events. Clicking the card filters the timeline to ROWS, so the card states the
        // row count and mentions occurrences only when the two actually differ — otherwise the
        // card promises 14 and the timeline below shows 1.
        + `<div class="ses-body"><span data-safe-style="color:var(--text-muted)">${esc(String(rows))} row${rows !== 1 ? "s" : ""}`
        + (s.eventCount > rows ? ` · ${esc(String(s.eventCount))} occurrences` : "")
        + ` · ${esc((s.severityRange || []).join(", "))}</span>`
        + `<div class="ses-actions">`
        + `<button type="button" class="ses-btn ses-filter">⧉ Show these events</button>`
        + `<button type="button" class="ses-btn ses-summarize" title="One focused AI call over just this session's events">✨ Summarize session</button>`
        + `<span class="ses-msg"></span></div>${summaryBlock}</div></div>`;
    }).join("") + (hiddenCount ? `<button type="button" class="show-more">Show ${hiddenCount} more session${hiddenCount === 1 ? "" : "s"}</button>` : "");
    if (hiddenCount) el.querySelector(".show-more").addEventListener("click", () => { sessionsAllFor = sessionsCase; renderSessions(); });
  }

  // One focused AI call over a single session (#342). Ephemeral — the answer is held in memory for
  // this segmentation only and is deliberately not persisted.
  function summarizeSession(card) {
    const caseId = document.getElementById("caseId").value.trim();
    const sid = card.getAttribute("data-sesid");
    if (!caseId || !sid) return;
    const msg = card.querySelector(".ses-msg");
    const btn = card.querySelector(".ses-summarize");
    if (btn) btn.disabled = true;
    if (msg) msg.textContent = "summarizing…";
    fetch(`/cases/${caseId}/sessions/${encodeURIComponent(sid)}/summary`, {
      method: "POST", headers: { "content-type": "application/json" }, body: "{}",
    }).then(r => r.json().then(b => ({ ok: r.ok, status: r.status, b }))).then(({ ok, status, b }) => {
      // A Presidio hold waits for the analyst — it is not a failure (#1782).
      if (!ok && typeof presidioHold === "function" && presidioHold(status, b)) {
        if (msg) msg.textContent = presidioHoldText("Session summary"); if (btn) btn.disabled = false; return;
      }
      if (!ok) { if (msg) msg.textContent = (b && b.error) || "summary failed"; if (btn) btn.disabled = false; return; }
      if (globalThis.DfirCaseGone?.(caseId)) return; // another case may hold the same session id
      sessionSummaries.set(sid, { markdown: b.markdown || "", label: b.label || "" });
      if (msg) msg.textContent = b.truncated ? `(${b.usedEvents} of ${b.eventCount} events used)` : "";
      renderSessions();
    }).catch(() => {
      if (msg) msg.textContent = "summary failed";
      if (btn) btn.disabled = false;
    });
  }

  // The names the inline script calls by bare name. Everything else — this feature's state
  // included — stays inside the closure, which is the point of moving it.
  window.loadSessions = loadSessions;
  window.scheduleSessionsReload = scheduleSessionsReload;
  window.summarizeSession = summarizeSession;
  window.toggleSessionsCollapse = toggleSessionsCollapse;
})();
