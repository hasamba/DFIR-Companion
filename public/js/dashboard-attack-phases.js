// Attack Phases (temporal bursts, grouped by time gap, derived server-side, no AI) — extracted
// from dashboard.html (issue #415, tier 3).
//
// Reunited first: renderPhases and its click handler had been separated from loadPhases by 230
// lines of IOC provenance code that shared the banner for no reason. Splitting that banner took
// this block from five state escapes to one.
//
// That one is phasesData, and both readers are the same line in two refresh paths:
// `if (phasesData.length) renderPhases()`. They are asking whether there is anything to redraw,
// so they ask hasPhases(). A stub answers falsy and the refresh simply skips this panel.
(function () {
  "use strict";
  // #1713: a debounced reload fires through the page's shared request cap
  // (js/case-load-progress.js), so a burst of them cannot fill the connection pool. Without that
  // module it runs at once, as before — a reload must never be dropped.
  const panelReload = (key, caseId, run) => {
    const clp = window.DfirCaseLoadProgress;
    return clp && typeof clp.runPanelReload === "function"
      ? clp.runPanelReload(key, caseId, run)
      : run();
  };

  let phasesData = [];
  // #2894: the case phasesData was fetched for. The phases are only ever drawn for that case, so a
  // switch (even one where the hidden section never loads for the new case) cannot redraw the old
  // case's phases against the new timeline.
  let phasesCase = "";
  const phOpen = new Set(); // ids of expanded phases — persist across re-renders of ONE case
  let phasesTimer = null;
  const PHASES_FIRST = 10; // rows shown before "Show N more phases"
  let phasesAllFor = null; // the case whose whole list the analyst asked for; survives redraws of that case
  const caseOnScreen = () => {
    const el = document.getElementById("caseId");
    return el ? String(el.value || "").trim() : "";
  };
  const phasesOnScreen = () => (phasesCase === caseOnScreen() ? phasesData : []);

  // #2933: only the newest load paints. A cancelled load (reset(null)) retires every load still on its
  // way and the scheduled reload, so an answer from before it never lands on the same case reopened.
  // #2940: so does another case opening, at the switch — a hidden section never loads for it, so after
  // A -> B -> A a load from the first visit to A would still be the newest. phasesOwner: the case asked for.
  let phasesSeq = 0, phasesOwner = null;
  // #3642: a failed read is not "no dated events". The shared line (#phasesLoadErr,
  // js/dashboard-load-error.js) says so, this case's last good phases stay, another case's never do.
  // phasesErrCase: the case the failure belongs to, so a redraw for it never paints the empty text.
  let phasesErrCase = null;
  const phLE = (fn, ...a) => typeof DfirLoadError !== "undefined" && DfirLoadError[fn]("phasesLoadErr", ...a);
  const phRead = (u) =>
    typeof DfirLoadError !== "undefined"
      ? DfirLoadError.read(u)
      : fetch(u).then((r) => r.json().then((d) => ({ r, d }), () => ({ r, d: null })), () => ({ r: null, d: null }));
  function phasesFailed(caseId, res) {
    const hasList = phasesCase === caseId;
    if (!hasList) {
      (phasesData = []), (phasesCase = ""), phOpen.clear();
      const el = document.getElementById("phases");
      if (el) el.innerHTML = "";
    }
    phasesErrCase = caseId;
    phLE("show", "the attack phases", res, { hasList, panel: "phases", onRetry: () => loadPhases(caseId) });
  }
  function onPhasesReset(c) {
    if (c === null) (phasesErrCase = null), phLE("clear");
    if (c !== null && c === phasesOwner) return;
    phasesOwner = c;
    phasesSeq++;
    clearTimeout(phasesTimer);
  }
  function loadPhases(caseId) {
    if (!caseId || caseId !== caseOnScreen()) return; // a late caller for a case the analyst has left
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onPhasesReset);
    phasesOwner = caseId;
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("phases", caseId)) return; // #2854 hidden: load on reveal
    // #3471: after the skip, not before. A push while a masked load is out waits for that load
    // (skip() says so); retiring it first left its answer unpainted, so the mask never lifted.
    // onPhasesReset still retires an older case's load at every switch.
    const seq = ++phasesSeq;
    if (phasesErrCase !== caseId) (phasesErrCase = null), phLE("clear"); // another case's line goes now
    phLE("busy");
    phRead(`/cases/${caseId}/phases`)
      .then((res) => {
        if (seq !== phasesSeq || caseId !== caseOnScreen()) return; // superseded, or the analyst has left this case
        if (!(res.r && res.r.ok && Array.isArray(res.d))) return phasesFailed(caseId, res);
        (phasesErrCase = null), phLE("clear");
        if (caseId !== phasesCase) phOpen.clear(); // expansions belong to one case
        phasesCase = caseId;
        phasesData = res.d;
        renderPhases();
      })
      .catch(() => {});
  }
  // State changes (imports / synthesis) re-derive the phases — debounced, like the graphs.
  function schedulePhasesReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(phasesTimer);
    phasesTimer = setTimeout(() => panelReload("phases", caseId, () => loadPhases(caseId)), 800);
  }

  // Per-IOC corroboration (#35 Phase 3): { iocId: [tools that observed it] }, derived server-side
  // from the forensic events' sources. Powers the "⊕ N sources" badge in the IOC panel.
  function renderPhases() {
    const el = document.getElementById("phases");
    if (!el) return;
    const phases = phasesOnScreen();
    if (!phases.length) {
      if (phasesErrCase && phasesErrCase === caseOnScreen()) return void (el.innerHTML = ""); // #3642 the line says why
      el.innerHTML =
        "<span data-safe-style='color:var(--text-muted)'>No dated events to group into phases yet.</span>";
      return;
    }
    // Event details for expansion come from the in-scope timeline already on the page.
    const evById = {};
    for (const e of DfirState.lastFt() || []) evById[String(e.id)] = e;
    // Honor the global search-bar filter: keep only each phase's matching events, and drop phases
    // with none — so "I searched an IP" narrows the phases the same way it narrows the timeline.
    const filtered = _hasActiveFilter();
    const rows = phases
      .map((p, i) => {
        const ids = (p.eventIds || []).map(String);
        const matchIds = filtered
          ? ids.filter((id) => {
              const e = evById[id];
              return e && _matchesGlobalFilter(e);
            })
          : ids;
        if (filtered && !matchIds.length) return ""; // hide phases with no events matching the filter
        const color = KC_SEV_COLOR[p.maxSeverity] || "var(--border-color)";
        const when =
          p.endTimestamp && p.endTimestamp !== p.startTimestamp
            ? `${esc(p.startTimestamp)} → ${esc(p.endTimestamp)}`
            : esc(p.startTimestamp || "(undated)");
        const isOpen = phOpen.has(p.id);
        const ttps = (p.inferredTechniques || []).length;
        const evRows = matchIds
          .map((id) => {
            const e = evById[String(id)];
            if (!e)
              return `<div class="ph-ev-row"><span class="ph-ev-desc" data-safe-style="color:var(--text-muted)">${esc(String(id))}</span></div>`;
            const desc = String(e.description || "")
              .replace(/\s*\[corroborated by \d+ sources?:[^\]]*\]\s*$/i, "")
              .replace(/\s*\[more\]$/, "");
            return (
              `<div class="ph-ev-row">` +
              `<span class="ph-ev-time sev-${esc(e.severity)}">${esc(e.timestamp || "(undated)")}</span>` +
              `<span class="ph-ev-desc">${esc(desc)}</span>` +
              `${e.mitreTechniques && e.mitreTechniques.length ? `<small class="kc-ev-mitre">${mitreLinks(e.mitreTechniques)}</small>` : ""}` +
              `</div>`
            );
          })
          .join("");
        const countMeta = filtered
          ? `${matchIds.length} of ${p.eventCount} event${p.eventCount === 1 ? "" : "s"} match`
          : `${esc(p.eventCount)} event${p.eventCount === 1 ? "" : "s"}${ttps ? ` · ${esc(ttps)} TTP${ttps === 1 ? "" : "s"}` : ""}`;
        return (
          `<div class="ph-row${isOpen ? " ph-open" : ""}">` +
          `<div class="ph-head" data-phid="${escAttr(p.id)}">` +
          `<span class="ph-caret">▶</span>` +
          `<span class="ph-num">${i + 1}.</span>` +
          `<span class="ph-label" data-safe-style="color:${color}">${esc(p.label)}</span>` +
          `<span class="ph-when">${when}</span>` +
          `<span class="ph-meta">${countMeta}</span>` +
          `</div>` +
          `<div class="ph-events"${isOpen ? "" : " hidden"}>${evRows || "<span data-safe-style='color:var(--text-muted)'>No events.</span>"}</div>` +
          `</div>`
        );
      })
      .filter(Boolean);
    const hiddenCount = phasesAllFor === phasesCase ? 0 : Math.max(0, rows.length - PHASES_FIRST);
    const shown = rows.slice(0, rows.length - hiddenCount).join("");
    const more = hiddenCount ? `<button type="button" class="show-more">Show ${hiddenCount} more phase${hiddenCount === 1 ? "" : "s"}</button>` : "";
    el.innerHTML = `<div class="ph-list">${shown || "<span data-safe-style='color:var(--text-muted)'>No phases match the filter.</span>"}</div>${more}`;
  }

  // Expand/collapse a phase to reveal its events (event-delegated; survives re-renders).

  // The refresh fan-out's question: is there anything to redraw — for the case on screen?
  function hasPhases() {
    return phasesOnScreen().length > 0;
  }

  // Delegated expand/collapse on the phase list — binds to markup, so it is load-time work.
  function initAttackPhases() {
    document.getElementById("phases").addEventListener("click", function (e) {
      const head = e.target.closest(".ph-head");
      if (!head) {
        if (e.target.closest(".show-more")) (phasesAllFor = phasesCase), renderPhases();
        return;
      }
      const id = head.dataset.phid;
      if (phOpen.has(id)) phOpen.delete(id);
      else phOpen.add(id);
      renderPhases();
    });
  }

  window.initAttackPhases = initAttackPhases;
  window.loadPhases = loadPhases;
  window.schedulePhasesReload = schedulePhasesReload;
  window.renderPhases = renderPhases;
  window.hasPhases = hasPhases;
})();
