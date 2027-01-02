// Timeline Gaps (#83) — the stretches of wall-clock time the evidence says nothing about
// (#415 tier 3).
//
// IIFE-WRAPPED BECAUSE IT OWNS STATE: the last-computed gap list and the debounce timer that
// coalesces reload requests. In a CLASSIC script those two would be page-wide globals.
//
// NO INITIALIZER: nothing here runs at load, and nothing outside binds one of these functions while
// the page parses — the panel is refreshed from the reload chain and from the WebSocket handler,
// both of which are calls rather than bindings.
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
  // ── Timeline Gaps (#83) ───────────────────────────────────────────────────────────────
  // Suspiciously long silent periods in the forensic timeline. A COMPLETE gap (every source dark)
  // is High only when a Medium+ row sits at its edge or the case records a log clear / audit-policy
  // change, else Low; a reboot at the edge explains it (#1942, graded server-side). A PARTIAL gap is
  // one tool going quiet while others keep logging → Medium. Derived server-side (GET /cases/:id/timeline-gaps)
  // from the in-scope timeline; re-derived (debounced) on each state change, like the phases panel.
  // A lead, NOT proof of tampering.
  let timelineGapsData = [];
  let timelineGapsTimer = null;
  function loadTimelineGaps(caseId) {
    if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("timelineGaps", caseId)) return; // #2854 hidden: load on reveal
    fetch(`/cases/${caseId}/timeline-gaps`)
      // An error answer (a server still busy after its retries, #1915) is not "no gaps": keep the panel.
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((g) => {
        if (globalThis.DfirCaseGone?.(caseId)) return;
        timelineGapsData = Array.isArray(g) ? g : [];
        renderTimelineGaps();
      })
      .catch(() => {});
  }
  function scheduleTimelineGapsReload() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    clearTimeout(timelineGapsTimer);
    timelineGapsTimer = setTimeout(() => panelReload("timelineGaps", caseId, () => loadTimelineGaps(caseId)), 800);
  }

  function renderTimelineGaps() {
    const el = document.getElementById("timelineGaps");
    if (!el) return;
    if (!timelineGapsData.length) {
      el.innerHTML =
        "<span data-safe-style='color:var(--text-muted)'>No suspicious silent periods detected in the forensic timeline.</span>";
      return;
    }
    const rows = timelineGapsData
      .map((g) => {
        const sevColor = KC_SEV_COLOR[g.severity] || "var(--border-color)";
        // A quiet stretch between waves in separate accounts/tenants is a boundary, not dwell (#2610).
        const kind = g.betweenWaves && g.scopeBoundary
          ? `<span title="${escAttr("Quiet interval between two waves of activity in different cloud accounts or tenants — two log sources, not dwell time: " + (g.scopeBoundaryLabel || ""))}" data-safe-style='color:var(--text-muted);font-weight:bold'>quiet interval (separate accounts/tenants)</span>`
          : g.complete
          ? g.scopeBoundary
            ? `<span title="${escAttr("Activity on each side sits in a different cloud account or tenant: " + (g.scopeBoundaryLabel || ""))}" data-safe-style='color:var(--text-muted);font-weight:bold'>complete silence (separate accounts/tenants)</span>`
            : g.rebootEdge
              ? "<span title='Every source went silent, and a reboot or shutdown event bounds the gap — the likely cause' data-safe-style='color:var(--text-muted);font-weight:bold'>complete silence (reboot)</span>"
              : g.collectionEdge
                ? `<span title="${escAttr("The silence ends on the collection's own first row — the wait before collection, not lost logs. Closed by " + (g.collectionEdgeLabel || "a collection row"))}" data-safe-style='color:var(--text-muted);font-weight:bold'>quiet period before collection</span>`
              : g.severity === "High"
                ? "<span title='Every source went silent next to attack activity or a log-clear / audit-policy event' data-safe-style='color:var(--sev-critical);font-weight:bold'>complete silence</span>"
                : "<span title='Every source went silent, with no attack activity at either edge and no log-clear event — a lead' data-safe-style='color:var(--text-muted);font-weight:bold'>complete silence</span>"
          : "<span title='One tool went quiet while others kept logging — a coverage blindspot' data-safe-style='color:var(--text-muted)'>partial</span>";
        const silent =
          g.silentSources && g.silentSources.length
            ? g.silentSources.map(esc).join(", ")
            : "all sources";
        const active =
          g.activeSources && g.activeSources.length
            ? g.activeSources.map(esc).join(", ")
            : "<span data-safe-style='color:var(--text-muted)'>—</span>";
        return (
          `<tr>` +
          `<td><span class="sev-${esc(g.severity)}" data-safe-style="color:${sevColor};font-weight:bold">${esc(g.severity)}</span></td>` +
          `<td>${kind}</td>` +
          `<td title="${escAttr((g.startTimestamp || "") + " → " + (g.endTimestamp || ""))}"><strong>${esc(g.durationLabel)}</strong></td>` +
          `<td data-safe-style="color:var(--text-muted);font-size:11px">${esc(g.startTimestamp || "")} → ${esc(g.endTimestamp || "")}</td>` +
          `<td>${silent}</td>` +
          `<td>${active}</td>` +
          `</tr>`
        );
      })
      .join("");
    el.innerHTML =
      `<div data-safe-style="color:var(--text-muted);font-size:11px;margin-bottom:6px">A gap is a lead. Check the collection scope and host clocks.<button type="button" class="q-tip" aria-label="About timeline gaps" data-tip="A coverage gap is a lead, not proof — an analyst may have collected logs for a limited window, or activity genuinely paused. A gap where every source went silent is High only when a Medium-or-higher row sits at its edge or the case records a log clear (EID 1102/104) or an audit-policy change (EID 4719); otherwise it is Low. A reboot or shutdown at the gap edge explains the silence, and a silence that ends on the collection's own first row is the wait before collection (Info). Confirm against the collection scope and host clocks."></button></div>` +
      `<div class="vql-result-wrap" tabindex="0" role="region" aria-label="Timeline gaps"><table class="vql-result"><thead><tr>` +
      `<th>Severity</th><th>Type</th><th>Duration</th><th>When</th><th>Silent sources</th><th>Still active</th>` +
      `</tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  // Gap Hypotheses (#96) moved to js/dashboard-gap-hypotheses.js (#415 tier 3). No initializer:
  // nothing here runs at load. A missing file is reported through DfirFacade.filled, below.

  window.loadTimelineGaps = loadTimelineGaps;
  window.scheduleTimelineGapsReload = scheduleTimelineGapsReload;
})();
