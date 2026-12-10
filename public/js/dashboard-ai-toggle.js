// The per-case AI on/off toggle (#415 tier 3).
//
// The third feature under the Query Translator's banner. It decides whether the case may call an
// AI provider at all, and reports when no provider is configured.
(function () {
  const AI_TIP = "Turn AI analysis on/off for this case";
  function renderAiToggle() {
    const b = document.getElementById("aiToggle");
    b.textContent = aiKnown ? (aiEnabled ? "AI: ON" : "AI: OFF") : "AI: …";
    b.classList.remove("na");
    b.classList.toggle("on", aiKnown && aiEnabled);
    b.setAttribute("data-tip", AI_TIP); // a later good answer clears an "endpoint missing" tip
  }

  function aiToggleUnavailable() {
    aiKnown = false; // a failed read must not let a click POST from the cached value
    const b = document.getElementById("aiToggle");
    b.textContent = "AI: ?";
    b.classList.remove("on");
    b.classList.add("na");
    b.setAttribute("data-tip", "AI control endpoint missing");
    document.getElementById("status").textContent =
      "AI toggle unavailable — restart the companion server (stop it, then `npm run dev`) to load the latest endpoints.";
  }

  // #3534 (the #3526 pattern): every read is newest-wins (aiSeq) and dropped once its case is left;
  // aiGen moves at a switch to another case or a cancel, which also clears the toggle to "AI: …".
  let aiSeq = 0, aiGen = 0, aiCase = null, aiKnown = false;
  const aiBusy = new Set(); // cases with a change in flight: one at a time per case, across visits
  const currentCase = () => document.getElementById("caseId")?.value.trim();
  function aiReset(c) {
    if (c !== null && c === aiCase) return; // reopening the case on screen keeps its setting
    aiSeq++, aiGen++, (aiCase = c), (aiKnown = false);
    aiEnabled = false; // the page default ("AI defaults OFF per case") until the new case answers
    renderAiToggle();
  }
  const aiVisit = (caseId, gen = aiGen) => () => gen === aiGen && currentCase() === caseId;
  const aiTicket = (caseId, seq = ++aiSeq, visit = aiVisit(caseId)) => () => seq === aiSeq && visit();

  function loadAiToggle(caseId) {
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(aiReset);
    if (aiCase !== caseId) aiReset(caseId);
    const live = aiTicket(caseId);
    fetch(`/cases/${caseId}/ai-control`)
      .then((r) => {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then((c) => {
        if (!live()) return;
        aiEnabled = !!c.enabled;
        aiKnown = true;
        renderAiToggle();
      })
      .catch(() => live() && aiToggleUnavailable());
  }

  function toggleAi() {
    const caseId = currentCase();
    if (!caseId || aiBusy.has(caseId)) return; // a double click must not send it twice
    if (!aiKnown || aiCase !== caseId) {
      // Still loading, or the last read failed: re-read instead of POSTing a guessed value.
      document.getElementById("status").textContent = "AI setting not loaded yet for this case — checking again…";
      return loadAiToggle(caseId);
    }
    const next = !aiEnabled;
    const visit = aiVisit(caseId); // #3534: A → B → A is another visit; its answer never repaints
    aiBusy.add(caseId);
    const done = () => aiBusy.delete(caseId);
    fetch(`/cases/${caseId}/ai-control`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ enabled: next }),
    })
      .then((r) => {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then((c) => {
        done();
        if (!visit()) return staleVisit(caseId);
        aiSeq++; // a read sent before this change must not restore the old value
        aiEnabled = !!c.enabled;
        aiKnown = true;
        renderAiToggle();
        document.getElementById("status").textContent = aiEnabled
          ? "AI on — catching up on un-analyzed evidence…"
          : "AI off — capturing only";
      })
      .catch(() => {
        done();
        if (!visit()) return staleVisit(caseId);
        aiToggleUnavailable();
      });
  }
  // The change answered after the analyst left that visit. If its case is back on screen, the read
  // the new visit sent may predate the change: read again rather than paint from an old visit.
  function staleVisit(caseId) {
    if (currentCase() !== caseId || aiCase !== caseId) return;
    aiKnown = false; // no click may toggle from the pre-change value until the re-read lands
    renderAiToggle();
    loadAiToggle(caseId);
  }

  // Threat-intel enrichment (per-case provider toggles) moved to js/dashboard-enrichment.js
  // (#415 tier 3). Its two controls are bound by initEnrichment(), from the modal-wiring block.

  window.loadAiToggle = loadAiToggle;
  window.toggleAi = toggleAi;
})();
