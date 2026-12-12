// data-act dispatch (CSP: no inline event handlers) (#415 tier 3).
//
// THIS IS WHAT LETS THE SERVER SEND `script-src 'self'`. Markup carries `data-act="<name>"` and the
// behaviour lives in the ACTIONS table here; a delegated listener looks the name up and calls it.
//
// ACTIONS IS A FIXED LITERAL AND MUST STAY ONE. It is deliberately not a `window[name]` lookup,
// because `name` comes from a DOM attribute — a lookup would turn any injected attribute into a
// call to an arbitrary global. Moving the table into a module does not change that and must not be
// taken as licence to.
//
// The four load-time statements bind the delegated listeners and become the initializer.
(function () {
  // ── data-act dispatch (CSP: no inline handlers) ───────────────────────────────────────────
  //
  // Every control that used to carry an inline `onclick=` / `onchange=` / `onsubmit=` now carries
  // `data-act="<name>"` (plus `data-act-on="change|submit"` when it isn't a click), and the
  // behaviour lives in ACTIONS below. This is what lets the server send `script-src 'self'`:
  // an inline handler attribute is script, and CSP blocks it outright — a nonce cannot whitelist
  // one (nonces apply to <script nonce="__CSP_NONCE__"> blocks only), so the attributes had to go.
  //
  // Dispatch is DELEGATED from <main>, so markup rendered later into innerHTML is covered with no
  // re-wiring at each render site — the pattern the pivot-query Copy button already used (#281).
  // ACTIONS is a fixed literal, deliberately NOT a `window[name]` lookup: `name` comes from a DOM
  // attribute, and resolving that against the global scope would hand any future markup-injection
  // bug a call-anything primitive — the opposite of the point of this change.
  //
  // `el` is the element carrying data-act; interpolated ids/values ride in data-* beside it,
  // escAttr-escaped exactly as they were inside the old handler string.
  const ACTIONS = {
    // Now cockpit
    cockpitAction: (el) => cockpitAction(el),
    cockpitOpenTarget: (el) => cockpitOpenTarget(el),
    cockpitJumpEvent: (el) => cockpitJumpEvent(el.dataset.id),
    cockpitWorkspace: (el) => cockpitWorkspace(el),
    cockpitStoryStage: (el) => cockpitStoryStage(el),
    cockpitStoryOpen: (el) => cockpitStoryOpen(el),
    cockpitStoryFinding: (el) => cockpitStoryFinding(el),
    cockpitStoryCopy: (el) => cockpitStoryCopy(el),
    cockpitRetry: (el) => loadCockpit(),
    // Geo map
    renderGeoView: (el) => renderGeoView(),
    renderGeoMarkers: (el) => renderGeoMarkers(),
    geoDownloadCsv: (el) => geoDownloadCsv(),
    ensureGeoMap: (el) => ensureGeoMap(),
    geoToggleFullscreen: (el) => geoToggleFullscreen(),
    // Tagger
    runTagger: (el) => runTagger(),
    clearTaggerTags: (el) => clearTaggerTags(),
    toggleTaggerRules: (el) => toggleTaggerRules(),
    toggleTaggerSuggest: (el) => toggleTaggerSuggest(),
    suggestTaggerRule: (el) => suggestTaggerRule(),
    previewTaggerRule: (el) => previewTaggerRule(),
    addSuggestedTaggerRule: (el) => addSuggestedTaggerRule(),
    discardSuggestedTaggerRule: (el) => discardSuggestedTaggerRule(),
    refreshTaggerRuleList: (el) => refreshTaggerRuleList(),
    resetTaggerRules: (el) => resetTaggerRules(),
    saveTaggerRules: (el) => saveTaggerRules(),
    // Supertimeline
    superPageReset: (el) => superPage(0),
    superPagePrev: (el) => superPage(-1),
    superPageNext: (el) => superPage(1),
    promoteSuperSelected: (el) => promoteSuperSelected(),
    toggleSuperPromote: (el) => toggleSuperPromote(el.dataset.id, el.checked),
    applyTimeframe: (el) => applyTimeframe(),
    saveTimeframe: (el) => saveTimeframe(),
    clearSuperTime: (el) => clearSuperTime(),
    // Findings / remediation
    generateRemediation: (el) => generateRemediation(el),
    // Notebook + hypotheses
    promoteToHypothesis: (el) => promoteToHypothesis(el.dataset.id),
    nbStartEdit: (el) => nbStartEdit(el.dataset.id),
    nbDelete: (el) => nbDelete(el.dataset.id),
    hypPatchStatus: (el) => hypPatch(el.dataset.id, { status: el.value }),
    hypPatchAssignee: (el) => hypPatch(el.dataset.id, { assignee: el.value }),
    hypPatchNotes: (el) => hypPatch(el.dataset.id, { notes: el.value }),
    hypDelete: (el) => hypDelete(el.dataset.id),
    hypApplyReview: (el) => hypApplyReview(el.dataset.id, el.dataset.st),
    // Evidence assessment (#933 item 22)
    hypExcludeStart: (el) => hypExcludeStart(el.dataset.id, el.dataset.ev),
    hypExcludeCancel: (el) => hypExcludeCancel(el.dataset.id, el.dataset.ev),
    hypExcludeConfirm: (el) => hypExcludeConfirm(el.dataset.id, el.dataset.ev),
    hypRestoreEvidence: (el) => hypRestoreEvidence(el.dataset.id, el.dataset.ev),
    hypAcknowledgeReview: (el) => hypAcknowledgeReview(el.dataset.id),
    hypToggleAlternative: (el) =>
      hypToggleAlternative(el.dataset.id, el.dataset.alt, el.checked),
    linkNextHunt: (el) =>
      linkNextHuntToHypothesis(el.dataset.id, el.getAttribute("data-t")),
    clearPendingHunt: (el, e) => {
      if (typeof clearPendingHuntHypothesis === "function")
        clearPendingHuntHypothesis();
      el.parentElement.textContent = "";
      e.preventDefault();
    },
    // Playbook tasks
    pbJumpFinding: (el, e) => {
      pbJumpFinding();
      e.preventDefault();
    },
    // Findings bulk bar (#3219): status and assignee for every selected finding.
    findingBulkStatus: (el) => bulkStatusChosen(el),
    findingBulkAssign: (el) => bulkAssignSelectedFindings(el),
    pbPatchStatus: (el) => pbPatch(el.dataset.id, { status: el.value }),
    pbPatchAssignee: (el) => pbPatch(el.dataset.id, { assignee: el.value }),
    pbPatchDueDate: (el) => pbPatch(el.dataset.id, { dueDate: el.value }),
    pbMovePrev: (el) => pbMove(el.dataset.id, -1),
    pbMoveNext: (el) => pbMove(el.dataset.id, 1),
    pbDelete: (el) => pbDelete(el.dataset.id),
    pbToggleDeps: (el) => pbToggleDeps(el.dataset.id),
    pbToggleDep: (el) => pbToggleDep(el.dataset.id, el.dataset.dep, el.checked),
    // Timeline
    evDetailsToggle: (el) => {
      const d = document.getElementById(el.dataset.target);
      if (!d) return;
      d.hidden = !d.hidden;
      el.textContent = d.hidden ? "[details ▶]" : "[details ▼]";
    },
    zoomToTimeWindow: (el) => zoomToTimeWindow(el.dataset.from, el.dataset.to),
    // Possible Entry Points (KEV) panel (#3598) — js/dashboard-kev-entry-points.js
    kepAddTask: (el) => kevEntryAddTask(el),
    kepJump: (el) => jumpToEvent(el.dataset.eid, "That event is not in the loaded forensic timeline."),
    // Evidence trail in row details (#3234) — js/dashboard-evidence-trail.js
    evTrailCustody: (el) => evTrailCheckCustody(el),
    evTrailRecords: (el) => evTrailLoadRecords(el),
    // Super-timeline "Group repeats" (#2391)
    stGroupRepeats: () => toggleSuperGroupRepeats(),
    // Super-timeline "Hide collector calls" (#2487)
    stHideCollector: () => toggleSuperHideCollector(),
    stGroupExpand: (el) => {
      const box = document.getElementById(el.dataset.target);
      if (!box) return;
      box.hidden = !box.hidden;
      el.textContent = el.textContent.replace(/[▶▼]$/, box.hidden ? "▶" : "▼");
    },
    tlPagePrev: (el) => {
      if (tlPage > 0) {
        tlPage--;
        renderTimelineEvents(DfirState.lastFt());
      }
    },
    tlPageNext: (el) => {
      if (tlPage < Number(el.dataset.total)) {
        tlPage++;
        renderTimelineEvents(DfirState.lastFt());
      }
    },
    // #928: fetch the next batch of a search the server truncated, and append it. Guarded inside
    // the loader — a click that arrives after the term moved on is dropped there, not here.
    tlLoadMoreMatches: () => {
      if (typeof loadMoreMatches === "function") loadMoreMatches();
    },
    // #1916: the same for the unfiltered timeline past its first batch.
    tlLoadMoreEvents: () => {
      if (typeof loadMoreEvents === "function") loadMoreEvents();
    },
    tlSetPageSize: (el) => {
      tlPageSize = +el.value;
      renderTimelineEvents(DfirState.lastFt());
    },
    clearEvIdFilter: (el) => clearEvIdFilter(),
    // IOCs
    iocPagePrev: (el) => iocPageStep(-1),
    iocPageNext: (el) => iocPageStep(1),
    iocSetPageSize: (el) => iocSetPageSize(+el.value),
    iocSetAttribution: (el) => setIocAttribution(el.dataset.value, el.value), // #2543 analyst label
    trustedToggleHidden: () => toggleTrustedHidden(), // #2561 forensic timeline Hide trusted
    oosToggleHidden: () => void toggleOutOfScopeHidden(), // #3344 forensic timeline Hide out-of-scope
    // #2561 IOC panel Mark a source. A form submit, not a click: the menu sits in the IOC <h2>, whose
    // data-stop-click wrapper stops clicks before they reach this document-level dispatcher.
    trustedMarkSource: (el, e) => {
      e.preventDefault();
      void markTrustedSourceFromForm();
    },
    // ATT&CK / kill chain / hosts
    huntForTechnique: (el) => huntForTechnique(el.dataset.id, el),
    kcSelect: (el) => {
      if (!el.classList.contains("kc-empty")) kcSelect(el.dataset.tac);
    },
    applyHostRankingScope: (el) => applyHostRankingScope(),
    // #2854: through revealSection, so a view-hidden section is shown (and its panel loaded).
    jumpToGaps: (el) => {
      if (typeof revealSection === "function") return revealSection("sec-gaps");
      const g = document.getElementById("sec-gaps");
      if (g) g.scrollIntoView({ behavior: "smooth" });
    },
    // Playbook Match (#230): a matched step jumps to the event that evidences it; an unobserved
    // step sends the analyst to Evidence Gaps, which carries the collection directive for it.
    playbookJumpToEvent: (el) => jumpToEvent(el.dataset.id),
    // AWS account weaknesses (#2560): the cited record's second (±1 s) in the super-timeline — a
    // navigation aid, not an exact lookup (the record may sit on the forensic timeline instead).
    superTimelineAt: (el) => {
      if (Number.isNaN(Date.parse(el.dataset.time || "")) || typeof window.superScopeToWindow !== "function") return;
      if (typeof revealSection === "function") revealSection("sec-super-timeline");
      window.superScopeToWindow(el.dataset.time, 1000);
    },
    // Narrative Timeline rail: a time in the story opens the event it was read from.
    narrativeJumpToEvent: (el) => jumpToEvent(el.dataset.id),
    // Analyst edits (#3215): Attack Path editor, key-question answers, AI-version decisions
    editAttackPath: (el) => editAttackPath(),
    saveAttackPath: (el) => saveAttackPath(),
    cancelAttackPath: (el) => cancelAttackPath(),
    editQuestionAnswer: (el) => editQuestionAnswer(el),
    saveQuestionAnswer: (el) => saveQuestionAnswer(el),
    cancelQuestionAnswer: (el) => cancelQuestionAnswer(),
    analystEditCompare: (el) => analystEditCompare(el),
    analystEditDecide: (el) => analystEditDecide(el),
    // Attack Path: a step's time opens its event; the two tabs switch Steps / Hosts and the choice
    // is remembered per browser (storage may throw — the switch still works for this page).
    attackPathJumpToEvent: (el) => jumpToEvent(el.dataset.id),
    attackPathView: (el) => {
      const box = el.closest(".ap");
      if (!box) return;
      box.dataset.apView = el.dataset.view;
      for (const tab of box.querySelectorAll(".ap-tab")) tab.setAttribute("aria-selected", String(tab === el));
      try {
        localStorage.setItem("dfir.attackPathView", el.dataset.view);
      } catch {
        /* per-browser convenience only */
      }
    },
    attackPathOosHide: () => {
      if (typeof toggleAttackPathOosHidden === "function") toggleAttackPathOosHidden(); // #3436
    },
    playbookJumpToGaps: (el) => {
      if (typeof revealSection === "function") return revealSection("sec-evidence-gaps");
      const g = document.getElementById("sec-evidence-gaps");
      if (g) {
        g.classList.remove("collapsed");
        g.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    },
    // Fleet Collection: the Settings → Velociraptor library points at the case-scoped panel the
    // run / import / monitor controls moved to. Close the modal first or the reveal scrolls under it.
    openFleetCollection: (el, e) => {
      e.preventDefault();
      closeSettingsModal();
      revealSection("sec-fleet-collection");
    },
    // Compliance Impact (#336)
    setComplianceDiscovered: (el) => setComplianceDiscovered(el),
    clearComplianceDiscovered: (el) => clearComplianceDiscovered(),
    toggleComplianceFramework: (el) => toggleComplianceFramework(),
    // Forms that never navigate (were an inline onsubmit returning false)
    // Watson chat
    toggleWatsonPanel: (el) => toggleWatsonPanel(),
    watsonStatusShow: (el) => watsonStatusShow(el),
    watsonBestPractice: () => watsonBestPractice(),
    watsonChainSet: (el) => watsonChainSet(el),
    watsonChainStop: () => watsonChainStop(),
    watsonJumpEnd: (el) => watsonJumpEnd(el),
    watsonBoardFilter: (el) => watsonSetBoardFilter(el),
    // Leaving for the account page must not drop the open case: the link carries its id, so the
    // page's Dashboard link can reopen it. Same charset as the server's case ids.
    accountLink: (el) => {
      const id = String((document.getElementById("caseId") || {}).value || "").trim();
      const ok = /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(id) && id.indexOf("..") < 0;
      el.setAttribute("href", ok ? "/admin?return=" + encodeURIComponent(id) : "/admin");
    },
    watsonAct: (el) => watsonAct(el),
    noSubmit: (el, e) => e.preventDefault(),
  };

  function dispatchAct(e, type) {
    const el = e.target.closest("[data-act]");
    if (!el) return;
    if ((el.dataset.actOn || "click") !== type) return;
    const fn = ACTIONS[el.dataset.act];
    if (typeof fn !== "function") return; // unknown key: ignore rather than throw mid-render
    fn(el, e);
  }

  // These sit inside collapsible <h2> headers and previously carried an inline click handler
  // to keep a click on the wrapper from toggling the section. The listener has to live ON the element
  // (not delegated at document level) so it runs while the event is still below the <h2> handler.

  // The statements the inline block ran at module scope.
  function initDataAct() {
    ["click", "change", "submit"].forEach((type) => {
      document.addEventListener(type, (e) => dispatchAct(e, type));
    });
    document.querySelectorAll("[data-stop-click]").forEach((el) => {
      el.addEventListener("click", (e) => e.stopPropagation());
    });
    setupCollapsible();
    setupReorder();
    if (typeof initWatson === "function") initWatson(); // Watson panel: the inline script has no spare line for its own call
    if (typeof initWatsonLayout === "function") initWatsonLayout(); // the panel width and the board columns (dashboard-watson-layout.js)
  }

  window.initDataAct = initDataAct;
})();
