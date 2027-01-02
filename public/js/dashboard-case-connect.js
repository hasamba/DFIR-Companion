// The case-load path — connect(), proceedConnect(), the loading overlay and the cross-case
// capture warning — extracted from dashboard.html (issue #415, tier 3).
//
// Second non-feature extraction, same contract as js/dashboard-render.js: connect and
// proceedConnect are NOT stubbed by the facade. A stubbed connect() means clicking Connect
// does nothing at all, with no error and no explanation — the analyst concludes the case is
// broken. The facade reports both missing at load instead, on the same banner as render.
//
// The active-case identity (activeCaseId, activeUnlockedCaseId, activeUnlockRemembered) did
// NOT come along: eight extracted modules read those by bare name, so they stay page
// vocabulary beside SEV. This module writes activeCaseId through the same global lexical
// environment every other module already shares; the two unlock names are written by
// js/dashboard-case-unlock.js (adoptCaseUnlock, #2442).
(function () {
  "use strict";
  const bgRead = (k, fn, c) => (typeof dfirBackgroundRead === "function" ? dfirBackgroundRead(k, fn, c) : fn()); // #3620

  // The capture extension POSTs to /captures with ITS configured case; the server broadcasts a
  // `capture_ingest` to every dashboard. If captures are arriving for a case we're not viewing,
  // the analyst's extension and dashboard have drifted apart — warn (it's an easy trap).
  let foreignCaptureCase = null; // the other case captures are arriving for
  let foreignCaptureTimer = null; // auto-clears the banner if foreign captures stop
  let mismatchDismissed = ""; // a foreign case the user dismissed — stay quiet until it changes
  // Team mode: the ping reaches every reader of the other case and the server cannot tell whose
  // extension sent it, so the capture may be a colleague's (#3268). Single-user keeps the claim.
  function caseMismatchHtml(otherCase, myCase, what) {
    const [label, other, mine] = [esc(what || "Evidence"), `<strong>${esc(otherCase)}</strong>`, `<strong>${esc(myCase)}</strong>`];
    return window.dfirAuthState && window.dfirAuthState.enabled
      ? `⚠ ${label} are arriving for case ${other} (you are viewing ${mine}). If they come from your extension, it is pointed at a different case.`
      : `⚠ ${label} are arriving for case ${other}, but you're viewing ${mine} — your capture extension is pointed at a different case.`;
  }
  function showCaseMismatch(otherCase, myCase, what) {
    if (!otherCase || otherCase === myCase || otherCase === mismatchDismissed)
      return;
    foreignCaptureCase = otherCase;
    document.getElementById("caseMismatchText").innerHTML = caseMismatchHtml(otherCase, myCase, what);
    document.getElementById("caseMismatchSwitch").textContent =
      `Switch to ${otherCase}`;
    document.getElementById("caseMismatchBanner").hidden = false;
    if (foreignCaptureTimer) clearTimeout(foreignCaptureTimer);
    foreignCaptureTimer = setTimeout(hideCaseMismatch, 120000); // stale after 2 min of quiet
  }
  function hideCaseMismatch() {
    foreignCaptureCase = null;
    if (foreignCaptureTimer) {
      clearTimeout(foreignCaptureTimer);
      foreignCaptureTimer = null;
    }
    document.getElementById("caseMismatchBanner").hidden = true;
  }

  // The in-flight case-load "generation" (#174): each proceedConnect() gets its own AbortController
  // covering the two loads the overlay blocks on (state + lifecycle), and activeCaseId names whose
  // case is currently authoritative — used by render()'s stale-response guard above.
  let connectAbortController = null;
  // Same idea for the panel strip: only the newest generation's loaders may paint it.
  let _panelLoadGen = 0;
  // How many of the ~60 secondary panel loaders may be in flight at once. FOUR OF THE BROWSER'S
  // SIX HTTP/1.1 CONNECTIONS, deliberately leaving two free. The fan-out is not the analyst's only
  // claim on the pool: while it runs they may pick another case (a lock-status probe) or press
  // "+ New case" (a /cases fetch to suggest the next incident id). Unbounded, those sat behind up
  // to 86 queued requests — ~8 seconds on an 82 MB case, on routes the server answered in 2ms.
  const PANEL_LOAD_CONCURRENCY = 4;

  // A debounced panel reload queued for the case being left must neither paint nor hold one of the
  // shared lanes the next case load needs (#1713). `caseId` names the case now on screen — null
  // after a cancel — so a helper timer armed before the switch is dropped when it fires after it.
  function retirePanelReloads(caseId) {
    const api = clpApi();
    if (api && typeof api.retirePanelReloads === "function") api.retirePanelReloads(caseId);
  }

  // Connect loads the picker's choice (#2399); #caseId only changes once the load starts, in
  // proceedConnect, so a lock probe or password prompt leaves every action on the case on screen.
  function connect() {
    const caseId = (
      typeof pickedCaseId === "function" ? pickedCaseId() : document.getElementById("caseId").value
    ).trim();
    if (!caseId) return;
    // A newer Connect retires this one (#2442): its lock answer, or its offline fallback, is dropped.
    const gen = typeof beginCaseSwitch === "function" ? beginCaseSwitch() : 0;
    const stale = () => typeof isCurrentCaseSwitch === "function" && !isCurrentCaseSwitch(gen);
    fetch(`/cases/${caseId}/lock-status`)
      .then((r) =>
        r.ok
          ? r.json()
          : { hasPassword: false, unlocked: true, remembered: false },
      )
      .then((status) => {
        if (stale()) return;
        if (status.hasPassword && !status.unlocked) {
          promptCaseUnlock(caseId);
        } else {
          proceedConnect(caseId, { remembered: !status.hasPassword || !!status.remembered });
        }
      })
      .catch(() => stale() || proceedConnect(caseId)); // offline / older server — fall back to the old behavior
  }

  // Case loading overlay: blocks the screen from the moment a case is selected until
  // the timeline (state fetch) and the lifecycle status icon have both loaded — the two things
  // an analyst visually checks to know "is this case fully up yet?". The ~40 other secondary
  // panels (geo map, host ranking, playbook, ...) keep loading in the background afterward, same
  // as before this change — only these two block the overlay.
  let _caseLoadingTimeoutId = null;
  // The staged progress tracker for the CURRENT load generation, and the module that owns the
  // arithmetic. The module is an ES module, so it executes after this classic inline script —
  // every call site therefore reads it lazily and no-ops if it is absent. By the time a stage is
  // reported the load has already been through a network round-trip, so in practice it is there;
  // if it somehow is not, the case still loads exactly as it did before, just without a bar.
  let caseLoadState = null;
  const clpApi = () => window.DfirCaseLoadProgress || null;
  function clpPaint() {
    const api = clpApi();
    if (api && caseLoadState) api.paintOverlay(caseLoadState);
  }
  // Advance the bar AND re-arm the stall failsafe. Visible movement is the evidence that nothing
  // is stuck, which is exactly what the old fixed 15s timer had no way of knowing.
  function clpStage(stageId) {
    const api = clpApi();
    if (api && caseLoadState) {
      api.advanceStage(caseLoadState, stageId);
      clpPaint();
    }
    armCaseLoadingStall();
  }
  function clpEvents(n) {
    const api = clpApi();
    if (api && caseLoadState) api.setEventCount(caseLoadState, n);
  }
  // Let the browser paint before a main-thread-blocking phase (JSON.parse, render). Without this
  // the label for that phase is queued behind the work it describes and never appears until after
  // it finishes — the bar would freeze on the PREVIOUS stage and read as hung.
  function clpAfterPaint() {
    const api = clpApi();
    return api ? api.afterPaint() : Promise.resolve();
  }
  // Failsafe: never block the screen forever if a load hangs. Re-armed on every stage transition
  // (see clpStage), so it now fires on evidence of a STALL rather than on a fixed deadline — a
  // large case moving steadily through five stages is no longer told it is stuck.
  function armCaseLoadingStall() {
    const overlay = document.getElementById("caseLoadingOverlay");
    if (!overlay || overlay.style.display === "none") return;
    clearTimeout(_caseLoadingTimeoutId);
    _caseLoadingTimeoutId = setTimeout(() => {
      const textEl = document.getElementById("caseLoadingText");
      // Name the stage that stalled — "which part is stuck" is the first thing an analyst needs,
      // and the old message withheld it.
      const api = clpApi();
      const stuck =
        api && caseLoadState
          ? api.progressOf(caseLoadState).label.replace(/…$/, "")
          : "Still loading";
      if (textEl) textEl.textContent = `${stuck} — click to dismiss`;
      overlay.style.cursor = "pointer";
      overlay.onclick = dismissCaseLoading;
    }, 15000);
  }
  function showCaseLoadingOverlay() {
    const overlay = document.getElementById("caseLoadingOverlay");
    if (!overlay) return;
    const api = clpApi();
    caseLoadState = api ? api.createLoadState() : null;
    const textEl = document.getElementById("caseLoadingText");
    if (textEl) textEl.textContent = "Loading case…";
    overlay.onclick = null;
    overlay.style.cursor = "";
    overlay.style.display = "flex";
    clpPaint();
    armCaseLoadingStall();
  }
  function hideCaseLoadingOverlay() {
    const overlay = document.getElementById("caseLoadingOverlay");
    if (!overlay) return;
    overlay.style.display = "none";
    overlay.onclick = null;
    overlay.style.cursor = "";
    clearTimeout(_caseLoadingTimeoutId);
  }
  // The stalled-overlay click handler (#174): actually abandons the in-flight
  // state/lifecycle load instead of merely hiding the overlay, so those requests stop being able to
  // block or clobber a case the analyst connects to next. Selecting a new case has the same effect
  // (proceedConnect aborts the previous generation itself) — this covers giving up without picking
  // a replacement case yet. A load that FAILS goes through the same path (#2442), with its own text.
  function dismissCaseLoading() {
    abandonCaseLoad("case load cancelled — pick a case to load");
  }
  function abandonCaseLoad(statusText) {
    if (connectAbortController) connectAbortController.abort();
    // Retire the generation as well as aborting it. The abort stops the requests; this stops the
    // panel strip from going on reporting progress for a load the analyst has walked away from —
    // the tally would otherwise keep painting as the abandoned fetches reject one by one.
    _panelLoadGen++;
    const api = clpApi();
    if (api) api.hidePanelStrip();
    // THE ABORT CONTROLLER ONLY COVERS FETCHES. proceedConnect also opens a WebSocket and starts a
    // 5-second capture-count poll, and neither is a fetch, so both survived cancellation: the
    // socket went on delivering `state` pushes — which render() accepted, because activeCaseId
    // still named the cancelled case — plus the ~25 other message types that each re-fetch a
    // panel. The result was a dashboard that kept redrawing and re-loading a case the analyst had
    // just walked out of, at a URL that named no case at all.
    //
    // Nothing is loaded now, so no action may target the cancelled case (#2399), nor show its hypotheses (#2848).
    const cancelledCaseId = activeCaseId;
    if (typeof clearLoadedCase === "function") clearLoadedCase(cancelledCaseId);
    if (typeof clearHypothesesPanel === "function") clearHypothesesPanel();
    // Order matters: drop activeCaseId LAST. render()'s stale guard compares against it, so
    // clearing it before the socket is closed would open a window where a push in flight is
    // measured against nothing.
    // Detach BEFORE closing (js/dashboard-live-socket.js): close() fires onclose asynchronously,
    // and a still-attached handler would overwrite the cancel message below — or, since #1675,
    // schedule a reconnect to the case the analyst just walked out of. It also drops a pending retry.
    retirePanelReloads(null);
    if (typeof closeCaseSocket === "function") closeCaseSocket();
    if (typeof retireCount === "function") retireCount();
    activeCaseId = null;
    hideCaseLoadingOverlay();
    // Take the case back out of the URL. proceedConnect put it there the moment the load STARTED,
    // so without this the address bar goes on naming a case that is not loaded — and refreshing
    // (or sharing the link) would drop the analyst straight back into the load they just walked
    // out of, since ?caseId= is exactly the signal restoreCaseFromUrl acts on. The hash is kept:
    // it carries a deep link to an event, which cancelling a load does not invalidate.
    history.replaceState(null, "", location.pathname + location.hash);
    // Say what happened. A dashboard that simply stops filling in, with a case id still in the
    // picker, is indistinguishable from one that finished — and the analyst needs to know this
    // case is only partly loaded before they read anything off it. The picker keeps the id, so
    // retrying is one click.
    const statusEl = document.getElementById("status");
    if (statusEl) statusEl.textContent = statusText;
  }

  // `unlock` is what the lock probe or the password prompt learned ({ remembered }); none = offline.
  function proceedConnect(caseId, unlock) {
    // Abandon the previous case's in-flight state/lifecycle load (#174): frees the connection slots,
    // lets the server bail out early, and makes render()'s stale-response guard reject what returns.
    if (connectAbortController) connectAbortController.abort();
    connectAbortController = new AbortController();
    const loadSignal = connectAbortController.signal;
    if (typeof DfirCaseDrafts !== "undefined") DfirCaseDrafts.enter(caseId); // first: typed text is the last case's
    activeCaseId = caseId;
    // #caseId is the case every action targets (#2399): it changes HERE, with activeCaseId, never on
    // a bare pick. Without the picker module the field is written directly, as before.
    if (typeof commitLoadedCase === "function") commitLoadedCase(caseId);
    else document.getElementById("caseId").value = caseId;
    // Only now is the case being left forgotten (#2442) — a cancelled prompt never got this far.
    if (typeof adoptCaseUnlock === "function") {
      if (unlock) adoptCaseUnlock(caseId, !!unlock.remembered);
      else if (activeUnlockedCaseId !== caseId) adoptCaseUnlock(null, true);
    }
    showCaseLoadingOverlay();
    hideCaseMismatch();
    mismatchDismissed = ""; // fresh start for the newly-connected case
    // The old case's socket must never reconnect (#1675). Guarded: a missing socket module must
    // cost live updates, never the case load itself.
    if (typeof closeCaseSocket === "function") closeCaseSocket();
    retirePanelReloads(caseId);
    // The case's own server set decides its IRIS / Timesketch / Velociraptor controls (guarded: a
    // missing module costs the header label, never the case load).
    if (typeof refreshCaseServers === "function") bgRead("caseServers", () => refreshCaseServers(caseId), caseId);
    // Remember the case so a page refresh reconnects automatically.
    localStorage.setItem("dfir.caseId", caseId);
    if (typeof syncCasePicker === "function") syncCasePicker();
    history.replaceState(
      null,
      "",
      "?caseId=" + encodeURIComponent(caseId) + location.hash,
    ); // keep #event=... (deep link) intact
    // Staged case load (progress bar). Every clpStage() call below marks a milestone that has
    // ACTUALLY happened, which is the whole basis for the overlay's bar claiming a position.
    // The two phases that block the main thread — JSON.parse and render() — are each preceded by
    // a forced paint, so their labels appear BEFORE the thread locks up rather than after it
    // frees again. Reading the body by hand instead of r.json() is what makes the download the
    // one phase with a true percentage behind it (Content-Length).
    const stage = (id) => loadSignal.aborted || clpStage(id); // #3654: a superseded load never moves the newer bar
    const stateLoadPromise = (async () => {
      try {
        const res = await fetch(`/cases/${caseId}/state`, {
          signal: loadSignal,
        });
        // Still busy after its retries (#1915): the busy note says so; never render the error as a case.
        if (typeof dfirServerBusy === "function" && dfirServerBusy(res)) throw new Error("server busy");
        if (!res.ok) throw new Error("HTTP " + res.status);
        stage("query"); // headers are in — the server has finished querying
        const api = clpApi();
        const body = api
          ? await api.readBodyWithProgress(caseLoadState, res, clpPaint)
          : await res.text();
        stage("download");
        await clpAfterPaint();
        const state = JSON.parse(body);
        clpEvents(
          typeof state.forensicTimelineTotal === "number"
            ? state.forensicTimelineTotal
            : (state.forensicTimeline || []).length,
        );
        stage("parse");
        await clpAfterPaint();
        typeof render === "function" && render(state); scheduleSigninLeadsReload(); // #4386 the panel may have painted first
      } catch (e) {
        // Aborted (#174) by a newer switch or a Cancel: nothing to do. Anything else — an error
        // answer, offline, an unreadable body — must not leave the old case on screen while every
        // action targets this one (#2442), so the load is abandoned and the analyst told.
        if (!loadSignal.aborted && activeCaseId === caseId)
          abandonCaseLoad(`case ${caseId} failed to load (${e && e.message ? e.message : "error"}) — nothing is loaded; press Connect to retry`);
        return;
      }
      try { jumpToEventFromHash(); } catch {} // a deep-link miss after a good render is not a failed load
      stage("render");
    })();
    if (typeof verifyCustodyOnOpen === "function") verifyCustodyOnOpen(caseId); // never block a case connect
    // A new case is a different investigation, so no palette reveal survives into it (the set in
    // js/dashboard-section-order.js). This is NOT left to applySavedViewForCase() below: that
    // returns early when no view has loaded, and loadDashboardViews() swallows a failed fetch — so
    // one failed /dashboard-views request would carry a reveal through every later case.
    if (typeof clearSectionReveals === "function") clearSectionReveals();
    applySavedViewForCase(); // restore this case's dashboard-view preset (#142)
    DfirStarred.replace([]);
    starredTagIds = new Map(); // reset synchronously; loadTags re-derives for the new case
    DfirSelection.events.clear();
    DfirSelection.iocs.clear();
    DfirSelection.findings.clear();
    DfirFacets.sources.showAll();
    _srcMenuSig = "";
    DfirFacets.origins.showAll();
    _originMenuSig = "";
    DfirFacets.hosts.showAll();
    _hostMenuSig = "";
    const sfBtn = document.getElementById("evStarFilterBtn");
    if (sfBtn) {
      sfBtn.textContent = "Starred";
      sfBtn.classList.remove("active");
    }
    showFlaggedIocsOnly = false;
    const ifBtn = document.getElementById("iocFlaggedBtn");
    if (ifBtn) ifBtn.classList.remove("active");
    // Provenance filter is per-case session state (not a persisted pref) — reset to "All IOCs" on case load.
    if (typeof setIocProvenanceFilter === "function")
      setIocProvenanceFilter("all");
    document
      .querySelectorAll(".ioc-prov-btn")
      .forEach((b) =>
        b.classList.toggle("active", b.getAttribute("data-prov") === "all"),
      );
    // hideFpNoIntel / showSignalIocsOnly are NOT reset here — like the corroboration lens
    // controls, they're per-browser preferences (localStorage-backed), not per-case session state.
    DfirFacets.iocTypes.showAll();
    _iocTypeMenuSig = "";
    DfirTimelineView.resetForCase(); // NOT clearFilters(): keeps the id filter, severity boxes and exclude terms
    const gsEl = document.getElementById("globalSearch");
    if (gsEl) gsEl.value = "";
    const ffEl = document.getElementById("filterFrom");
    if (ffEl) ffEl.value = "";
    const ftEl = document.getElementById("filterTo");
    if (ftEl) ftEl.value = "";
    const csBtn = document.getElementById("clearSearch");
    if (csBtn) csBtn.hidden = true;
    const cfBtn = document.getElementById("clearFiltersBtn");
    if (cfBtn) cfBtn.hidden = true;
    const smcEl = document.getElementById("searchMatchCount");
    if (smcEl) smcEl.textContent = "";
    setSearchBarOpen(false, false);
    _updateSearchToggleIndicator();
    // Case-open extras queue ahead of the ~60 panel reads below (#3620): /health gates Run/hunt/deep-pass.
    if (typeof loadMainSource === "function") bgRead("mainSource", loadMainSource, caseId); // #2559 Hunts main-source line
    // Show whether AI analysis is configured at all. Automatic reads take background lanes (#3620).
    bgRead("health", () => fetch("/health")
      .then((r) => r.json())
      .then((h) => {
        // The pill is NOT set from /health any more. /health is server-wide — it knows whether a
        // model is configured and nothing whatsoever about this case — so this line used to claim
        // "ready (waiting for activity)" on a case that was held at a gate, contradicting the
        // cockpit two panels below. refreshAiState() below asks the case instead. Only the
        // no-provider answer survives here, as the immediate paint before that request returns.
        if (!h.aiEnabled) setAi("off", "off (no provider configured)");
        // The default set's flags. They gate "Run in Velociraptor" only while no case is open; an
        // open case's own set decides (js/dashboard-case-servers.js).
        if (typeof setDefaultServerTools === "function") setDefaultServerTools(h);
        else veloEnabled = !!h.velociraptorEnabled;
        applyVeloEnabled(); // gates the triage panel's Run buttons + disabled note
        if (Array.isArray(h.huntPlatforms))
          enabledHuntPlatforms = new Set(h.huntPlatforms); // hunt-modal allowlist
        renderNlqPlatforms(); // refresh the query-translator platform picker (#100)
        // Both capability flags belong to js/dashboard-second-opinion.js. This poller owns the
        // /health fetch, not the state, so it hands them over and lets the feature re-gate its
        // own button.
        if (typeof setSecondOpinionCapabilities === "function")
          setSecondOpinionCapabilities(h.secondOpinionEnabled, h.aiEnabled);
        // The cross-case flag belongs to js/dashboard-related-cases.js (#1770): with the pivot off
        // it skips GET /cases/:id/related, which could only 404.
        if (typeof setCrossCaseCapability === "function")
          setCrossCaseCapability(h.crossCaseEnabled === true);
        // The 🧠 box belongs to js/dashboard-search-scope.js, which reads it on Synthesize. Only a
        // provider that acts on thinkingTokens earns it (#1468); the name is for the tooltip.
        if (typeof setDeepReasoningCapability === "function")
          setDeepReasoningCapability(!!h.deepReasoningSupported, h.aiProvider ?? "");
        // Deep pass runs on the SYNTHESIS provider — aiEnabled is the vision gate and would offer a
        // Run button that can only 501 in a vision-only config (#204).
        setDeepPassSynthesisEnabled(!!h.synthesisEnabled); // js/dashboard-deep-pass.js
        applyDeepPassGate();
      })
      .catch(() => setAi("unknown", "unknown")));
    bgRead("updateCheck", loadUpdateCheck);

    // Check-on-connect: if screenshots recently arrived for a DIFFERENT case, warn right away (the live
    // WS event only fires on the next capture). A case's read: a switch abandons it, so it never warns late.
    bgRead("capturesRecent", () => fetch("/captures/recent")
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d && d.caseId && d.caseId !== caseId && d.ageMs < 120000)
          showCaseMismatch(d.caseId, caseId, "Screenshots");
      })
      .catch(() => {}), caseId);
    // The secondary panels. They were 59 bare calls; they are a table now so the strip at the
    // bottom of the screen can say how many have actually landed — the overlay only ever blocked
    // on the timeline and the lifecycle status, so the dashboard visibly kept filling in after it
    // hid, with nothing telling the analyst how much was still outstanding.
    //
    // They run AFTER the synchronous per-case resets above (they used to straddle them). Order
    // among themselves is preserved; moving them after the resets is strictly safer, since every
    // one of them is async and its response now cannot land before the state it resets.
    //
    // runPanelLoaders observes completion at the transport — none of these returns a promise —
    // and counts a rejected request as settled, because several of these routes 501 by design
    // when their store is not configured and a fulfilled-only tally would never complete.
    const panelGen = ++_panelLoadGen;
    const panelApi = clpApi();
    const CASE_PANEL_LOADERS = [
      // First: each redraws the whole page, so one landing before the case state costs no extra redraw.
      ["falsePositives", () => loadFalsePositives(caseId)],
      ["scope", () => loadScope(caseId)],
      ["confidenceControl", () => loadConfidenceControl(caseId)],
      ["comments", () => loadComments(caseId)],
      ["tags", () => loadTags(caseId)],
      ["pins", () => loadPins(caseId)],
      ["findingWorkflow", () => loadFindingWorkflow(caseId)],
      ["findingOutcome", () => loadFindingOutcome(caseId)],
      ["custody", () => loadCustody(caseId)],
      ["intelRetirement", () => loadIntelRetirement(caseId)],
      ["remediation", () => loadRemediation(caseId)],
      ["campaignScope", () => loadCampaignScope(caseId)],
      ["servedExposure", () => loadServedExposure(caseId)],
      ["kerberoastChain", () => loadKerberoastChain(caseId)],
      ["tlsGraph", () => loadTlsGraph(caseId)],
      ["handoff", () => loadHandoff(caseId)],
      ["sensitiveAccess", () => loadSensitiveAccess(caseId)],
      ["dataLeaving", () => loadDataLeaving(caseId)],
      // #1540 — the configuration probe ONLY, never the review itself. The review costs money and
      // is analyst-pressed; the load decides whether to offer the button or the reason it is off.
      ["jevReview", () => loadJevReview(caseId)],
      ["count", () => pollCount(caseId)],
      ["aiToggle", () => loadAiToggle(caseId)],
      ["enrichToggle", () => loadEnrichToggle(caseId)],
      ["anonToggle", () => loadAnonToggle(caseId)],
      ["presidioPending", () => loadPresidioPending(caseId)],
      ["learnedPatterns", () => loadLearnedPatterns(caseId)],
      ["sourceTrust", () => loadSourceTrust(caseId)],
      ["hostScope", () => loadHostScope(caseId)],
      ["hostDuplicates", () => loadHostDuplicates(caseId)],
      ["collectionGenerationDiff", () => loadCollectionGenerationDiff(caseId)],
      // Alongside the two gate chips, and for the same reason they are here: the pill has to be
      // told what this case is doing, because a freshly-loaded page has no event history at all.
      ["aiState", () => refreshAiState(caseId)],
      // #225 background-jobs badge/popover. FIRST among the case reads (#1453): the IOC-provenance
      // loaders further down park themselves while this cache reports a running import (#1447),
      // and a cache that is still empty when they are considered parks nothing.
      ["jobs", () => loadJobs(caseId)],
      ["corrProfile", () => loadCorrProfile(caseId)],
      ["reportMeta", () => loadReportMeta(caseId)],
      ["caseTemplatePicker", () => loadCaseTemplatePicker(caseId)],
      ["cockpit", () => loadCockpit(caseId)],
      ["assetGraph", () => loadAssetGraph(caseId)],
      ["loginGraph", () => loadLoginGraph(caseId)], ["signinLeads", () => loadSigninLeads(caseId)], // #4386
      ["assetOverrides", () => loadAssetOverrides(caseId)],
      ["evidenceGraph", () => loadEvidenceGraph(caseId)],
      ["phases", () => loadPhases(caseId)],
      ["timelineGaps", () => loadTimelineGaps(caseId)],
      ["evidenceGaps", () => loadEvidenceGaps(caseId)],
      ["cloudCoverage", () => loadCloudCoverage(caseId)],
      ["cloudCollect", () => loadCloudCollect(caseId)], // #2311 live collection jobs
      ["aiAgent", () => typeof loadAiAgentPanel === "function" && loadAiAgentPanel(caseId, true)], // #2690
      ["huntCase", () => typeof loadHuntCase === "function" && loadHuntCase(caseId)], ["clientBaseline", () => typeof loadClientBaseline === "function" && loadClientBaseline(caseId)], // #2670
      ["beacons", () => loadBeacons(caseId)],
      ["anomalies", () => loadAnomalies(caseId)],
      ["sessions", () => loadSessions(caseId)],
      ["adversaryHints", () => loadAdversaryHints(caseId)],
      ["playbookMatch", () => loadPlaybookMatch(caseId)],
      ["hostRanking", () => loadHostRanking(caseId)],
      ["d3fend", () => loadD3fend(caseId)],
      ["attackMitigations", () => loadAttackMitigations(caseId)],
      ["compliance", () => loadCompliance(caseId)],
      ["geoMap", () => loadGeoMap(caseId)],
      ["swimlane", () => loadSwimlane(caseId)],
      ["iocSources", () => loadIocSources(caseId)],
      ["iocProvenance", () => loadIocProvenance(caseId)],
      ["iocRisk", () => loadIocRisk(caseId)],
      ["iocAttribution", () => loadIocAttribution(caseId)], // #2543 analyst IOC labels
      ["trustedActivity", () => loadTrustedActivity(caseId)], // #2561 trusted-source rows
      ["iocProvenanceChains", () => loadIocProvenanceChains(caseId)],
      ["relatedCases", () => loadRelatedCases(caseId)], // #679 cross-case IOC pivot
      ["activityLog", () => loadActivityLog(caseId)],
      ["containmentCheck", () => loadContainmentCheck(caseId)], // #1925 per-finding containment check (Jev)
      ["notebook", () => loadNotebook(caseId)],
      ["nbAiToggle", () => loadNbAiToggle(caseId)],
      ["hypotheses", () => loadHypotheses(caseId)],
      ["savedTimeframes", () => loadSavedTimeframes(caseId)],
      ["superTimeline", () => loadSuperTimeline(caseId)],
      ["sigmaCoverage", () => loadSigmaCoverage(caseId)], ["indicatorCheck", () => loadIndicatorCheck(caseId)], // #2217 #4385 Hunt Workbench cards
      ["savedStarredReport", () => loadSavedStarredReport(caseId)],
      ["playbook", () => loadPlaybook(caseId)],
      ["synthMeta", () => loadSynthMeta(caseId)],
      ["secondLook", () => loadSecondLookPreview(caseId)], // #1554 measure what a second look would promote; spends nothing
      ["secondOpinion", () => loadSecondOpinion(caseId)],
      ["importMeta", () => loadImportMeta(caseId)],
      ["dropStatus", () => loadDropStatus(caseId)],
      ["mcpRun", () => loadMcpRun()], // #296 MCP Analysis — servers + this case's evidence paths
      ["undoStack", () => loadUndoStack(caseId)],
      ["customerExposure", () => loadCustomerExposure(caseId)],
      ["veloTriage", () => loadVeloTriage(caseId)],
      ["huntProfile", () => loadHuntProfile(caseId)], // #157 what's been hunted, what hit/missed
    ];
    if (panelApi) {
      panelApi.hidePanelStrip();
      // Generation-guarded like the state load (#174): switching cases mid-load must not let the
      // abandoned case's panels keep painting the strip for the case now on screen.
      //
      // The signal and the concurrency cap are what make a big case's load survivable. They carry
      // the SAME generation as the state/lifecycle load, so dismissing the overlay or picking
      // another case now cancels these ~60 requests too — previously only state and lifecycle were
      // abortable, and the panels went on holding the connection pool for a case the analyst had
      // already walked away from. The cap then keeps two of the browser's six HTTP/1.1 lanes free
      // for whatever the analyst does next, so "+ New case" (which fetches /cases to suggest an id)
      // and connecting to a different case answer immediately instead of queueing behind the
      // fan-out. See runPanelLoaders for the measurements.
      panelApi.runPanelLoaders(
        (window.DfirPanelDefer || { eagerOnly: (l) => l }).eagerOnly(CASE_PANEL_LOADERS), // #2854
        (tally) => {
          if (panelGen === _panelLoadGen) panelApi.paintPanelStrip(tally);
        },
        // The page-wide pool (#1713), shared with the catch-up and the debounced panel reloads;
        // `concurrency` is the fallback for a cached case-load-progress.js without one.
        {
          signal: loadSignal,
          lanes: panelApi.panelLanes,
          concurrency: PANEL_LOAD_CONCURRENCY,
        },
      );
    } else {
      for (const [, run] of CASE_PANEL_LOADERS) {
        try {
          run();
        } catch {}
      }
    }
    const lifecycleLoadPromise = loadCaseLifecycle(caseId, loadSignal);
    lifecycleLoadPromise.then(() => stage("lifecycle"), () => stage("lifecycle"));
    Promise.allSettled([stateLoadPromise, lifecycleLoadPromise]).then(() => {
      if (!loadSignal.aborted) hideCaseLoadingOverlay(); // #3654: a superseded load leaves the newer overlay
    });
    resetVeloHuntSuggest(); // clear AI-suggested fleet hunts; analyst regenerates per case on demand
    resetPlaybookHuntSuggest(); // clear AI-suggested playbook hunts (#70) too
    resetGapHypotheses(); // clear AI gap hypotheses (#96); analyst regenerates per case on demand
    resetMemNextSteps(); // clear AI memory next-steps (#101); analyst regenerates per case on demand
    resetDeepPass(); // #204 — measurements and the last deep-pass result are per case

    // The live socket, its reconnect and its catch-up live in js/dashboard-live-socket.js (#1675).
    if (typeof openCaseSocket === "function")
      openCaseSocket(caseId, (msg, ctx) =>
        handleCaseMessage(caseId, msg, ctx),
      );
    else
      document.getElementById("status").textContent =
        "live updates unavailable (js/dashboard-live-socket.js did not load)";
  }

  // Every push the case socket delivers. Named so a reconnected socket reuses it (#1675).
  //
  // `ctx` is set only on a reconnect catch-up (#1709), which sends ~25 messages in one go. Several
  // of them reload the same panel, so `once` runs each shared loader a single time per catch-up.
  // A real push has no ctx and always reloads — each one is a real change.
  function handleCaseMessage(caseId, msg, ctx) {
    const once = (key, run) => {
      if (ctx && ctx.ran) {
        if (ctx.ran.has(key)) return;
        ctx.ran.add(key);
      }
      run();
    };
    const cockpit = () => once("cockpit", () => loadCockpit(caseId));
    if (msg.type === "state") {
      if (typeof outOfScopeLiveChange === "function") outOfScopeLiveChange(caseId); typeof render === "function" && render(msg.state); // #3344 drop stale out-of-scope spellings first
      cockpit();
      once("assetGraph", () => scheduleAssetGraphReload());
      scheduleEvidenceGraphReload();
      schedulePhasesReload();
      scheduleTimelineGapsReload();
      scheduleEvidenceGapsReload();
      scheduleCloudCoverageReload(); scheduleSigninLeadsReload();
      scheduleBeaconsReload();
      scheduleAnomaliesReload();
      scheduleSessionsReload();
      scheduleAdversaryHintsReload();
      schedulePlaybookMatchReload();
      scheduleHostRankingReload();
      scheduleD3fendReload();
      scheduleAttackMitigationsReload();
      scheduleComplianceReload();
      scheduleGeoMapReload();
      scheduleSwimlaneReload();
      scheduleIocSourcesReload();
      scheduleIocProvenanceReload();
      scheduleIocRiskReload();
      scheduleIocProvenanceChainReload();
      loadSynthMeta(caseId);
      loadPlaybook(caseId);
      if (typeof loadMainSource === "function") loadMainSource(); // #2594 the playbook button follows new evidence
      loadHypotheses(caseId);
      once("superTimeline", () => loadSuperTimeline(caseId));
      if (typeof loadWatson === "function") loadWatson(caseId, true); // Watson chat for a newly opened case
      scheduleSecondOpinionReload(caseId); // #1590 — refresh the "no longer applies" list
      if (typeof scheduleSecondLookReload === "function") scheduleSecondLookReload(caseId); // #2622 re-measure the Second Look card
    } else if (msg.type === "second_opinion_changed")
      loadSecondOpinion(caseId);
    else if (msg.type === "watson_changed") { loadWatson(caseId); if (typeof reloadReportMetaIfClean === "function") reloadReportMetaIfClean(caseId); }
    else if (msg.type === "ai_status") applyAiStatus(msg);
    else if (msg.type === "job_changed") scheduleJobUiRefresh(caseId, msg.jobs, msg.snapshotAt);
    else if (msg.type === "capture_ingest") {
      // A capture arrived somewhere. If it's for OUR case, all good (clear any warning);
      // otherwise the extension is feeding a different case than we're viewing — warn.
      if (msg.caseId && msg.caseId !== caseId)
        showCaseMismatch(msg.caseId, caseId, "Screenshots");
      else hideCaseMismatch();
    } else if (msg.type === "import_ingest") {
      // Same trap for pushed artifacts (extension "Push to DFIR-Companion" → /import): warn when
      // they're landing in a case other than the one we're viewing.
      if (msg.caseId && msg.caseId !== caseId)
        showCaseMismatch(msg.caseId, caseId, "Artifacts");
      else hideCaseMismatch();
    } else if (msg.type === "comments_changed") loadComments(caseId);
    else if (msg.type === "activity_changed") {
      loadActivityLog(caseId);
      cockpit();
    } else if (msg.type === "tags_changed") {
      loadTags(caseId);
      if (typeof loadTrustedActivity === "function") loadTrustedActivity(caseId); // #2561
    }
    else if (msg.type === "pins_changed") {
      loadPins(caseId);
      cockpit();
    } else if (msg.type === "finding_workflow_changed") {
      loadFindingWorkflow(caseId);
      cockpit();
    } else if (msg.type === "finding_outcome_changed") {
      loadFindingOutcome(caseId);
    } else if (msg.type === "notebook_changed") {
      loadNotebook(caseId);
      loadNbAiToggle(caseId);
    } else if (msg.type === "hypotheses_changed") {
      loadHypotheses(caseId);
      cockpit();
    } else if (msg.type === "dwell_window_changed")
      loadSavedTimeframes(caseId);
    else if (msg.type === "super_timeline_changed") {
      once("superTimeline", () => loadSuperTimeline(caseId));
      scheduleLoginGraphReload(caseId); if (typeof outOfScopeLiveChange === "function") outOfScopeLiveChange(caseId); // #3344
      // #2217: an import's new origin shows on the Sigma coverage card without a reload.
      if (typeof loadSigmaCoverage === "function") loadSigmaCoverage(caseId);
    } else if (msg.type === "playbook_changed") {
      loadPlaybook(caseId);
      // #3212: a tracked collection lead shows its task's status; a delete makes it trackable again.
      if (typeof refreshSecondLookLeads === "function") refreshSecondLookLeads(caseId);
    } else if (msg.type === "asset_overrides_changed") {
      once("assetGraph", () => loadAssetGraph(caseId));
      loadAssetOverrides(caseId); if (typeof outOfScopeLiveChange === "function") outOfScopeLiveChange(caseId); // #3344 a merge moves spellings
    } else if (msg.type === "import_meta_changed") {
      loadImportMeta(caseId); scheduleSigninLeadsReload(); // #4386 an import with no new row pushes no state
      cockpit();
    } else if (msg.type === "drop_status_changed") loadDropStatus(caseId);
    else if (msg.type === "host_duplicates_changed") { loadHostDuplicates(caseId); refreshAiState(caseId); } // import-time pairs; AI off never sends "on hold"
    else if (msg.type === "import_undo_changed") loadUndoStack(caseId);
    else if (msg.type === "velo_hunt_changed") {
      loadVeloHuntJobs(caseId);
      loadHuntProfile(caseId);
    } else if (msg.type === "velo_monitor_changed") loadVeloMonitors(caseId);
    else if (msg.type === "push_token_changed") loadPushToken(caseId);
    else if (msg.type === "importers_changed") {
      if (document.getElementById("stab-importers")) loadImporters();
    } else if (msg.type === "false_positive_changed") {
      loadFalsePositives(caseId); if (typeof outOfScopeLiveChange === "function") outOfScopeLiveChange(caseId); // #3344 a mark changes eligibility (#3342)
      if (typeof loadHandoff === "function") loadHandoff(caseId); // #3233 its dismissal list
    }
    else if (msg.type === "learned_patterns_changed")
      loadLearnedPatterns(caseId);
    else if (msg.type === "source_trust_changed") loadSourceTrust(caseId);
    else if (msg.type === "clock_skew_changed") loadClockSkew(caseId);
    else if (msg.type === "confidence_control_changed")
      loadConfidenceControl(caseId);
    else if (msg.type === "report_template_changed")
      loadCaseTemplatePicker(caseId);
    // Two server pushes need no branch (#1691). ioc_merge_changed: a merge (POST) also pushes the
    // case state, which redraws the IOC panels; an unmerge (DELETE) edits only the alias map, which
    // no panel shows. forensic_gate_changed: no panel shows the per-case gate, and changing it
    // re-grades nothing already imported. Add a branch here if a panel ever shows either.
    else if (msg.type === "case_lifecycle_changed") loadLifecycleChange(caseId);
    // The read and the push share one version, so a push beats an older read (#2915).
    else if (msg.type === "scope_changed") receiveScopePush(caseId, msg);
  }

  // Case templates and incident types moved to js/dashboard-case-templates.js (#415 tier 3).
  // It owns the two caches; js/dashboard-save-template.js calls its invalidateTemplateCache()

  // What the dashboard does with a case id at page load. It lives here rather than in the page's
  // inline script because it is the same decision connect() implements — and the page's inline
  // block is under a size freeze (#384) that new code is meant to stay out of.
  //
  // ?caseId= is an EXPLICIT navigation: a deep link, a bookmark, or the refresh of a session
  // already in a case (proceedConnect replaceState's it there). It opens, as it always did.
  //
  // The REMEMBERED case does not. Landing on a bare /dashboard used to auto-connect to whatever
  // was open last, which on a large case meant arriving into a blocking overlay and a
  // multi-second load nobody asked for — the wrong default, because opening the dashboard is
  // just as often the moment an analyst wants a DIFFERENT case or a new one. It pre-fills the
  // picker instead, so reopening it stays one click and the choice stays theirs.
  function restoreCaseFromUrl() {
    const fromUrl = (
      new URLSearchParams(location.search).get("caseId") || ""
    ).trim();
    const remembered = (localStorage.getItem("dfir.caseId") || "").trim();
    const el = document.getElementById("caseId");
    if (!el) return;
    // A pick, not a load (#2399): a remembered case is only pre-selected, so #caseId names a case
    // only once one is actually loading.
    const choose = (id) => {
      if (typeof setCasePick === "function") setCasePick(id);
      else el.value = id;
    };
    if (fromUrl) {
      choose(fromUrl);
      connect();
      // Same task as the connect, so before the next paint: reserve the cockpit's space now, not
      // when its fetch starts, or the panels below it paint in place and then jump (#1791).
      if (typeof cockpitShowLoading === "function") cockpitShowLoading();
      if (typeof initSectionReserve === "function") initSectionReserve(fromUrl); // and every section's (#3917)
    } else if (remembered) {
      choose(remembered);
    }
    // The visible box shows the case's NAME; #caseId only holds the id (#1523).
    if (typeof syncCasePicker === "function") syncCasePicker();
  }

  // The loading overlay's Cancel button, the cross-case warning's two buttons and the pagehide
  // handler that forgets an unremembered unlock. All four bind to markup, so they are load-time
  // work.
  function initCaseConnect() {
    // The server-set modules wire here, beside the case-load path that drives them (guarded: a
    // missing module costs its own controls, never this wiring).
    if (typeof initServerSets === "function") initServerSets();
    if (typeof initCloudAccounts === "function") initCloudAccounts();
    if (typeof initCloudCollect === "function") initCloudCollect();
    if (typeof initAiAgentPanel === "function") initAiAgentPanel(); // #2690
    if (typeof initCaseServers === "function") initCaseServers();
    // Guarded like every other markup binding here: an older cached dashboard.html without the
    // button must not throw and take the rest of this wiring — the mismatch banner and the
    // unlock-forgetting pagehide handler — down with it.
    const cancelBtn = document.getElementById("caseLoadingCancel");
    if (cancelBtn) cancelBtn.onclick = dismissCaseLoading;
    document.getElementById("caseMismatchSwitch").onclick = () => {
      if (!foreignCaptureCase) return;
      if (typeof setCasePick === "function") setCasePick(foreignCaptureCase);
      else {
        document.getElementById("caseId").value = foreignCaptureCase;
        if (typeof syncCasePicker === "function") syncCasePicker();
      }
      mismatchDismissed = "";
      hideCaseMismatch();
      connect();
    };
    document.getElementById("caseMismatchDismiss").onclick = () => {
      mismatchDismissed = foreignCaptureCase || ""; // suppress this case until a different one appears
      hideCaseMismatch();
    };
    // Leaving a case forgets an unremembered unlock (js/dashboard-case-unlock.js, #2442); this covers
    // refresh / navigating away / closing the tab — a keepalive fetch survives page teardown like
    // sendBeacon does, but goes through the dashboard's fetch wrapper, so in team mode it carries
    // the X-DFIR-CSRF header. sendBeacon cannot, and the server refused it with 403 (#2416).
    window.addEventListener("pagehide", () => {
      if (activeUnlockedCaseId && !activeUnlockRemembered) {
        fetch(`/cases/${activeUnlockedCaseId}/lock`, {
          method: "POST",
          keepalive: true,
        }).catch(() => {});
      }
    });
  }

  window.initCaseConnect = initCaseConnect;
  window.restoreCaseFromUrl = restoreCaseFromUrl;
  window.connect = connect;
  window.proceedConnect = proceedConnect;
})();
