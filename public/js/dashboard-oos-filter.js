// "Hide out-of-scope" on the forensic timeline (#3344). An analyst who marks a host out of scope in
// Host Scope & Clearance can hide that host's events from the timeline VIEW. Nothing is deleted, and
// synthesis, reports, exports and the super-timeline are untouched — this only filters what the
// timeline shows.
//
// The server decides which event hosts match (GET/POST /cases/:id/host-scope → outOfScopeSpellings):
// it resolves fleet short-name↔FQDN links and analyst merges through the same alias index as the
// ledger, which the browser cannot reproduce. A stale or finding-linked out-of-scope host is never in
// that list, so its rows stay visible; outOfScopeShownForReview says how many such hosts there are.
//
// Data arrives two ways. js/dashboard-host-scope.js pushes every accepted ledger load and decision
// (setOutOfScopeHosts), or says its load was deferred because the panel is hidden (#2854,
// outOfScopeDeferred) — then this file fetches the ledger itself, but only when the toggle is on.
// Unknown, failed or another case's data never hides a row. The toggle is remembered per case.
// A live evidence change (js/dashboard-case-connect.js) drops the spellings at once and, while the
// toggle is on, refreshes them once the burst of pushes is over (outOfScopeLiveChange).
(function () {
  const STORE_KEY = "dfir.oosHidden.";
  let owner = null; // the case the held data belongs to
  let status = "none"; // "none" | "deferred" | "loading" | "loaded" | "stale" | "failed"
  let spellings = new Set();
  let hiddenHosts = 0; // hosts whose events the toggle hides
  let shownForReview = 0; // out-of-scope hosts kept visible (stale decision or finding-linked)
  let gen = 0; // generation token: the newest push or own fetch wins
  let hide = false;
  let hideCase = null; // the case `hide` was read for
  let refreshTimer = null; // the one coalesced refresh after live evidence changes
  let marksCase = null; // the case whose Attack Path asked for marks (#3436)
  let apRowsHidden = null; // the Attack Path "Hide out-of-scope hosts" choice; null until read
  const LIVE_REFRESH_MS = 1500;

  function activeCase() {
    return typeof activeCaseId !== "undefined" ? activeCaseId : null;
  }
  // Same rule as the server's canonicalHostName: trim, lower-case, drop trailing FQDN dots.
  function canonical(raw) {
    return String(raw == null ? "" : raw)
      .trim()
      .toLowerCase()
      .replace(/\.+$/, "");
  }
  function remembered(caseId) {
    try {
      return localStorage.getItem(STORE_KEY + caseId) === "1";
    } catch {
      return false;
    }
  }
  function remember(caseId, on) {
    try {
      localStorage.setItem(STORE_KEY + caseId, on ? "1" : "0");
    } catch {
      // Private mode or a full quota: the toggle still works for this page load.
    }
  }
  // The toggle belongs to a case: switching cases reads that case's remembered choice.
  function syncCase() {
    const c = activeCase();
    if (hideCase !== c) {
      hideCase = c;
      hide = c ? remembered(c) : false;
    }
  }
  function loadedForActive() {
    return status === "loaded" && owner !== null && owner === activeCase();
  }

  // The analyst's choice for the active case — the timeline's filter identity reads this.
  function hideChosen() {
    syncCase();
    return hide;
  }
  // Whether the filter step runs: chosen AND the data for this case is known.
  function rowsHidden() {
    return hideChosen() && loadedForActive();
  }
  function isOutOfScopeAsset(asset) {
    if (!rowsHidden()) return false;
    const name = canonical(asset);
    return !!name && spellings.has(name);
  }
  // Marked out of scope, whatever the timeline toggle says (#3436). Same spellings as the filter, so a
  // stale or finding-linked out-of-scope host is never marked; unknown or another case's data marks nothing.
  function isOutOfScopeHostKnown(name) {
    if (!loadedForActive()) return false;
    const n = canonical(name);
    return !!n && spellings.has(n);
  }
  // A ledger read is wanted for marks only (#3436): wanted by the active case's Attack Path, with no
  // answer for this case yet. Loading, loaded, stale (the live-change timer refreshes) and failed
  // (no retry loop from a repaint) never start another.
  function marksNeedFetch() {
    const c = activeCase();
    if (!c || marksCase !== c) return false;
    return owner !== c || status === "none" || status === "deferred";
  }
  function countIn(list) {
    let n = 0;
    for (const e of list || []) if (e && isOutOfScopeAsset(e.asset)) n++;
    return n;
  }

  function buttonState() {
    const on = hideChosen();
    const c = activeCase();
    const mine = owner !== null && owner === c;
    if (mine && status === "failed") {
      return on
        ? {
            show: true,
            text: "Out-of-scope filter unavailable",
            title:
              "The host-scope ledger could not be loaded, so no out-of-scope host is hidden. Turn the toggle off, or reload the case to try again.",
          }
        : { show: false };
    }
    // After a live change the spellings are dropped, but with the toggle off nothing is hidden and
    // the last count still reads right until the next load.
    const counted = status === "loaded" || (status === "stale" && !on);
    if (!mine || !counted) {
      // Deferred (the Scope panel is hidden) or still loading: no count yet.
      const known = mine && (status === "deferred" || status === "loading" || status === "stale");
      return {
        show: on || known,
        text: on ? "Out-of-scope hidden" : "Hide out-of-scope",
        title: "Hide the events of hosts marked out of scope in Host Scope & Clearance. Nothing is deleted.",
      };
    }
    let title =
      "Hide the events of hosts marked out of scope in Host Scope & Clearance. Nothing is deleted; synthesis, reports and the super-timeline still include them.";
    if (shownForReview > 0) {
      title += ` ${shownForReview} out-of-scope host${shownForReview === 1 ? " stays shown because it needs review" : "s stay shown because they need review"} (the decision is stale, or a finding links to the host).`;
    }
    return {
      show: on || hiddenHosts > 0 || shownForReview > 0,
      text: on ? `Out-of-scope hidden (${hiddenHosts})` : `Hide out-of-scope (${hiddenHosts})`,
      title,
    };
  }
  function paintButton() {
    if (typeof document === "undefined") return;
    const b = document.getElementById("evOosFilterBtn");
    if (!b) return;
    const s = buttonState();
    const on = hideChosen();
    b.hidden = !s.show;
    if (s.text) b.textContent = s.text;
    if (s.title) b.title = s.title;
    if (b.classList) b.classList.toggle("active", on);
    if (b.setAttribute) b.setAttribute("aria-pressed", on ? "true" : "false");
  }
  function repaint() {
    paintButton();
    if (typeof renderTimelineEvents === "function" && typeof DfirState !== "undefined")
      renderTimelineEvents(DfirState.lastFt() || []);
  }

  // ── Attack Path marks (#3436) ──────────────────────────────────────────────────────────────────
  // The Attack Path (js/dashboard-attack-path.js, a pure renderer) draws host names as .ap-host
  // spans: the hop line, a move step's "→ host" target and each Hosts-view row header. They are
  // marked here, after each render and after each ledger change, so the renderer stays stateless.
  // Marking never hides a step: only the Hosts-view rows can be hidden, by the panel's own button.
  const AP_OOS_TITLE =
    "Marked out of scope in Host Scope & Clearance. Shown because the attack path names this host.";
  function readApRowsHidden() {
    if (apRowsHidden === null) {
      try {
        apRowsHidden = localStorage.getItem("dfir.attackPathOosHidden") === "1";
      } catch {
        apRowsHidden = false;
      }
    }
    return apRowsHidden;
  }
  function apHostName(el) {
    return String(el.textContent || "")
      .replace(/^\s*→\s*/, "")
      .trim();
  }
  function paintAttackPathOos() {
    if (typeof document === "undefined" || typeof document.getElementById !== "function") return;
    const root = document.getElementById("attackerPath");
    const box = root && typeof root.querySelector === "function" ? root.querySelector(".ap") : null;
    if (!box) return;
    marksCase = activeCase();
    let rows = 0;
    for (const el of box.querySelectorAll(".ap-host")) {
      const marked = isOutOfScopeHostKnown(apHostName(el));
      el.classList.toggle("ap-oos", marked);
      if (marked) el.setAttribute("title", AP_OOS_TITLE);
      else el.removeAttribute("title");
      const row = typeof el.closest === "function" ? el.closest(".ap-lanes tr") : null;
      if (row) {
        row.classList.toggle("ap-oos", marked);
        if (marked) rows++;
      }
    }
    const hideRows = rows > 0 && readApRowsHidden();
    box.dataset.apOosHidden = hideRows ? "1" : "";
    const b = box.querySelector(".ap-oos-btn"); // drawn hidden by js/dashboard-attack-path.js
    if (b) {
      b.hidden = rows === 0;
      b.setAttribute("aria-pressed", hideRows ? "true" : "false");
      if (b.classList) b.classList.toggle("active", hideRows);
    }
    if (marksNeedFetch()) readMarks(marksCase);
  }
  // The Now panel's "Story so far" (#3447): each stage card's host and each host in the span strip
  // (class "now-host", drawn by js/dashboard-cockpit-story.js). Label only, like the Attack Path.
  const NOW_OOS_TITLE =
    "Marked out of scope in Host Scope & Clearance. Shown because the story's evidence names this host.";
  function paintNowStoryOos() {
    if (typeof document === "undefined" || typeof document.getElementById !== "function") return;
    const body = document.getElementById("cockpitBody");
    const hosts = body && typeof body.querySelectorAll === "function" ? [...body.querySelectorAll(".now-host")] : [];
    if (!hosts.length) return;
    marksCase = activeCase();
    for (const el of hosts) {
      const marked = isOutOfScopeHostKnown(String(el.textContent || "").trim());
      el.classList.toggle("now-oos", marked);
      if (marked) el.setAttribute("title", NOW_OOS_TITLE);
      else el.removeAttribute("title");
    }
    if (marksNeedFetch()) readMarks(marksCase);
  }
  function toggleAttackPathOosHidden() {
    apRowsHidden = !readApRowsHidden();
    try {
      localStorage.setItem("dfir.attackPathOosHidden", apRowsHidden ? "1" : "0");
    } catch {
      // Blocked storage: the choice still holds for this page load (kept in memory above).
    }
    paintAttackPathOos();
  }

  function apply(caseId, body) {
    owner = caseId;
    if (!body || typeof body !== "object") {
      status = "failed";
      spellings = new Set();
      hiddenHosts = 0;
      shownForReview = 0;
    } else {
      const list = Array.isArray(body.outOfScopeSpellings) ? body.outOfScopeSpellings : [];
      const review = Number(body.outOfScopeShownForReview) || 0;
      const outOfScope = (Array.isArray(body.hosts) ? body.hosts : []).filter(
        (h) => h && h.effectiveStatus === "out-of-scope",
      ).length;
      status = "loaded";
      spellings = new Set(list.map(canonical).filter(Boolean));
      shownForReview = review;
      hiddenHosts = Math.max(0, outOfScope - review);
    }
    if (caseId === activeCase()) {
      repaint();
      paintAttackPathOos();
      paintNowStoryOos();
    }
  }

  // From js/dashboard-host-scope.js: an accepted ledger (load or decision), or null on its failed
  // latest load. A panel push always wins over an older own fetch.
  function setOutOfScopeHosts(caseId, body) {
    if (!caseId) return;
    gen++;
    apply(caseId, body);
  }

  // #3620: the redraws that ask for the marks run as the case-load overlay closes, so the read goes
  // through the page's four-lane cap and the analyst's first click finds a free connection.
  function readMarks(caseId) {
    const api = typeof window !== "undefined" ? window.DfirCaseLoadProgress : null;
    if (api && typeof api.runPanelReload === "function") api.runPanelReload("oosHosts", caseId, () => fetchOwn(caseId));
    else void fetchOwn(caseId);
  }
  // A pooled read abandoned by a case switch or a reconnect never settles: drop its "loading" lock,
  // or the marks would wait on it forever. The next redraw asks again.
  if (typeof addEventListener === "function")
    addEventListener("dfir:panel-requests-abandoned", () => {
      if (status === "loading") status = "none";
    });

  function fetchOwn(caseId) {
    if (!caseId || typeof fetch !== "function") return Promise.resolve();
    const mine = ++gen;
    owner = caseId;
    status = "loading";
    paintButton();
    const current = () => mine === gen && caseId === activeCase();
    return fetch(`/cases/${encodeURIComponent(caseId)}/host-scope`)
      .then((r) => (r.ok ? r.json() : null))
      .then((body) => {
        if (current()) apply(caseId, body);
        else settledOffCase();
      })
      .catch((err) => {
        console.warn(`[DFIR] out-of-scope hosts failed to load: ${err && err.message}`);
        if (current()) apply(caseId, null);
        else settledOffCase();
      });
    // The analyst left the case before the answer came (#3436 review): drop the "loading" mark the
    // newest read left behind, so returning to the case asks again instead of waiting forever.
    function settledOffCase() {
      if (mine === gen && owner === caseId && status === "loading") status = "none";
    }
  }

  // The Scope panel is hidden, so it did not load the ledger (#2854). Fetch it here only when the
  // analyst has this case's toggle on; otherwise the button waits, without a count, for a click.
  function outOfScopeDeferred(caseId) {
    if (!caseId) return Promise.resolve();
    gen++;
    owner = caseId;
    status = "deferred";
    spellings = new Set();
    hiddenHosts = 0;
    shownForReview = 0;
    if (caseId !== activeCase()) return Promise.resolve();
    syncCase();
    if (hide) return fetchOwn(caseId);
    repaint();
    return Promise.resolve();
  }

  // Live evidence changed for the case (a state push, new super-timeline rows, a host merge): a
  // finding may now confirm a hidden host, its decision may be stale, its spellings may differ. The
  // spellings are dropped BEFORE the timeline re-renders, so nothing is hidden on old data, and an
  // in-flight own fetch is superseded. Only while the toggle is on, ONE refresh is scheduled — an
  // import's burst of pushes costs a single ledger read.
  function outOfScopeLiveChange(caseId) {
    if (!caseId || caseId !== activeCase() || owner !== caseId) return;
    gen++;
    spellings = new Set();
    if (status === "loaded" || status === "loading" || status === "failed") status = "stale";
    paintButton();
    paintAttackPathOos(); // its marks drop with the spellings, until the refresh below lands
    paintNowStoryOos();
    const wanted = () => hideChosen() || marksCase === caseId;
    if (!wanted() || typeof setTimeout !== "function") return;
    if (refreshTimer !== null && typeof clearTimeout === "function") clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      if (!(caseId === activeCase() && wanted() && !loadedForActive())) return;
      // #3620: through the page's four-lane cap, so the refresh does not take one of the two
      // connections kept free for the analyst's clicks. `gen` already drops a superseded answer.
      const api = typeof window !== "undefined" ? window.DfirCaseLoadProgress : null;
      if (api && typeof api.runPanelReload === "function") api.runPanelReload("oosLedger", caseId, () => fetchOwn(caseId));
      else void fetchOwn(caseId);
    }, LIVE_REFRESH_MS);
  }

  function toggleOutOfScopeHidden() {
    const c = activeCase();
    if (!c) return Promise.resolve();
    syncCase();
    hide = !hide;
    remember(c, hide);
    repaint();
    if (hide && !loadedForActive()) return fetchOwn(c);
    return Promise.resolve();
  }

  // After an accepted out-of-scope decision for the current case. Offered only when the toggle is
  // off and the decision really makes the host hideable (not stale, no finding links to it).
  function offerHideOutOfScope(caseId, host) {
    if (!caseId || caseId !== activeCase() || !loadedForActive()) return false;
    if (hideChosen() || !spellings.has(canonical(host))) return false;
    if (typeof confirm !== "function") return false;
    const yes = confirm(
      "Hide the events of out-of-scope hosts in the forensic timeline? This hides every host marked out of scope (not stale), " +
        `not only ${host}. Nothing is deleted; turn it off in the timeline heading.`,
    );
    if (!yes) return false;
    hide = true;
    remember(caseId, true);
    repaint();
    return true;
  }

  // The toggle dispatches through js/dashboard-data-act.js (oosToggleHidden).
  window.setOutOfScopeHosts = setOutOfScopeHosts;
  window.outOfScopeDeferred = outOfScopeDeferred;
  window.outOfScopeHideChosen = hideChosen;
  window.outOfScopeRowsHidden = rowsHidden;
  window.isOutOfScopeAsset = isOutOfScopeAsset;
  window.outOfScopeCountIn = countIn;
  window.toggleOutOfScopeHidden = toggleOutOfScopeHidden;
  window.offerHideOutOfScope = offerHideOutOfScope;
  window.outOfScopeLiveChange = outOfScopeLiveChange;
  window.isOutOfScopeHostKnown = isOutOfScopeHostKnown;
  window.paintAttackPathOos = paintAttackPathOos;
  window.paintNowStoryOos = paintNowStoryOos;
  window.toggleAttackPathOosHidden = toggleAttackPathOosHidden;
})();
