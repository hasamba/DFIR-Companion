// "Loading in background" header chip (#3626).
//
// The case-load overlay closes once the timeline and the lifecycle status are in; the ~60 other
// panels keep loading behind it, and on a large case the server admits their whole-case reads a few
// at a time, so some arrive minutes later. Nothing said so, and a dashboard that is still filling in
// read as a frozen one. This chip says it: "Loading in background — 6 panels waiting", with the
// waiting panels listed on hover, and it goes away once every panel has answered.
//
// FED BY THE CASE-OPEN FAN-OUT ONLY. js/case-load-progress.js hands every progress tally of that run
// here (the same calls that paint the thin strip at the bottom of the page), and the tally carries
// its loaders' names. The debounced panel reloads a live update arms are left out on purpose: about
// twenty fire together on every state push and settle in a second, which would only make it flicker.
// Panels deferred until they are scrolled into view are not in the run, so they never count.
//
// SHOWN ONLY WHEN IT IS SLOW. The chip appears SHOW_DELAY_MS after the fan-out starts, and only if
// panels are still waiting then, so a small case never flashes it.
//
// "SHORT OF MEMORY". While the chip is up it asks the server, every PROBE_EVERY_MS, whether its case
// reads are waiting for memory (composition/heavyReadGate.ts). The ask is a HEAD of the case's lock
// status: light, never gated, and made from a timer rather than a panel loader, so it takes none of
// the four lanes the waiting panels hold. At most one is in flight, each is abandoned after
// PROBE_TIMEOUT_MS, and an answer for a load the analyst has left is dropped.
//
// BACK-OFF (#3656). While a large case opens the server can stop answering for seconds at a time
// (#3660), and a probe sent every 5 s that runs out its 4 s holds one of the browser's six
// connections most of the time the chip is up. So after a probe runs out of time the next waits
// longer — PROBE_BACKOFF_MS: 5 s, then 10 s, then 20 s at most — and any answer, even an error
// status, puts it back to 5 s. A fetch that fails at once held no connection and changes nothing.
// Hiding the chip (load done, cancelled, or another case opened) clears the back-off with the timer.
(function () {
  const SHOW_DELAY_MS = 2000;
  const PROBE_EVERY_MS = 5000;
  const PROBE_BACKOFF_MS = [PROBE_EVERY_MS, 10000, 20000];
  const PROBE_TIMEOUT_MS = 4000;
  const MAX_LISTED = 12;
  const CHIP_ID = "bgLoadChip";
  const MEMORY_HEADER = "X-DFIR-Read-Memory-Wait";

  // Loader keys an analyst would not recognise as a panel name. Everything else is split from
  // camelCase ("hostRanking" -> "Host ranking").
  const PANEL_LABELS = {
    count: "Screenshot count",
    captureCount: "Screenshot count",
    aiToggle: "AI switch",
    aiState: "AI status",
    aiAgent: "AI agent forensics",
    nbAiToggle: "Notebook AI switch",
    anonToggle: "Anonymization switch",
    enrichToggle: "Enrichment switch",
    jevReview: "Jev review",
    mcpRun: "MCP analysis",
    d3fend: "D3FEND countermeasures",
    tlsGraph: "TLS graph",
    geoMap: "Geographic map",
    swimlane: "Host swimlanes",
    beacons: "Beacon candidates",
    iocSources: "IOC sources",
    iocProvenance: "IOC provenance",
    iocProvenanceChains: "IOC provenance chains",
    iocRisk: "IOC risk",
    iocAttribution: "IOC labels",
    veloTriage: "Velociraptor triage",
    secondLook: "Second look",
    corrProfile: "Correlation profile",
    synthMeta: "Synthesis details",
    importMeta: "Import details",
    cockpit: "Investigation cockpit",
  };

  function panelLabel(key) {
    const k = String(key || "");
    if (Object.prototype.hasOwnProperty.call(PANEL_LABELS, k)) return PANEL_LABELS[k];
    const words = k.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase();
    return words.charAt(0).toUpperCase() + words.slice(1);
  }

  /** The tally's loaders that have not answered yet, in their run order, each named once. */
  function waitingPanels(tally) {
    if (!tally || !Array.isArray(tally.names)) return [];
    const settled = tally.settled && typeof tally.settled.has === "function" ? tally.settled : new Set();
    return [...new Set(tally.names)].filter((n) => !settled.has(n));
  }

  function chipLabel(memory) {
    return memory
      ? "Server short of memory, panels load one at a time —"
      : "Loading in background —";
  }

  function chipCount(n) {
    return `${n} ${n === 1 ? "panel" : "panels"} waiting`;
  }

  function chipTip(names, memory) {
    const lead = memory
      ? "The server is short of memory, so panels load one at a time and the dashboard can be slow."
      : "Panels are still loading in the background, so the dashboard can be slow.";
    if (names.length === 0) return lead;
    const listed = names.slice(0, MAX_LISTED).map(panelLabel);
    const more = names.length - listed.length;
    return `${lead}\nStill waiting: ${listed.join(", ")}${more > 0 ? `, and ${more} more` : ""}.`;
  }

  let tally = null; // the fan-out on screen
  let gen = 0; // bumped on every new fan-out and every hide, so a late probe answer is dropped
  let shown = false;
  let memoryWait = false;
  let showTimer = null;
  let probeTimer = null;
  let probeAbort = null;
  let backoffStep = 0; // index into PROBE_BACKOFF_MS: how many probes in a row ran out of time
  let probeDueAt = 0; // when the waiting probe is due, so a tab switch cannot skip a back-off wait

  function chip() {
    return typeof document !== "undefined" ? document.getElementById(CHIP_ID) : null;
  }

  // Screen readers hear the chip when it appears and when the memory wording changes, not on every
  // count change: a live region that spoke each of ~60 answers would drown everything else.
  let announced = null;
  function announce(text) {
    const live = typeof document !== "undefined" ? document.getElementById("bgLoadChipLive") : null;
    if (!live || announced === text) return;
    announced = text;
    live.textContent = text;
  }

  function paintChip() {
    const el = chip();
    if (!el || !tally) return;
    announce(memoryWait ? chipTip([], true) : chipTip([], false));
    const names = waitingPanels(tally);
    const label = el.querySelector(".bgl-label");
    const count = el.querySelector(".bgl-count");
    // Text changes are what the toolbar's fit observer watches, so it re-fits as the chip appears.
    if (label) label.textContent = chipLabel(memoryWait) + " ";
    if (count) count.textContent = chipCount(names.length);
    el.title = chipTip(names, memoryWait);
    el.setAttribute("aria-label", chipLabel(memoryWait) + " " + chipCount(names.length));
    el.classList.toggle("bgl-memory", memoryWait);
    el.hidden = false;
  }

  function stopProbe() {
    if (probeTimer !== null) clearTimeout(probeTimer);
    probeTimer = null;
    if (probeAbort) probeAbort.abort();
    probeAbort = null;
  }

  function caseOnScreen() {
    const el = typeof document !== "undefined" ? document.getElementById("caseId") : null;
    return el && typeof el.value === "string" ? el.value.trim() : "";
  }

  /** Wait `ms`, then probe. `dueAt` overrides when the probe counts as due (a hidden tab's re-check). */
  function scheduleProbe(ms, dueAt) {
    if (probeTimer !== null) clearTimeout(probeTimer);
    probeDueAt = dueAt === undefined ? Date.now() + ms : dueAt;
    probeTimer = setTimeout(probe, ms);
  }

  function probeDelay() {
    return PROBE_BACKOFF_MS[backoffStep];
  }

  function probe() {
    probeTimer = null;
    if (!shown || probeAbort) return;
    const caseId = caseOnScreen();
    // Nothing to ask yet: look again in 5 s without sending anything. The due time stays where it
    // was, so coming back to the tab probes at once if the back-off wait is already over.
    if (!caseId || (typeof document !== "undefined" && document.hidden))
      return scheduleProbe(PROBE_EVERY_MS, probeDueAt);
    const mine = gen;
    const ctrl = typeof AbortController === "function" ? new AbortController() : null;
    const token = ctrl || { abort() {} };
    probeAbort = token;
    let timedOut = false;
    const timeout = setTimeout(() => {
      timedOut = true;
      token.abort();
    }, PROBE_TIMEOUT_MS);
    // `outcome` is "answer" (any HTTP response), or "failed" — ran out of time, or the fetch itself
    // failed at once.
    const done = (wait, outcome) => {
      clearTimeout(timeout);
      if (probeAbort !== token) return; // hide() abandoned it; a newer probe may own the slot now
      probeAbort = null;
      if (mine !== gen || !shown) return; // the load it was for is gone
      if (outcome === "answer") backoffStep = 0;
      else if (timedOut) backoffStep = Math.min(backoffStep + 1, PROBE_BACKOFF_MS.length - 1);
      if (wait !== memoryWait) {
        memoryWait = wait;
        paintChip();
      }
      scheduleProbe(probeDelay());
    };
    Promise.resolve()
      .then(() =>
        fetch(`/cases/${encodeURIComponent(caseId)}/lock-status`, {
          method: "HEAD",
          cache: "no-store",
          signal: ctrl ? ctrl.signal : undefined,
        }),
      )
      .then(
        (r) => done(!!r && !!r.headers && r.headers.get(MEMORY_HEADER) === "1", "answer"),
        () => done(false, "failed"), // no answer: say nothing about memory rather than something stale
      );
  }

  function reveal() {
    showTimer = null;
    if (!tally || waitingPanels(tally).length === 0) return;
    shown = true;
    paintChip();
    scheduleProbe(0);
  }

  function hide() {
    gen++;
    tally = null;
    shown = false;
    memoryWait = false;
    if (showTimer !== null) clearTimeout(showTimer);
    showTimer = null;
    stopProbe();
    backoffStep = 0;
    probeDueAt = 0;
    announced = null;
    const live = typeof document !== "undefined" ? document.getElementById("bgLoadChipLive") : null;
    if (live) live.textContent = "";
    const el = chip();
    if (!el || el.hidden) return;
    el.hidden = true;
    el.classList.remove("bgl-memory");
    const count = el.querySelector(".bgl-count");
    if (count) count.textContent = ""; // the toolbar re-fits on the text change, not on `hidden`
  }

  /** A progress tally of the case-open fan-out: the first one starts the show timer. */
  function paint(next) {
    if (!next || !Array.isArray(next.names)) return;
    if (next !== tally) {
      hide();
      tally = next;
      showTimer = setTimeout(reveal, SHOW_DELAY_MS);
    }
    if (waitingPanels(tally).length === 0) return hide();
    if (shown) paintChip();
  }

  if (typeof document !== "undefined" && typeof document.addEventListener === "function")
    document.addEventListener("visibilitychange", () => {
      // Back on the tab: probe now if one is due, but never cut short a back-off wait (#3656).
      if (shown && !document.hidden && !probeAbort) {
        // Clamped to the current back-off delay, so a wall clock set back cannot stretch the wait.
        const left = Math.min(probeDelay(), Math.max(0, probeDueAt - Date.now()));
        scheduleProbe(left, Date.now() + left);
      }
    });

  window.DfirBackgroundLoad = { paint, hide, panelLabel, waitingPanels, chipLabel, chipCount, chipTip };
})();
