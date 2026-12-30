// Hidden sections load when they are shown (#2854).
//
// A case open used to fetch every panel, and every live `state` push re-derived ~20 of them, whether
// or not the analyst could see them. The default "Now" view lists two sections, so most of those
// whole-case reads (10-60 s each on a large case) were for panels nobody was looking at. Now a HEAVY
// panel whose section the active view profile or the section-visibility settings hide is skipped,
// remembered as pending, and loaded once when its section is shown again.
//
// "Shown" is the analyst's layout: the stored preference (isSectionVisible) or this page load's
// palette reveal (isSectionRevealed). It is NOT the data gate (data-gate-open): a data-gated panel's
// own loader is what opens its gate, so waiting for the gate would never load it.
//
// FAILS OPEN. If the section-visibility functions are missing or throw, every panel counts as
// shown and loads as before. A missing module may cost the saving, never a panel.
//
// Every reveal path ends in applySectionsVis() (view switch, Settings save, palette reveal, a
// panel's own self-reveal, every render), and that calls flushRevealed() below.
//
// THE PREVIOUS CASE'S CONTENT. A hidden panel keeps whatever it last drew. If that was another case,
// the section is masked (data-panel-stale, styled in dashboard-sections.css) until a load for THIS
// case has answered and painted. The reveal load is tracked request by request — every request its
// loader makes — and the mask comes off only once every panel of the section has succeeded for this
// case, so a panel built from two answers, or a section holding two panels that retry on separate
// timers (sec-d3fend), stays masked until all of them are in. A failed answer keeps the
// mask and says so instead of exposing the old case. The same holds for a panel that is VISIBLE
// when the case changes (#2894): the case-open fan-out masks it and tracks its load in place.
//
// THE FIRST LOAD. A shown panel's first load on the page is masked the same way ("Loading this
// case's data…"), at case open or first reveal, so a big case no longer leaves a bare "—" up for
// minutes. With nothing to hide, a failure lifts the mask and the panel's own error text shows.
// MASK_ONLY adds eager panels (never deferred) to the mask; a failure always unmasks them.
//
// A PANEL THAT SAYS ITS OWN FAILURE (#3642 review). The mask hides everything but the header, so a
// failure line kept over another case's content also hid the panel's own "Could not load … Retry".
// A loader that has blanked the previous case's rows and shown its own line tells us (ownLine, from
// js/dashboard-load-error.js); when every failed request of its load did so, the panel holds nothing
// of another case, and the mask comes off once every panel of the section is this case's or blank.
(function () {
  "use strict";

  // Deferred panels: key (as in CASE_PANEL_LOADERS) -> [section id, loader global]. Only heavy
  // reads whose data nothing outside their own section reads. The eager ones and why are listed in
  // the #2854 plan: the cockpit (default view), the asset graph (timeline host facet), the four IOC
  // provenance reads (IOC rows, corroboration, finding details), hypotheses and Second Look (their
  // loaders carry case-switch cleanup), duplicate hosts (its gate forces the section open) and the
  // super-timeline (not a gated heavy read).
  const PANELS = {
    campaignScope: ["sec-campaign-scope", "loadCampaignScope"],
    servedExposure: ["sec-served-exposure", "loadServedExposure"],
    kerberoastChain: ["sec-kerberoast-chain", "loadKerberoastChain"],
    tlsGraph: ["sec-tls-graph", "loadTlsGraph"],
    sensitiveAccess: ["sec-sensitive-access", "loadSensitiveAccess"],
    dataLeaving: ["sec-data-leaving", "loadDataLeaving"],
    hostScope: ["sec-host-scope", "loadHostScope"],
    collectionGenerationDiff: ["sec-collection-generation-diff", "loadCollectionGenerationDiff"],
    loginGraph: ["sec-login-graph", "loadLoginGraph"],
    signinLeads: ["sec-signin-leads", "loadSigninLeads"],
    evidenceGraph: ["sec-evidence", "loadEvidenceGraph"],
    phases: ["sec-phases", "loadPhases"],
    timelineGaps: ["sec-gaps", "loadTimelineGaps"],
    evidenceGaps: ["sec-evidence-gaps", "loadEvidenceGaps"],
    cloudCoverage: ["sec-cloud-coverage", "loadCloudCoverage"],
    beacons: ["sec-beacons", "loadBeacons"],
    anomalies: ["sec-anomalies", "loadAnomalies"],
    sessions: ["sec-sessions", "loadSessions"],
    adversaryHints: ["sec-adversary", "loadAdversaryHints"],
    playbookMatch: ["sec-playbook-match", "loadPlaybookMatch"],
    hostRanking: ["sec-hostranking", "loadHostRanking"],
    d3fend: ["sec-d3fend", "loadD3fend"],
    attackMitigations: ["sec-d3fend", "loadAttackMitigations"],
    compliance: ["sec-compliance", "loadCompliance"],
    geoMap: ["sec-geomap", "loadGeoMap"],
    swimlane: ["sec-swimlane", "loadSwimlane"],
    customerExposure: ["sec-exposure", "loadCustomerExposure"],
    relatedCases: ["sec-related-cases", "loadRelatedCases"],
  };
  // Eager panels that are never deferred but share the mask: key -> [section id]. A first load (or
  // one over another case's content) shows "Loading" instead of a bare "—" placeholder, which on a
  // large case read as "nothing here" for minutes. Left out: the cockpit and the IOC reads (other
  // sections read their data mid-load), Second Look and Duplicate hosts (their own placeholders and
  // gates), and the super-timeline (it draws its own "Loading super-timeline…").
  const MASK_ONLY = {
    assetGraph: ["sec-assets"],
    cloudCollect: ["sec-cloud-collect"],
    aiAgent: ["sec-aiagent"],
    huntCase: ["sec-hunt-case"],
    clientBaseline: ["sec-client-baseline"],
    falsePositives: ["sec-false-positive"],
    sourceTrust: ["sec-source-trust"],
    activityLog: ["sec-activity"],
    notebook: ["sec-notebook"],
    hypotheses: ["sec-hypotheses"],
    playbook: ["sec-playbook"],
    huntProfile: ["sec-huntprofile"],
  };
  const sectionOf = (key) => (PANELS[key] || MASK_ONLY[key] || [null])[0];
  const MASKED_KEYS = [...Object.keys(PANELS), ...Object.keys(MASK_ONLY)];
  const LOADING = "Loading this case's data…";
  const FAILED = "This panel could not be loaded for this case. It retries on the next update.";
  // #2900: a cancelled (or failed) case load leaves nothing loading, so the mask must not say it is.
  const STOPPED = "Not loaded — the case load was stopped. Open a case to load this panel.";
  const resetListeners = []; // #2900: panels outside PANELS that keep their own placeholder
  // #3351: eager panels outside PANELS (Second Look) that skip their own heavy read while hidden.
  // Called on every flush, so each must return at once when it has nothing to do.
  const shownListeners = [];

  const pending = new Set(); // keys skipped while hidden, loaded on reveal
  const loadedOnPage = new Set(); // sections some load has started for on this page
  // Masked sections that hold no other case's content (nothing, or the "—" placeholder). Their
  // failed load lifts the mask so the panel's own failure text (and Retry) shows; a mask over
  // another case's content keeps it with the failure line instead.
  const firstLoad = new Set();
  // Per PANEL, not per section: sec-d3fend holds two panels, and each one's retries run on their own.
  const owner = new Map(); // key -> the case whose tracked load of this panel last succeeded
  const blanked = new Map(); // key -> the case its failed load retired the old rows for (ownLine)
  const loadGen = new Map(); // key -> generation; a newer tracked load or a reset moves it on
  let tracking = null; // the key whose tracked load is running right now (its guard must pass)
  // #3463: a masked panel's tracked load still out, per key. A live push used to start another
  // tracked load at once, retiring this one; on a large case every push came before the answer, so
  // no load ever finished as the newest and the mask never came off. A push (or a reveal) while
  // this case's load is out now waits for it, and `rerun` runs one follow-up when it is done. Every
  // load still answers newest-only, which the loaders that drop a superseded answer rely on.
  //
  // NOT for a loader that retires its own in-flight request BEFORE it asks skip() (it bumps its own
  // sequence number or redraws first): there the request we would wait for has already been told
  // not to paint, so its answer would lift the mask over nothing — over the previous case's drawing.
  // Those keep the old behaviour, a fresh tracked load per call. panelDefer.test.ts reads every
  // deferred loader and fails when one does work before its skip() call and is missing here.
  // #3471: that is only safe for a panel no live push re-runs. Attack Phases is re-run on every
  // state push, so its loader now bumps its sequence after skip() and is not listed. The eight
  // below stay: seven are loaded only on case open (or by one analyst action, whose load still
  // finishes as the newest), and Host Scope's sequence is also the token its decision flow waits
  // on, re-run only by rare scope-window changes and reconciles.
  const RETIRES_BEFORE_SKIP = new Set([
    "campaignScope",
    "servedExposure",
    "kerberoastChain",
    "tlsGraph",
    "sensitiveAccess",
    "dataLeaving",
    "hostScope",
    "collectionGenerationDiff",
  ]);
  // A tracked load out longer than this no longer holds the panel's next load back, so a request
  // that never answers cannot keep the panel waiting for good.
  const WAIT_FOR_LOAD_MS = 90000;
  const now = () => (typeof Date !== "undefined" ? Date.now() : 0);
  const active = new Map(); // key -> its tracked record still out
  const rerun = new Set(); // keys that asked to load again while their tracked load was out
  // #2937: actionLive's generation. It moves when a different case opens or a load is cancelled —
  // the owner of the page changed — and never when the case already open is opened again.
  let openGen = 0;
  let lastOpen = null;
  let flushQueued = false;

  const sectionEl = (id) =>
    typeof document !== "undefined" && document.getElementById ? document.getElementById(id) : null;
  function caseOnScreen() {
    const el = sectionEl("caseId");
    return el ? String(el.value || "").trim() : "";
  }
  function isShown(id) {
    if (typeof isSectionVisible !== "function" || typeof loadSectionsVis !== "function") return true;
    try {
      if (isSectionVisible(id, loadSectionsVis())) return true;
      return typeof isSectionRevealed === "function" && !!isSectionRevealed(id);
    } catch {
      return true;
    }
  }
  // #3463: the mask's text is a real element right after the section's header, not a pseudo-element
  // at a fixed height, so a header that wraps onto two lines pushes it down instead of being
  // covered. The data-panel-stale attribute stays the one source of truth: the element only
  // repeats it.
  const MSG_CLASS = "panel-stale-msg";
  const childrenOf = (el) => (el && el.children ? Array.from(el.children) : []);
  const msgOf = (el) =>
    childrenOf(el).find((c) => c && c.classList && c.classList.contains(MSG_CLASS)) || null;
  function showMsg(el, text) {
    let msg = msgOf(el);
    if (!msg) {
      const head = childrenOf(el).find((c) => c && c.tagName === "H2");
      if (!head || typeof head.insertAdjacentElement !== "function") return;
      if (typeof document === "undefined" || typeof document.createElement !== "function") return;
      msg = document.createElement("div");
      msg.className = MSG_CLASS;
      msg.setAttribute("role", "status");
      head.insertAdjacentElement("afterend", msg);
    }
    msg.textContent = text;
  }
  function setMask(id, text) {
    const el = sectionEl(id);
    if (!el || !el.dataset) return;
    el.dataset.panelStale = text;
    showMsg(el, text);
  }
  function clearMask(id) {
    const el = sectionEl(id);
    if (!el || !el.dataset) return;
    delete el.dataset.panelStale;
    firstLoad.delete(id);
    const msg = msgOf(el);
    if (msg && typeof msg.remove === "function") msg.remove();
  }
  // #3463: this case's tracked load of the panel is still out, and nothing has retired it.
  function inFlight(key, caseId) {
    if (RETIRES_BEFORE_SKIP.has(key)) return false;
    const rec = active.get(key);
    return (
      !!rec &&
      rec.caseId === caseId &&
      loadGen.get(key) === rec.gen &&
      now() - rec.startedAt < WAIT_FOR_LOAD_MS
    );
  }
  function isMasked(id) {
    const el = sectionEl(id);
    return !!(el && el.dataset && el.dataset.panelStale !== undefined);
  }
  // A shown panel is about to load for this case: say so unless what it shows is already this
  // case's. Remembers whether the section holds another case's content (see firstLoad).
  function maskForLoad(key, caseId, opening) {
    const sec = sectionOf(key);
    if (owner.get(key) === caseId && !isMasked(sec)) return;
    const masked = isMasked(sec);
    const foreign = (masked && !firstLoad.has(sec)) || (loadedOnPage.has(sec) && owner.get(key) !== caseId);
    // A reveal or retry keeps a mask already up as it is (its failure line stays); a case open
    // starts every load afresh.
    if (!masked || opening) setMask(sec, LOADING);
    if (foreign) firstLoad.delete(sec);
    else firstLoad.add(sec);
  }
  function queueFlush() {
    if (flushQueued) return;
    flushQueued = true;
    Promise.resolve().then(flushRevealed);
  }

  // Hidden: remember it, and mask the section if what it shows may be another case's.
  function defer(key, sec, caseId) {
    pending.add(key);
    if (loadedOnPage.has(sec) && owner.get(key) !== caseId) setMask(sec, LOADING);
  }

  // The first line of a deferred loader (after its case-switch cleanup). True = do not fetch.
  function skip(key, caseId) {
    const entry = PANELS[key];
    if (!entry) return false;
    const sec = entry[0];
    const id = String(caseId || "").trim();
    if (tracking === key) {
      loadedOnPage.add(sec);
      return false;
    }
    if (!isShown(sec)) {
      defer(key, sec, id);
      return true;
    }
    // Shown but masked: only a tracked load may lift the mask, so this call becomes one — or, while
    // this case's tracked load is still out, a follow-up once it is done (#3463).
    if (isMasked(sec)) {
      if (inFlight(key, id)) rerun.add(key);
      else {
        pending.add(key);
        queueFlush();
      }
      return true;
    }
    pending.delete(key); // this load supersedes a queued reveal
    loadedOnPage.add(sec);
    // An untracked load for another case: nobody knows whether it will paint, so the section's
    // owner is unknown from here on.
    if (owner.get(key) !== id) {
      owner.delete(key);
      blanked.delete(key);
    }
    return false;
  }

  // The case-open fan-out keeps only the panels that will really load, so the strip's "N of M
  // panels loaded" counts real loads. A dropped panel loads when its section is shown.
  //
  // A SHOWN panel that has not painted for this case — its first load, or (#2894) a section holding
  // another case's content, loaded for an earlier case or masked while hidden — is masked here, and its load
  // stays in the fan-out, tracked in place: same moment, same lanes, same abort signal, same strip
  // count. Its own successful paint for this case lifts the mask; a failure shows the failure line.
  // This runs after the case's saved view is applied, so "shown" is the new case's layout.
  function eagerOnly(entries) {
    const caseId = caseOnScreen();
    const kept = [];
    for (const entry of Array.isArray(entries) ? entries : []) {
      const key = entry[0];
      const sec = sectionOf(key);
      if (!sec) kept.push(entry);
      else if (!isShown(sec)) {
        if (PANELS[key]) defer(key, sec, caseId);
        else {
          loadedOnPage.add(sec); // a hidden eager panel still loads, untracked
          kept.push(entry);
        }
      } else if (!isMasked(sec) && owner.get(key) === caseId) kept.push(entry);
      else {
        maskForLoad(key, caseId, true);
        loadedOnPage.add(sec);
        pending.delete(key);
        kept.push([key, trackedRun(key, caseId, entry[1]), ...entry.slice(2)]);
      }
    }
    return kept;
  }
  function trackedRun(key, caseId, run) {
    return () => {
      const rec = newRecord(key, caseId);
      try {
        trackFetches(key, rec, run);
      } catch (err) {
        failRec(rec);
        rec.lines = -Infinity; // a loader that threw said nothing for itself
        seal(rec);
        throw err; // the runner records the panel as failed, as before
      }
      seal(rec);
    };
  }

  // ── tracked reveal loads ──────────────────────────────────────────────────────────────────────
  // One record per panel per tracked load: how many requests are out, whether one failed. The mask
  // comes off only when EVERY panel of the section has succeeded for the case on screen, so a
  // section whose two panels retry on separate timers stays masked while either is failed or out.
  function sectionSettled(sec, caseId) {
    return MASKED_KEYS.every(
      (k) => sectionOf(k) !== sec || owner.get(k) === caseId || blanked.get(k) === caseId,
    );
  }
  function finish(rec) {
    const done = () => {
      if (loadGen.get(rec.key) !== rec.gen) return; // a newer load or a case switch took over
      if (active.get(rec.key) === rec) active.delete(rec.key);
      // #3463: a failed refresh after this case's load already painted leaves that drawing in place
      // (the loaders keep their content on an error), so the panel is still settled for this case.
      const painted = rec.failed && owner.get(rec.key) === rec.caseId;
      if (!rec.failed) {
        owner.set(rec.key, rec.caseId);
        blanked.delete(rec.key);
      } else if (!painted) owner.delete(rec.key);
      // Every failed request was followed by the panel blanking and saying so itself (ownLine).
      const ownsFailure = rec.failed && !painted && rec.lines > 0 && rec.lines >= rec.failures;
      if (ownsFailure) blanked.set(rec.key, rec.caseId);
      if (isMasked(rec.sec)) {
        if (rec.failed && !painted) {
          // Nothing to hide (first load), or an eager panel: those never call skip(), so no later
          // tracked load would lift a failure line and their next reload would paint beneath it.
          // Either way the panel's own failure text shows, as before the mask covered them.
          if (firstLoad.has(rec.sec) || MASK_ONLY[rec.key]) clearMask(rec.sec);
          else if (ownsFailure && sectionSettled(rec.sec, rec.caseId)) clearMask(rec.sec);
          else setMask(rec.sec, FAILED);
        }
        else if (sectionSettled(rec.sec, rec.caseId)) clearMask(rec.sec);
      }
      // A push (or reveal) that waited for this load: fetch the latest data once, for this case.
      if (rerun.delete(rec.key) && caseOnScreen() === rec.caseId) {
        pending.add(rec.key);
        queueFlush();
      }
    };
    // A macrotask, so the loader's own render (microtasks after its body read) has run first.
    if (typeof setTimeout === "function") setTimeout(done, 0);
    else Promise.resolve().then(done);
  }
  function failRec(rec) {
    rec.failed = true;
    rec.failures++;
  }
  function requestDone(rec, failed) {
    if (failed) failRec(rec);
    rec.left--;
    if (rec.sealed && rec.left === 0) finish(rec);
  }
  const BODY_READERS = ["json", "text", "blob", "arrayBuffer", "formData"];
  // A request is done when its body has been read (or, if the loader never reads it, one macrotask
  // after the answer). A non-OK answer other than 501 ("not configured", which loaders draw as
  // their reason) is a failure: several loaders keep their old content on an error answer.
  function watchAnswer(res, rec) {
    let over = false;
    const end = (failed) => {
      if (over) return;
      over = true;
      requestDone(rec, failed);
    };
    const bad = !!res && res.ok === false && res.status !== 501;
    if (!res || typeof res !== "object") {
      end(true);
      return res;
    }
    let backstop = null;
    if (typeof setTimeout === "function") backstop = setTimeout(() => end(bad), 0);
    for (const name of BODY_READERS) {
      const readBody = typeof res[name] === "function" ? res[name] : null;
      if (!readBody) continue;
      try {
        Object.defineProperty(res, name, {
          configurable: true,
          writable: true,
          value: function (...args) {
            if (backstop !== null) clearTimeout(backstop);
            const out = readBody.apply(this, args);
            if (!out || typeof out.then !== "function") {
              end(bad);
              return out;
            }
            out.then(
              () => end(bad),
              () => end(true),
            );
            return out;
          },
        });
      } catch {
        /* a frozen answer: the backstop still ends it */
      }
    }
    if (backstop === null) end(bad);
    return res;
  }
  function newRecord(key, caseId) {
    const gen = (loadGen.get(key) || 0) + 1;
    loadGen.set(key, gen);
    blanked.delete(key);
    const rec = {
      key,
      sec: sectionOf(key),
      gen,
      caseId,
      left: 0,
      failed: false,
      failures: 0,
      lines: 0,
      sealed: false,
      startedAt: now(),
    };
    active.set(key, rec);
    return rec;
  }
  // The loader's synchronous body has run: every request it will make is counted. One with none
  // settles at once, so a loader with nothing to ask for this case never stays masked.
  function seal(rec) {
    rec.sealed = true;
    if (rec.left === 0) finish(rec);
  }
  // Count every request the loader's SYNCHRONOUS body makes. Nested inside runPanelLoaders' own
  // per-loader wrapper when the case-open fan-out or the reloader runs it, so its lanes, abort
  // signal and tally see the same requests.
  function trackFetches(key, rec, run) {
    const before = globalThis.fetch;
    if (typeof before === "function") {
      globalThis.fetch = function (...args) {
        rec.left++;
        let p;
        try {
          p = before.apply(this, args);
        } catch (err) {
          requestDone(rec, true);
          throw err;
        }
        if (!p || typeof p.then !== "function") {
          requestDone(rec, true);
          return p;
        }
        return p.then(
          (res) => watchAnswer(res, rec),
          (err) => {
            requestDone(rec, true);
            throw err;
          },
        );
      };
    }
    tracking = key;
    try {
      run();
    } finally {
      tracking = null;
      globalThis.fetch = before;
    }
  }
  function runTracked(key, rec, run) {
    const inner = () => trackFetches(key, rec, run);
    const clp = typeof window !== "undefined" ? window.DfirCaseLoadProgress : null;
    if (clp && typeof clp.runPanelReload === "function") clp.runPanelReload(key, rec.caseId, inner);
    else inner();
  }

  // Load every pending panel whose section is shown now, for the case on screen. Cheap when nothing
  // is pending, which is what it is on almost every render.
  function flushRevealed() {
    flushQueued = false;
    for (const fn of shownListeners) {
      try {
        fn();
      } catch {
        /* one panel's re-measure must not stop the others */
      }
    }
    if (!pending.size) return;
    const caseId = caseOnScreen();
    if (!caseId) {
      pending.clear();
      return;
    }
    const due = [...pending].filter((key) => isShown(PANELS[key][0]));
    const records = [];
    for (const key of due) {
      pending.delete(key);
      if (inFlight(key, caseId)) {
        rerun.add(key); // #3463: a reveal while this case's load is out waits for it
        continue;
      }
      const loader = globalThis[PANELS[key][1]];
      if (typeof loader !== "function") continue;
      maskForLoad(key, caseId); // a first reveal says it is loading too
      const rec = newRecord(key, caseId);
      records.push(rec);
      try {
        runTracked(key, rec, () => loader(caseId));
      } catch {
        failRec(rec);
        rec.lines = -Infinity; // a loader that threw said nothing for itself
      }
    }
    records.forEach(seal);
  }

  // A case switch or a cancelled load: nothing pending survives, and no answer still on its way
  // may lift a mask. Masks stay — the content under them is still the old case's.
  //
  // #2900: `caseId` names the case now opening, or none after a cancel or a failed load. With no
  // case nothing is loading, so a "Loading…" mask says the load stopped instead; the next case open
  // turns those back into "Loading…" (eagerOnly tracks a shown one in the fan-out, a hidden one
  // loads on reveal). A failure line is left as it is.
  function reset(caseId) {
    pending.clear();
    active.clear();
    rerun.clear();
    blanked.clear();
    tracking = null;
    for (const [key, gen] of loadGen) loadGen.set(key, gen + 1);
    const opening = !!String(caseId || "").trim();
    const id = opening ? String(caseId).trim() : null;
    if (id === null || id !== lastOpen) openGen++;
    lastOpen = id;
    for (const sec of new Set(MASKED_KEYS.map(sectionOf))) {
      const text = isMasked(sec) ? sectionEl(sec).dataset.panelStale : null;
      if (!opening && text === LOADING) setMask(sec, STOPPED);
      else if (opening && text === STOPPED) setMask(sec, LOADING);
    }
    for (const fn of resetListeners) {
      try {
        fn(opening ? String(caseId).trim() : null);
      } catch {
        /* one panel's placeholder must not stop the reset */
      }
    }
  }
  // #3642 review: the panel `key` blanked another case's rows and shows its own load-error line for
  // the case on screen. Counted against its tracked load still out; anything else is ignored.
  function ownLine(key) {
    const rec = active.get(key);
    if (rec && loadGen.get(key) === rec.gen && rec.caseId === caseOnScreen()) rec.lines++;
  }
  function onReset(fn) {
    if (typeof fn === "function" && !resetListeners.includes(fn)) resetListeners.push(fn);
  }
  // #3351: be told whenever sections may have been shown (every applySectionsVis repaint).
  function onShown(fn) {
    if (typeof fn === "function" && !shownListeners.includes(fn)) shownListeners.push(fn);
  }
  // #2937: for an action in a module that owns no case (whitelist / NSRL Apply, the false-positive
  // modal, Synthesize, import undo). Its answer still paints while live() — the case it was sent for
  // is on screen and no other case has opened (nor a load been cancelled) since.
  function actionLive(caseId) {
    const gen = openGen;
    return () => gen === openGen && caseOnScreen() === caseId;
  }

  window.DfirPanelDefer = {
    skip,
    eagerOnly,
    flushRevealed,
    reset,
    onReset,
    onShown,
    ownLine,
    actionLive,
    stoppedText: STOPPED,
    panels: () => JSON.parse(JSON.stringify(PANELS)),
    maskOnly: () => JSON.parse(JSON.stringify(MASK_ONLY)),
    retiresBeforeSkip: () => [...RETIRES_BEFORE_SKIP],
  };
})();
