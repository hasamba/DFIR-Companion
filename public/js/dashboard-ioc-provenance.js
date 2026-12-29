// IOC provenance, corroboration and risk — extracted from dashboard.html (issue #415, tier 3).
//
// renderIocs is core machinery and stays in the page, so its four reads of this feature's state
// cross as questions. The direction of the safe answer INVERTS here, and it is worth being
// explicit about why, because every other crossing in #415 runs the other way.
//
// These are FILTERS. Everywhere else a stub answering falsy hides a decoration, which is the
// safe failure. Here a stub answering falsy would mean 'no filtering', so the analyst sees MORE
// rows than they asked for. That is still the safer of the two — showing un-asked-for evidence
// beats hiding asked-for evidence — but it is a lie about what is on screen unless it is said,
// so iocProvenanceFiltersActive() drives the empty-state text and the page guards each call.
//
// The sharpest edge is iocCorroborationCount(). It feeds `count >= 2` tests, and an absent
// module returning undefined makes `undefined >= 2` false — which would filter out EVERY IOC.
// Both call sites therefore default to a value that does not exclude, never to zero.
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

  // Split out of the "Attack Phases" banner (#415). Nothing here is Attack Phases: these are
  // the provenance chains, the per-IOC source map, the risk ranking and the three filters that
  // renderIocs applies. They shared a banner for no reason beyond where they were written, and
  // that made the block report five state escapes belonging to two unrelated features.
  //
  // renderIocs is core machinery and stays in the page, so when this is extracted the filters
  // cross as questions, not variables — and note the facade direction INVERTS here: a stub that
  // answers falsy means NO filtering, so the analyst sees more rows, not fewer. Safer than
  // hiding evidence, but it has to be said on screen rather than left silent.
  // CASE OWNERSHIP (#1653). The four loaders below answer for one case, and the maps they fill
  // are page-level. A slow answer for case A that landed after the switch to case B used to install
  // A's corroboration, provenance, risk and chain data and repaint B through it. Same authority as
  // the false-positive markers (#937, js/dashboard-exposure-fp.js): the page's activeCaseId, set by
  // dashboard-case-connect.js before any loader runs and nulled on a cancelled load.
  //
  //   • A loader for a case that is not active returns at entry — no request, no deferred-flag
  //     change, no clear. A debounce timer armed for A before the switch lands here.
  //   • A loader for the active case clears its map at once when the map belongs to another case,
  //     so B never shows A's badges while B's own answer is pending, or after it fails.
  //   • An answer commits only while its case is still active AND it is the newest request for that
  //     resource. The sequence closes the A -> B -> A gap, where the first A answer would pass an
  //     active-case check and overwrite the second.
  //
  // Stateless on purpose: a sequence number, never an in-flight flag. An aborted case load hands
  // its loaders a promise that never settles, so a flag cleared in .finally would stick on.
  function iocMetaCaseIsActive(caseId) {
    return (
      typeof activeCaseId !== "undefined" && !!caseId && caseId === activeCaseId
    );
  }
  function iocMetaSlot(reset) {
    return { owner: null, seq: 0, reset };
  }
  // Returns false when the caller is stale and nothing was done.
  function loadIocMeta(slot, caseId, path, commit) {
    if (!iocMetaCaseIsActive(caseId)) return false;
    const seq = ++slot.seq;
    if (slot.owner !== caseId) {
      slot.owner = caseId;
      slot.reset();
    }
    fetch(`/cases/${caseId}/${path}`)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((m) => {
        if (slot.seq !== seq || !iocMetaCaseIsActive(caseId)) return;
        commit(m && typeof m === "object" ? m : {});
      })
      .catch(() => {});
    return true;
  }
  // Repaint only a state that belongs to the answer's case. During A -> B, activeCaseId names B
  // before B's state replaces A's, so a fast B answer would otherwise redraw A's rows with B's
  // metadata. B's own state render picks the metadata up when it lands.
  // lastState is read at each use, never cached: renderIocs can replace it (dashboardState.test).
  function iocStateIsCase(caseId) {
    if (!DfirState.lastState()) return false;
    const stateCaseId = DfirState.lastState().caseId;
    return !stateCaseId || stateCaseId === caseId;
  }
  function repaintIocs(caseId) {
    if (!iocStateIsCase(caseId)) return;
    if (typeof renderIocsSoon === "function") renderIocsSoon();
    else renderIocs(DfirScope.project(DfirState.lastState()).iocs || []);
  }
  // Every reader goes through this: a map whose owner is not the active case answers empty. After a
  // cancelled switch (activeCaseId null) a re-render of the rows still on screen must not read the
  // metadata the abandoned case committed.
  function iocMetaOwned(slot, map) {
    return iocMetaCaseIsActive(slot.owner) ? map : {};
  }
  // The case the reload timers act for. The #caseId picker is editable and changes before a
  // connect commits (and stays changed after a cancelled unlock), so it is not the authority.
  function iocMetaReloadCaseId() {
    return typeof activeCaseId !== "undefined" && activeCaseId
      ? activeCaseId
      : "";
  }

  let iocSourcesById = {};
  let iocSourcesTimer = null;
  const iocSourcesSlot = iocMetaSlot(() => {
    iocSourcesById = {};
  });
  function loadIocSources(caseId) {
    loadIocMeta(iocSourcesSlot, caseId, "ioc-sources", (m) => {
      iocSourcesById = m;
      repaintIocs(caseId);
    });
  }
  function scheduleIocSourcesReload() {
    const caseId = iocMetaReloadCaseId();
    if (!caseId) return;
    clearTimeout(iocSourcesTimer);
    iocSourcesTimer = setTimeout(() => panelReload("iocSources", caseId, () => loadIocSources(caseId)), 800);
  }

  // Per-IOC provenance (#): { iocId: "detection" | "telemetry" }, derived server-side. DISTINCT
  // from the threat-intel verdict badge — this is about HOW the IOC entered the case (does it appear
  // in a graded Low+ event, or only in Info telemetry), not what threat intel says about it. Powers
  // the provenance badge + the detection/telemetry filter in the IOC panel. Mirrors loadIocSources.
  let iocProvenance = {};
  let iocProvenanceTimer = null;
  // "All" (default) / "detection" / "telemetry" — client-side lens over the rendered IOC rows.
  let iocProvenanceFilter = "all";
  const iocProvenanceSlot = iocMetaSlot(() => {
    iocProvenance = {};
  });
  function loadIocProvenance(caseId) {
    // The deferred flag is cleared only by a real load for the case on screen: a stale caller
    // must not cancel the reload the active case has parked (#1653).
    if (!iocMetaCaseIsActive(caseId)) return;
    iocProvenanceDeferred = false;
    loadIocMeta(iocProvenanceSlot, caseId, "ioc-provenance", (m) => {
      iocProvenance = m;
      repaintIocs(caseId);
    });
  }
  // #1447: both reloads answer a `state` push, and an import pushes one after EVERY artifact.
  // Each reload is a full super-timeline scan on the server (~75 s on a capped case), queued on
  // the same worker the import writes through. While an import job is running for the case on
  // screen, a scheduled reload is parked here instead of armed; the jobs module calls
  // flushDeferredIocProvenanceReloads() after each refresh, and the first one that sees no
  // import fires each parked reload once. A direct load (the connect fan-out) clears its flag —
  // a real answer supersedes a parked request. Without the jobs module nothing is ever parked.
  let iocProvenanceDeferred = false;
  let iocProvenanceChainDeferred = false;
  function importRunning() {
    return typeof runningJob === "function" && !!runningJob("import");
  }
  function scheduleIocProvenanceReload() {
    const caseId = iocMetaReloadCaseId();
    if (!caseId) return;
    clearTimeout(iocProvenanceTimer);
    if (importRunning()) {
      iocProvenanceDeferred = true;
      return;
    }
    iocProvenanceTimer = setTimeout(() => panelReload("iocProvenance", caseId, () => loadIocProvenance(caseId)), 800);
  }
  let iocProvenanceChainTimer = null;
  function scheduleIocProvenanceChainReload() {
    const caseId = iocMetaReloadCaseId();
    if (!caseId) return;
    clearTimeout(iocProvenanceChainTimer);
    if (importRunning()) {
      iocProvenanceChainDeferred = true;
      return;
    }
    iocProvenanceChainTimer = setTimeout(() => panelReload("iocProvenanceChain", caseId, () => loadIocProvenanceChains(caseId)), 800);
  }
  function flushDeferredIocProvenanceReloads() {
    if (importRunning()) return;
    if (iocProvenanceDeferred) {
      iocProvenanceDeferred = false;
      scheduleIocProvenanceReload();
    }
    if (iocProvenanceChainDeferred) {
      iocProvenanceChainDeferred = false;
      scheduleIocProvenanceChainReload();
    }
  }
  // Provenance for an IOC — absent from the map = telemetry (safe default: recede, don't over-signal).
  function iocProvenanceOf(iocId) {
    return iocMetaOwned(iocProvenanceSlot, iocProvenance)[iocId] === "detection"
      ? "detection"
      : "telemetry";
  }
  // Small provenance badge shown near the corroboration badge. detection-linked = accent (signal);
  // telemetry-only = muted grey (recedes). Kept visually separate from the verdict badge.
  function iocProvenanceBadge(iocId) {
    if (iocProvenanceOf(iocId) === "detection") {
      return ` <span class="ioc-prov-badge ioc-prov-detection" title="Detection-linked: this IOC appears in a graded (Low or higher) event — not just Info telemetry">detection-linked</span>`;
    }
    return ` <span class="ioc-prov-badge ioc-prov-telemetry" title="Telemetry-only: this IOC appears only in Info telemetry, not in any graded detection event">telemetry-only</span>`;
  }

  // The browser cannot import the TS constants, so the two mentioned notes are mirrored here
  // (#1471). Keep each in step with its source — the reports read those constants directly.
  // Mirrors MENTIONED_NOTE in companion/src/analysis/iocMentioned.ts (#1461).
  const MENTIONED_NETWORK_NOTE = "referenced in free text; no network record";
  // Mirrors MENTIONED_HASH_NOTE in companion/src/analysis/iocMentionedHash.ts (#1459).
  const MENTIONED_HASH_NOTE = "no file with this hash was observed";
  const MENTIONED_NETWORK_TYPES = ["ip", "domain", "url"];

  // A sender-controlled indicator (#1266) — an X-Originating-IP header, a Received hop — must not
  // sit beside sensor-observed peers at identical weight (#1326). Same wording as the report; NOT
  // "provenance", which this row already uses for the detection/telemetry lens above. Strict
  // compare: absent means an ordinary sighting.
  //
  // The same chip carries the `mentioned` mark (#1471 finding 6): a network value read out of free
  // text (#1461) or a hash read out of free text (#1459). The name stays — renderIocs in the page
  // calls it once, and the page sits at its size ledger. Same strict compare on the literal; a
  // mentioned IOC of a type with no wording yet gets no chip rather than a note written for a
  // different claim.
  function iocClientReportedChip(ioc) {
    if (ioc.provenance === "client-reported") {
      return ` <span class="ioc-note-chip" title="Reported by the client side of the conversation (e.g. a mail header the sender controls) — not observed by a sensor">client-reported</span>`;
    }
    if (ioc.provenance !== "mentioned") return "";
    const note = MENTIONED_NETWORK_TYPES.includes(ioc.type)
      ? `Referenced in free text (a command line, a script block, a message) — ${MENTIONED_NETWORK_NOTE}`
      : ioc.type === "hash"
        ? `Mentioned in free text (a script block, a command line, a message) — ${MENTIONED_HASH_NOTE}`
        : "";
    if (!note) return "";
    return ` <span class="ioc-note-chip" title="${escAttr(note)}">mentioned</span>`;
  }

  // Composite IOC risk (#63): { iocId: { score, factors } }, derived server-side from verdict +
  // severity + corroboration + KEV + NSRL/whitelist. Bulk-fetched per case connect like provenance.
  let iocRisk = {};
  let iocRiskTimer = null;
  // Seeded by initIocProvenance(), not here: reading localStorage at module scope runs before the
  // page is up and throws outright in a non-browser context. 0 means "no risk filter", which is
  // also the right value if the read ever fails.
  let riskIocsFilter = 0; // min risk RANK to show
  const RISK_RANK = { critical: 4, high: 3, medium: 2, low: 1, benign: 0 };
  const iocRiskSlot = iocMetaSlot(() => {
    iocRisk = {};
  });
  function loadIocRisk(caseId) {
    loadIocMeta(iocRiskSlot, caseId, "ioc-risk", (m) => {
      iocRisk = m;
      repaintIocs(caseId);
    });
  }
  function scheduleIocRiskReload() {
    const caseId = iocMetaReloadCaseId();
    if (!caseId) return;
    clearTimeout(iocRiskTimer);
    iocRiskTimer = setTimeout(() => panelReload("iocRisk", caseId, () => loadIocRisk(caseId)), 800);
  }
  function iocRiskRankOf(iocId) {
    const r = iocMetaOwned(iocRiskSlot, iocRisk)[iocId];
    return r && r.score in RISK_RANK ? RISK_RANK[r.score] : -1; // -1 = not yet scored (excluded by a tier filter)
  }
  // "indicator" (earned a signal, or a network pivot) vs "observation" (a scraped file/hash with no
  // signal), from the server's IOC-risk scoring. null until /ioc-risk has loaded for the case.
  function iocRoleOf(iocId) {
    const r = iocMetaOwned(iocRiskSlot, iocRisk)[iocId];
    return r && r.role ? r.role : null;
  }
  // Colored risk badge with the factors as a tooltip. Benign/low recede; medium+ signal.
  function iocRiskBadge(iocId) {
    const r = iocMetaOwned(iocRiskSlot, iocRisk)[iocId];
    if (!r || !(r.score in RISK_RANK)) return "";
    const tip = (r.factors || []).join(" · ") || r.score;
    return ` <span class="ioc-risk-badge ioc-risk-${esc(r.score)}" title="Composite risk: ${escAttr(tip)}">${esc(r.score)}</span>`;
  }

  // IOC provenance CHAIN (#247): { iocId: chain }, derived server-side. Distinct from iocProvenance
  // above (detection-vs-telemetry classification) — this is the full timestamped chain shown in the
  // per-IOC chain panel. #3503: fetched ONE IOC at a time, when the analyst opens its chain. Every
  // case open used to fetch all of them to show one on click, and on a large case that bulk read was
  // the slowest of the open. The map caches what was opened, for the owner case only; a reload (a
  // `state` push) drops it, and refetches the chain on screen so the panel follows new evidence.
  let iocProvenanceChains = {};
  // A new case's chains also close a chain panel still open from the old case: its DOM was
  // rendered from the old map, and its export button reads the IOC id it carries (#1653).
  const iocProvenanceChainSlot = iocMetaSlot(() => {
    iocProvenanceChains = {};
    iocChainPending = "";
    const overlay = document.getElementById("iocChainOverlay");
    if (overlay) {
      overlay.classList.remove("open");
      delete overlay.dataset.iocid;
    }
  });
  function claimIocChainSlot(caseId) {
    if (iocProvenanceChainSlot.owner === caseId) return;
    iocProvenanceChainSlot.owner = caseId;
    iocProvenanceChainSlot.reset();
  }
  // The IOC whose chain the panel shows, or "" when it is closed.
  function iocChainPanelIocId() {
    const overlay = document.getElementById("iocChainOverlay");
    if (!overlay || !overlay.dataset || !overlay.dataset.iocid) return "";
    const cl = overlay.classList;
    return cl && typeof cl.contains === "function" && !cl.contains("open") ? "" : overlay.dataset.iocid;
  }
  function loadIocProvenanceChains(caseId) {
    if (!iocMetaCaseIsActive(caseId)) return;
    iocProvenanceChainDeferred = false;
    if (iocProvenanceChainSlot.owner !== caseId) return claimIocChainSlot(caseId);
    // The chain on screen stays (its Export reads it) until its refetch answers; the rest are dropped.
    const open = iocChainPanelIocId();
    const shown = open ? iocProvenanceChains[open] : undefined;
    iocProvenanceChains = shown ? { [open]: shown } : {};
    iocProvenanceChainSlot.seq++; // an answer still out was asked before the change: drop it
    iocChainPending = "";
    if (open) fetchIocChain(caseId, open);
  }
  // Same { r, d } answer as DfirLoadError.read; never rejects. Without that module it reads directly.
  function readIocChain(url) {
    if (typeof DfirLoadError !== "undefined") return DfirLoadError.read(url);
    return fetch(url).then(
      (r) => r.json().then((d) => ({ r, d }), () => ({ r, d: null })),
      () => ({ r: null, d: null }),
    );
  }
  function iocChainFailureText(res) {
    const what = "this IOC's provenance chain";
    if (typeof DfirLoadError !== "undefined") return DfirLoadError.text(what, res, false);
    return `Could not load ${what}${res && res.r ? ` (HTTP ${res.r.status})` : ""}.`;
  }
  // The IOC whose chain request is out, so a repeated click on it does not send a second one.
  let iocChainPending = "";
  function fetchIocChain(caseId, iocId) {
    const slot = iocProvenanceChainSlot;
    const seq = ++slot.seq;
    iocChainPending = iocId;
    readIocChain(`/cases/${caseId}/ioc-provenance-chain?iocId=${encodeURIComponent(iocId)}`).then((res) => {
      // Newest request, for the case on screen (#1653): an answer for another IOC or case is dropped.
      if (slot.seq !== seq || slot.owner !== caseId || !iocMetaCaseIsActive(caseId)) return;
      iocChainPending = "";
      const chain = res && res.r && res.r.ok && res.d && typeof res.d === "object" ? res.d : null;
      const { [iocId]: _stale, ...rest } = iocProvenanceChains;
      iocProvenanceChains = chain ? { ...rest, [iocId]: chain } : rest; // a failure leaves nothing to export
      if (iocChainPanelIocId() !== iocId) return;
      if (chain) return renderIocChain(caseId, chain);
      if (res && res.r && res.r.status === 404) return renderIocChainNote("no provenance data for this IOC yet");
      renderIocChainNote(iocChainFailureText(res));
    });
  }
  function renderIocChainNote(text) {
    document.getElementById("iocChainBody").innerHTML =
      `<div data-safe-style='color:var(--text-muted)'>${esc(text)}</div>`;
  }
  // Chip that opens the chain panel for one IOC (mirrors explainChip's button shape).
  function iocChainChip(iocId) {
    return `<button class="ioc-chain-btn" data-iocchain="${escAttr(String(iocId))}" title="Show provenance chain — extraction events, enrichment lookups, and citing findings">${ICON_CHAIN}</button>`;
  }
  // Opens the chain panel for one IOC: the chain already fetched for this case, else one request.
  // Read-only, no AI.
  function openIocChainPanel(caseId, iocId) {
    const active = iocMetaCaseIsActive(caseId);
    if (active) claimIocChainSlot(caseId);
    const overlay = document.getElementById("iocChainOverlay");
    overlay.classList.add("open");
    overlay.dataset.iocid = iocId;
    const chain = iocMetaOwned(iocProvenanceChainSlot, iocProvenanceChains)[iocId];
    if (chain) return renderIocChain(caseId, chain);
    document.getElementById("iocChainTitle").textContent = iocId;
    if (!active) return renderIocChainNote("no provenance data for this IOC yet");
    renderIocChainNote("loading provenance chain…");
    if (iocChainPending !== iocId) fetchIocChain(caseId, iocId);
  }
  function renderIocChain(caseId, chain) {
    const titleEl = document.getElementById("iocChainTitle");
    const bodyEl = document.getElementById("iocChainBody");
    titleEl.textContent = `${chain.type}: ${chain.value}`;
    // An extraction link can be real and still land on an event whose text never names the IOC
    // (#640): aggregation collapses same-shape records into ONE event and keeps the FIRST one's
    // description, and description/message are truncated before storage. Saying "linked" and then
    // showing a line that names a different address reads as a mis-attribution, so each row
    // declares what it is standing for and whether the value is actually in it.
    const mergeTag = (e) =>
      e.count > 1
        ? `<span class="iocchain-note" title="Aggregation collapsed ${escAttr(String(e.count))} same-shape records into this one timeline event and kept the first one's text. A sibling record may be the one that carried this IOC.">1 of ${esc(String(e.count))} merged records${e.endTimestamp ? " · through " + esc(e.endTimestamp) : ""}</span>`
        : "";
    const hiddenTag = (e) =>
      e.valueHidden
        ? `<span class="iocchain-warn" title="This IOC's value appears nowhere in the event record as stored — it came from a merged-away sibling record, or from text past the storage cut-off. Open the original artifact to see the record that carried it.">⚠ value not in this event's stored text</span>`
        : "";
    const extractionRows = chain.extraction.length
      ? chain.extraction
          .map(
            (e) =>
              `<div class="iocchain-row">` +
              `<span class="iocchain-time sev-${esc(e.severity)}">${esc(e.timestamp || "(undated)")}</span>` +
              `<a class="ev-jump iocchain-desc" href="${escAttr(eventDeepLink(caseId, e.eventId))}" data-evid="${escAttr(e.eventId)}" title="Jump to this event in the timeline">${esc(e.description || e.eventId)}</a>` +
              mergeTag(e) +
              hiddenTag(e) +
              (e.artifactName
                ? `<span class="iocchain-tag">${esc(e.artifactName)}</span>`
                : e.sources && e.sources.length
                  ? `<span class="iocchain-tag">${esc(e.sources.join(", "))}</span>`
                  : "") +
              `</div>`,
          )
          .join("")
      : "<div data-safe-style='color:var(--text-muted);font-size:12px'>no matching event found</div>";
    const truncNote =
      chain.extractionTruncated > 0
        ? `<div data-safe-style="color:var(--text-muted);font-size:11px;margin-top:3px">+${esc(chain.extractionTruncated)} more matching event${chain.extractionTruncated === 1 ? "" : "s"} not shown</div>`
        : "";
    const enrichRows = chain.enrichment.length
      ? chain.enrichment
          .map(
            (en) =>
              `<div class="iocchain-row"><span class="iocchain-time">${esc(en.fetchedAt)}</span>` +
              `<span class="iocchain-desc">${esc(en.source)}: ${esc(en.verdict)}${en.score ? " (" + esc(en.score) + ")" : ""}</span>` +
              (en.link
                ? `<a class="iocchain-tag" href="${escAttr(en.link)}" target="_blank" rel="noopener" data-safe-style="color:var(--accent)">↗</a>`
                : "") +
              `</div>`,
          )
          .join("")
      : "<div data-safe-style='color:var(--text-muted);font-size:12px'>no enrichment lookups recorded</div>";
    const findingRows = chain.findings.length
      ? chain.findings
          .map(
            (f) =>
              `<div class="iocchain-row"><span class="iocchain-time">${esc(f.firstSeen)}</span>` +
              `<a class="finding-jump iocchain-desc" data-fid="${escAttr(f.findingId)}" title="Jump to this finding">${esc(f.title)}</a>` +
              `<span class="iocchain-tag">${esc(f.severity)}, ${esc(f.status)}</span></div>`,
          )
          .join("")
      : "<div data-safe-style='color:var(--text-muted);font-size:12px'>no findings cite this IOC yet</div>";
    const extractionCaveat = chain.extractionAuthoritative
      ? `<small data-safe-style="color:var(--accent)">(linked — a real source-event reference, not a guess)</small>`
      : `<small data-safe-style="color:var(--text-muted)">(approximate — matched by value, not a stored link)</small>`;
    // Shown once under the rows when any of them carries a caveat, so the analyst reads WHY before
    // concluding the tool attributed the value to the wrong record.
    const gapNote = chain.extraction.some((e) => e.valueHidden || e.count > 1)
      ? `<div data-safe-style="color:var(--text-muted);font-size:11px;margin-top:3px">A timeline event can stand for many collapsed records and shows the first one's text; long records are also cut short when stored. Open the source artifact for the exact record.</div>`
      : "";
    bodyEl.innerHTML =
      `<div class="explain-section"><strong>Extraction — events this IOC was seen in ${extractionCaveat}</strong>${extractionRows}${truncNote}${gapNote}</div>` +
      `<div class="explain-section"><strong>Enrichment — threat-intel lookups</strong>${enrichRows}</div>` +
      `<div class="explain-section"><strong>Findings citing this IOC</strong>${findingRows}</div>` +
      `<div data-safe-style="color:var(--text-muted);font-size:11px;margin-top:6px">Playbook references aren't tracked yet — playbook tasks don't carry IOC links.</div>`;
  }

  // Collapsible "Evidence" disclosure under a finding (derived client-side, no extra request):
  // evidence (screenshot artifacts), Supporting events (the forensic events that back it — built in
  // render() from each event's relatedFindingIds, click to jump to the timeline row), and Supporting
  // IOCs (the finding's own related IOCs plus any IOC value referenced by a backing event). Returns
  // "" when there's nothing to show, so a bare finding gets no empty toggle.
  // Numbered, clickable citation footnotes for the forensic events an AI response names as its
  // supporting evidence (issue #222). Reused by Findings, Ask-the-case, and Explain Event so every
  // AI-cited response looks and behaves the same way; clicking a number jumps to that timeline row
  // (reuses the existing .ev-jump / jumpToEvent delegated-click mechanism — no new wiring needed).
  function citeEvents(ids) {
    const list = Array.from(new Set((ids || []).map(String).filter(Boolean)));
    if (!list.length) return "";
    const caseId = document.getElementById("caseId").value.trim();
    return list
      .map(
        (id, i) =>
          `<a class="ev-jump cite-badge" href="${escAttr(eventDeepLink(caseId, id))}" data-evid="${escAttr(id)}" title="Jump to event ${escAttr(id)} in the timeline">[${i + 1}]</a>`,
      )
      .join(" ");
  }
  // Lookup tables for findingEvidenceDetails, built once per list instead of once per finding: a case
  // with 80 findings rebuilt them 80 times on every redraw. Keyed on the array itself, which the page
  // replaces and never edits in place. Two rows can share an IOC id; the first one wins, as before.
  const iocLookups = new WeakMap();
  function iocLookup(iocs) {
    const list = iocs || [];
    const known = iocLookups.get(list);
    if (known) return known;
    const byId = new Map();
    for (const i of list) if (!byId.has(i.id)) byId.set(i.id, i);
    const made = { byVal: new Map(list.map((i) => [String(i.value).trim().toLowerCase(), i.value])), byId };
    iocLookups.set(list, made);
    return made;
  }
  const eventLookups = new WeakMap();
  function eventLookup(events) {
    const list = events || [];
    const known = eventLookups.get(list);
    if (known) return known;
    const made = new Map(list.map((e) => [String(e.id), e]));
    eventLookups.set(list, made);
    return made;
  }
  // Builds the inner rows for a finding's evidence panel: confidence reasoning, supporting
  // IOCs, evidence files, and the cited-event timeline (each cited event's own timestamp +
  // description, not just a bare "[1][2][3]" footnote list — the footnote still appears, but
  // as a jump link at the end of that event's own line). citeIds is the finding's own list of
  // cited event ids (may reference events outside suppEventsByFinding's back-link set, so this
  // looks each one up in DfirState.lastFt() directly rather than only the passed-in `events`).
  function findingEvidenceDetails(
    f,
    caseId,
    screenshots,
    events,
    iocs,
    citeIds,
  ) {
    const rows = [];
    if (f.confidenceReason) {
      rows.push(
        `<div class="fev-row"><span class="fev-k">Confidence</span><span class="fev-v">${f.confidence !== undefined ? esc(String(f.confidence)) + "% — " : ""}${esc(f.confidenceReason)}</span></div>`,
      );
    }
    // Grounding/corroboration (investigation-guidance #6): flag an ungrounded finding prominently, else
    // show the tools/hosts/intel rollup so a single-source claim is visibly distinguishable from a
    // multi-tool one.
    if (f.ungrounded) {
      rows.push(
        `<div class="fev-row"><span class="fev-k">Grounding</span><span class="fev-v" data-safe-style="color:var(--badge-danger-text);font-weight:600">⚠️ no cited evidence — treat as a hypothesis, not a fact (confidence capped)</span></div>`,
      );
    } else if (f.corroboration) {
      const c = f.corroboration;
      // One record read by two parsers is one observation (#3203); older findings carry no count.
      const independent = c.independentTools ?? c.distinctTools;
      const parts = [
        `${c.distinctTools} tool${c.distinctTools === 1 ? "" : "s"}${independent >= c.distinctTools ? "" : independent === 1 ? " (1 record)" : ` (${independent} independent)`}`,
        `${c.distinctHosts} host${c.distinctHosts === 1 ? "" : "s"}`,
      ];
      if (c.intelSources > 0) parts.push("intel ✓");
      if (c.graphLinked) parts.push("graph-linked");
      // Issue #61 provenance signals, shown as badges with plain-English tooltips: KEV-linked
      // (actively exploited) and tool-confirmed (a tool adjudicated it) are positive; unconfirmed-lead
      // (raw collection, no verdict) is a caution. Titles are static, safe HTML — not user data.
      const corroborated =
        independent >= 2 ||
        c.intelSources > 0 ||
        c.graphLinked ||
        c.kevLinked;
      const huntCaution =
        c.huntArtifactOnly && c.intelSources === 0 && !c.kevLinked;
      const badges = [];
      if (c.kevLinked)
        badges.push(
          `<span title="A CVE in this finding is on CISA's Known Exploited Vulnerabilities (KEV) list — confirmed exploited in the wild. Counts as independent corroboration.">🎯 KEV</span>`,
        );
      if (c.verdictFirst)
        badges.push(
          `<span title="Backed by at least one tool-adjudicated detection (a graded alert), not just raw collected data.">⚑ tool-confirmed</span>`,
        );
      if (huntCaution)
        badges.push(
          `<span title="Rests only on raw collected artifacts that no tool flagged — an unconfirmed lead to triage, not a confirmed detection. Confidence capped at 55.">🐇 unconfirmed lead</span>`,
        );
      const suffix = !huntCaution && !corroborated ? " — uncorroborated" : "";
      const warn = huntCaution || !corroborated;
      const badgeHtml = badges.length ? " / " + badges.join(" / ") : "";
      rows.push(
        `<div class="fev-row"><span class="fev-k">Corroboration</span><span class="fev-v"${warn ? ' data-safe-style="color:var(--badge-warning-text)"' : ""}>${esc(parts.join(" / "))}${badgeHtml}${esc(suffix)}</span></div>`,
      );
    }
    const { byVal, byId: iocById } = iocLookup(iocs);
    const vals = new Set();
    for (const id of f.relatedIocs || []) {
      const ioc = iocById.get(id);
      if (ioc) vals.add(ioc.value);
    }
    for (const e of events)
      for (const v of [e.sha256, e.md5, e.srcIp, e.dstIp, e.path]) {
        if (!v) continue;
        const hit = byVal.get(String(v).trim().toLowerCase());
        if (hit) vals.add(hit);
      }
    if (vals.size)
      rows.push(
        `<div class="fev-row"><span class="fev-k">Supporting IOCs</span><span class="fev-v fev-iocs">${[...vals].map((v) => esc(v)).join(", ")}</span></div>`,
      );
    const evFiles = Array.from(new Set((screenshots || []).filter(Boolean)));
    if (caseId && evFiles.length) {
      // evidenceFileRef (js/dashboard-fragments.js) links only what the evidence route can serve
      // and shows any other source, such as a streamed collection's zip:member, as text (#3365).
      const links = evFiles
        .map((fn) => evidenceFileRef(caseId, fn, 'class="ev-jump"'))
        .join(" · ");
      rows.push(
        `<div class="fev-row"><span class="fev-k">Evidence files</span><span class="fev-v">${links}</span></div>`,
      );
    }
    const ids = Array.from(
      new Set((citeIds || []).map(String).filter(Boolean)),
    );
    if (ids.length) {
      const byId = eventLookup(DfirState.lastFt());
      const items = ids
        .map((id, i) => {
          const e = byId.get(id);
          const ts = e
            ? esc(e.timestamp || "(undated)")
            : "(not in current scope)";
          const desc = e
            ? esc(
                String(e.description || "")
                  .replace(
                    /\s*\[corroborated by \d+ sources?:[^\]]*\]\s*$/i,
                    "",
                  )
                  .replace(/\s*\[more\]$/, ""),
              )
            : esc(id);
          return (
            `<div class="fev-tl-item"><span class="fev-tl-time">${ts}</span><span class="fev-tl-desc">${desc}</span>` +
            `<a class="ev-jump fev-tl-cite" href="${escAttr(eventDeepLink(caseId, id))}" data-evid="${escAttr(id)}" title="Jump to this event in the timeline">[${i + 1}]</a></div>`
          );
        })
        .join("");
      rows.push(
        `<div class="fev-row"><span class="fev-k">Cited events</span><span class="fev-v"><div class="fev-timeline">${items}</div></span></div>`,
      );
    }
    return rows.join("");
  }
  // The IOC's provenance mark ("mentioned", "client-reported", …) or undefined, read from the
  // case state the page already holds (#1474). Cached as a Map keyed on the state OBJECT: a
  // page with thousands of IOCs renders one badge per row, and an O(n) scan per row would make
  // the panel quadratic. The map is rebuilt only when DfirState.lastState() is a new object,
  // which is the only time a mark can change.
  let iocMarkState = null;
  let iocMarkById = new Map();
  function iocProvenanceMarkOf(iocId) {
    const state =
      typeof DfirState !== "undefined" && DfirState.lastState
        ? DfirState.lastState()
        : null;
    if (!state) return undefined;
    if (state !== iocMarkState) {
      iocMarkState = state;
      iocMarkById = new Map();
      for (const i of state.iocs || []) {
        if (i && i.id && i.provenance) iocMarkById.set(i.id, i.provenance);
      }
    }
    return iocMarkById.get(iocId);
  }
  // "⊕ N" corroboration badge for an IOC seen by 2+ tools (mirrors the forensic-timeline badge).
  //
  // A `mentioned` IOC (#1459 hash, #1461 network) was read out of free text, and the import/merge
  // invariant means it had no structured sighting — so every event that "contains" its value is
  // one that merely mentions it. Two tools parsing the same script block is not two sightings.
  // Those draw a neutral "↗ N" chip instead, and the title says what it is (#1474).
  function iocCorroBadge(iocId) {
    const src = iocMetaOwned(iocSourcesSlot, iocSourcesById)[iocId];
    if (!src || src.length < 2) return "";
    const list = escAttr(src.join(", "));
    if (iocProvenanceMarkOf(iocId) === "mentioned") {
      return ` <span title="Referenced in events from ${src.length} sources: ${list} — not corroboration; the value was read out of free text" data-safe-style="background:transparent;color:var(--text-muted);border:1px solid var(--text-muted);border-radius:4px;padding:0 5px;font-size:10px;font-weight:bold">↗ ${esc(src.length)}</span>`;
    }
    return ` <span title="Corroborated by ${src.length} sources: ${list}" data-safe-style="background:var(--success-bg);color:var(--sev-low);border:1px solid var(--success-border);border-radius:4px;padding:0 5px;font-size:10px;font-weight:bold">⊕ ${esc(src.length)}</span>`;
  }

  // Beacons, evidence gaps, playbook match and ATT&CK mitigations moved to
  // js/dashboard-derived-panels.js (#415 tier 3). No initializer to guard, so without this the
  // file going missing would be SILENT: the facade stubs their names to no-ops — which is what
  // keeps the refresh fan-out alive — and a no-op panel looks exactly like a panel with nothing
  // to show. DfirFacade.stubbed records which names the facade had to fill in, so asking it is
  // how a module with no entry point of its own still gets to say it is gone.

  // Timeline Gaps (#83) moved to js/dashboard-timeline-gaps.js (#415 tier 3). No initializer.
  // Memory Next Steps (#101) moved to js/dashboard-memory-next-steps.js (#415 tier 3).

  // ---- what renderIocs asks ----
  // Feeds the "⊕ 2+/3+ src" lens and Signal-only, which treat 2+ as corroboration. A mention
  // corroborates nothing, so a `mentioned` IOC answers 0 and drops out of both (#1474). This is
  // a real zero from a present function; the page's `_iocCorrob` defaults to a non-excluding
  // value only when this function is ABSENT (see the header comment), and that contract holds.
  // #3259: the count is the tools that saw the value INDEPENDENTLY (/ioc-risk; one record read by
  // two parsers is one, #3244), clamped to the tool names /ioc-sources lists: the two read
  // different event sets, and the clamp only ever under-claims. Until /ioc-risk lands, or from an
  // older server, it is the tool-name count.
  function iocCorroborationCount(iocId) {
    if (iocProvenanceMarkOf(iocId) === "mentioned") return 0;
    const named = (iocMetaOwned(iocSourcesSlot, iocSourcesById)[iocId] || []).length;
    const risk = iocMetaOwned(iocRiskSlot, iocRisk)[iocId];
    const independent = risk && risk.independentTools;
    return typeof independent === "number" && Number.isFinite(independent)
      ? Math.max(0, Math.min(independent, named))
      : named;
  }
  // Provenance + risk, applied together. Returns the list unchanged when neither is engaged.
  function applyIocProvenanceFilters(list) {
    let out = list;
    if (iocProvenanceFilter !== "all")
      out = out.filter((i) => iocProvenanceOf(i.id) === iocProvenanceFilter);
    if (riskIocsFilter > 0)
      out = out.filter((i) => iocRiskRankOf(i.id) >= riskIocsFilter);
    return out;
  }
  function iocProvenanceFiltersActive() {
    return iocProvenanceFilter !== "all" || riskIocsFilter > 0;
  }
  function iocChainFor(iocId) {
    return iocMetaOwned(iocProvenanceChainSlot, iocProvenanceChains)[iocId];
  }

  // The persisted risk-filter choice, and the facade probe below.
  function initIocProvenance() {
    try {
      riskIocsFilter =
        parseInt(localStorage.getItem("dfir.risk.iocs") || "0", 10) || 0;
    } catch {}
    // THE PROBE HAS TO RUN HERE, not at module load, which is where it used to sit. The facade is
    // ten module tags further down the page, so `window.DfirFacade` was always undefined then, the
    // guard was always false, and the notice could never appear -- a feature reporting its own
    // absence, silently absent itself. The page calls this initializer after every module, which is
    // the first moment the answer exists. Found by the load-order gate, #482.
    if (window.DfirFacade && window.DfirFacade.filled.includes("loadBeacons")) {
      dfirFeatureUnavailable(
        "Beacons, evidence gaps, playbook match and mitigations",
      );
    }
  }

  // ---- what the controls set ----
  // The provenance buttons live in the page's delegated click block and the risk <select> in
  // dashboard-search-scope.js. Both are dispatch plumbing; the state is this feature's.
  function setIocProvenanceFilter(value) {
    iocProvenanceFilter = value || "all";
  }
  function setRiskIocsFilter(value) {
    const v = Number(value);
    riskIocsFilter = v >= 2 && v <= 4 ? v : 0;
    try {
      localStorage.setItem("dfir.risk.iocs", String(riskIocsFilter));
    } catch {}
    return riskIocsFilter;
  }
  function riskIocsFilterValue() {
    return riskIocsFilter;
  }
  // The provenance lens the analyst picked — read by the IOC pager's filter key (#1649).
  function iocProvenanceFilterValue() {
    return iocProvenanceFilter;
  }

  window.initIocProvenance = initIocProvenance;
  window.iocCorroborationCount = iocCorroborationCount;
  window.applyIocProvenanceFilters = applyIocProvenanceFilters;
  window.iocProvenanceFiltersActive = iocProvenanceFiltersActive;
  window.iocChainFor = iocChainFor;
  window.setIocProvenanceFilter = setIocProvenanceFilter;
  window.setRiskIocsFilter = setRiskIocsFilter;
  window.riskIocsFilterValue = riskIocsFilterValue;
  window.iocProvenanceFilterValue = iocProvenanceFilterValue;
  window.loadIocSources = loadIocSources;
  window.scheduleIocSourcesReload = scheduleIocSourcesReload;
  window.loadIocProvenance = loadIocProvenance;
  window.scheduleIocProvenanceReload = scheduleIocProvenanceReload;
  window.loadIocProvenanceChains = loadIocProvenanceChains;
  window.scheduleIocProvenanceChainReload = scheduleIocProvenanceChainReload;
  window.flushDeferredIocProvenanceReloads = flushDeferredIocProvenanceReloads;
  window.loadIocRisk = loadIocRisk;
  window.scheduleIocRiskReload = scheduleIocRiskReload;
  window.iocProvenanceOf = iocProvenanceOf;
  window.iocClientReportedChip = iocClientReportedChip;
  window.iocProvenanceBadge = iocProvenanceBadge;
  window.iocRiskRankOf = iocRiskRankOf;
  window.iocRoleOf = iocRoleOf;
  window.iocRiskBadge = iocRiskBadge;
  window.iocCorroBadge = iocCorroBadge;
  window.iocChainChip = iocChainChip;
  window.openIocChainPanel = openIocChainPanel;
  window.findingEvidenceDetails = findingEvidenceDetails;
  window.citeEvents = citeEvents;
})();
