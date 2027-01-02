// render() — the page's central redraw — extracted from dashboard.html (issue #415, tier 3).
//
// THIS IS NOT A FEATURE EXTRACTION, and it does not follow the facade's usual contract. Every
// other module here can go missing and cost one panel. render() has 17 call sites in the page
// and is called by 24 of the other modules; if it is absent the dashboard shows nothing.
//
// So render is deliberately NOT stubbed by js/dashboard-facade.js. A stub would return quietly
// and leave the analyst looking at an empty or stale dashboard with no indication — which is
// the one thing the facade's rule forbids: a stub may replace work, never evidence. Instead the
// facade detects it missing AT LOAD, before any call, and says so. Every call site in the page
// is guarded so the failure is one visible message rather than 24 console errors.
//
// The trade this makes is explicit: an inline script cannot fail to load and a module can, so
// this adds a failure mode the page did not have. It is here because #415's target requires it,
// and the mitigation is that the new failure is loud and immediate rather than silent.
(function () {
  "use strict";

  // A dismissed finding (e.g. a confirmed false positive) keeps its ORIGINAL severity as an audit
  // trail — see the matching getEffectiveSeverity() in companion/src/analysis/stateTypes.ts, which
  // this mirrors for the browser (a plain <script>, so it can't import the TS module directly). Sort
  // order and the min-severity floor must use this, never f.severity directly, or a dismissed
  // Critical false positive keeps outranking genuine open findings in a "Critical and above" view.
  function effectiveSev(f) {
    return f.status === "dismissed" ? "Info" : f.severity;
  }

  // "Other commands in this session" (#1594): quiet commands no finding names, noted by synthesis on
  // the closest finding. Only entries whose row is in the visible (scoped, FP-filtered) timeline.
  // The first 12 are spelled out; the full text of each sits in the title.
  const SESSION_COMMANDS_SHOWN = 12;
  function sessionCommandsLine(f, visibleIds) {
    const shown = (f.sessionCommands || []).filter((c) => visibleIds.has(c.eventId));
    if (!shown.length) return "";
    const items = shown.slice(0, SESSION_COMMANDS_SHOWN).map((c) => {
      const when = String(c.timestamp || "").replace("T", " ").slice(0, 19);
      return `<span title="${escAttr(`${c.timestamp} on ${c.host}: ${c.text}`)}">${esc(when)} <code>${esc(c.text)}</code></span>`;
    });
    // Plus the notes the synthesis itself capped (#1683); a number, never attacker text.
    const more = shown.length - items.length + Math.max(0, Math.floor(Number(f.sessionCommandsMore) || 0));
    return (
      `<span class="finding-session-commands" data-safe-style="display:block;font-size:11px;color:var(--text-muted)">` +
      `Other commands in this session: ${items.join(" · ")}${more > 0 ? ` · and ${more} more in the timeline` : ""}</span>`
    );
  }

  // #4012: the Entra ID Protection risk of the accounts a finding or an answer names, set by synthesis.
  function identityRiskHtml(item) {
    return (item.identityRisk || [])
      .map((l) => `<span class="identity-risk" data-safe-style="display:block;font-size:11px;color:var(--text-muted)">${esc(l)}</span>`)
      .join("");
  }

  // #3620: the collection plan and the KEV entry points read the server on EVERY render(), and ~25
  // panels call render() when their data lands — a case open put four copies of each read on the
  // wire at once, outside the page's four-lane cap, and an analyst's click waited behind them. They
  // now read through the cap, one read per panel in flight plus one trailing read after the last
  // render, so the final paint is unchanged. Guarded: both ship as their own script files, and
  // without the cap module (a cached old copy) they run directly, as before.
  // With no case open the panel only hides itself and reads nothing, so it runs directly.
  function renderLatest(key, fn) {
    const api = window.DfirCaseLoadProgress;
    const caseId = ((document.getElementById("caseId") || {}).value || "").trim();
    if (caseId && api && typeof api.runLatestPanelReload === "function") api.runLatestPanelReload(key, caseId, fn);
    else fn();
  }

  function render(rawState) {
    // Ignore a state response/WS push for a case the analyst has already left (#174) — otherwise
    // a slow response for an abandoned case load can silently overwrite the case now on screen.
    //
    // NO ACTIVE CASE COUNTS AS "LEFT", which is why the null check on activeCaseId is not here.
    // Cancelling a case load clears it, and the guard has to reject on that: with `activeCaseId &&`
    // in front, a null read as "nothing to compare against" made the guard PERMISSIVE at exactly
    // the moment it was most needed — every case-scoped state would have painted onto a dashboard
    // the analyst had just emptied. A state carrying no caseId at all is still rendered; only a
    // state that names a case nobody is looking at is dropped.
    if (rawState && rawState.caseId && rawState.caseId !== activeCaseId) return;
    // Keep the raw state FIRST — this is the page's ONLY writer of lastState, and every
    // `if (DfirState.lastState()) render(...)` refresh is a silent no-op until it has run once.
    DfirState.setLastState(rawState);
    const clockNote = document.getElementById("clockAlignNotice"); // the server could not align clocks, and says why
    if (clockNote) (clockNote.textContent = rawState?.clockAlignmentNotice || ""), (clockNote.style.display = clockNote.textContent ? "block" : "none");
    const progress = window.DfirCaseLoadProgress;
    if (progress && progress.redrawPainted) progress.redrawPainted(); // this redraw shows what a waiting one would
    if (typeof renderCollectionPlan === "function") renderLatest("collectionPlan", renderCollectionPlan);
    if (typeof renderKevEntryPoints === "function") renderLatest("kevEntryPoints", renderKevEntryPoints); // #3598, fire-and-forget like the collection plan // fire-and-forget (it reads the plan from the server). Guarded: it ships as its own separate script file, and a ReferenceError here aborted the whole of render() — into a bare `catch {}` on case load and into an uncaught ws.onmessage on every state push.
    const state = DfirScope.project(rawState);
    // The three AI-prose panels — Executive Summary, Attack Path, Narrative Timeline — render
    // through proseHtml (js/dashboard-fragments.js): escaped paragraphs inside a .prose container,
    // rather than one unbroken block of text at full page width. The RAW text stays on the element
    // as data-raw because the narrative editor loads it back into its textarea, and reading
    // .textContent off the paragraphs would silently drop every paragraph break the split added.
    // The Executive Summary adds a fact strip and the known-vs-unknown ledger around the same prose
    // (execSummaryHtml, js/dashboard-fragments.js); the other two panels stay prose only.
    document.getElementById("summary").innerHTML = execSummaryHtml(state);
    // Steps / Hosts tabs when the path reads as steps (attackPathHtml, js/dashboard-attack-path.js);
    // plain prose otherwise.
    // The empty-state sentence goes around attackPathHtml, never through it: that function parses
    // its input into steps, and a placeholder has no business being parsed as an attack (#1766).
    document.getElementById("attackerPath").innerHTML = state.attackerPath
      ? attackPathHtml(state.attackerPath, state.forensicTimeline, attackPathStoredView())
      : emptyStateHtml("No attack path yet — run Synthesize.");
    // Hosts marked out of scope get a label (#3436, js/dashboard-oos-filter.js). Guarded: its own file.
    if (typeof paintAttackPathOos === "function") paintAttackPathOos();
    // data-raw keeps "—" as the editor's "nothing written yet" value; only the view shows the
    // empty-state sentence (narrativeViewHtml), so the sentence can never be edited or saved (#1765).
    const narrative = state.narrativeTimeline || "—";
    const narrativeView = document.getElementById("narrativeView");
    narrativeView.dataset.raw = narrative;
    // A time rail with links into the timeline when the story opens its paragraphs with times
    // (narrativeHtml, js/dashboard-fragments.js); plain prose otherwise.
    narrativeView.innerHTML = narrativeViewHtml(narrative, state.forensicTimeline);
    // Analyst edits (#3215): "Edited by …" and any newer AI version waiting beside the analyst's text.
    // Guarded: js/dashboard-analyst-edits.js is its own file, and render() must survive its absence.
    const edits = state.analystEdits || {};
    const noteFor = (section, mark, text) =>
      typeof sectionEditNoteHtml === "function" ? sectionEditNoteHtml(section, mark, text) : "";
    const pathNote = document.getElementById("attackPathEditNote");
    if (pathNote) pathNote.innerHTML = noteFor("attack-path", edits.attackerPath, state.attackerPath);
    const narrNote = document.getElementById("narrativeEditNote");
    if (narrNote) narrNote.innerHTML = noteFor("narrative", edits.narrativeTimeline, state.narrativeTimeline);

    // Theme tokens, not hex (#2492): the label text must stay readable in the light theme.
    const PRIO = {
      critical: "var(--c-ff5c5c)",
      high: "var(--c-ff9f43)",
      medium: "var(--c-ffd93b)",
      low: "var(--c-6bcb77)",
    };

    // Structured collection directives (investigation-guidance #8, phase 3): render a one-click
    // Deploy for a collect target on a KNOWN case host when Velociraptor is configured, else a
    // copyable manual-collection line. Host is matched on its short name (mirrors the server's
    // shortHost) against the case's observed assets, so a hallucinated hostname never gets a button.
    const shortHostJs = (v) =>
      String(v || "")
        .toLowerCase()
        .replace(/^https?:\/\//, "")
        .split(/[\/:?]/)[0]
        .split(".")[0];
    const knownHostKeys = new Set(
      (state.forensicTimeline || [])
        .map((e) => shortHostJs(e.asset))
        .filter(Boolean),
    );
    const collectDirectiveHtml = (c) => {
      if (!c || !c.host) return "";
      const what = c.logSource || c.artifact || "";
      const summary =
        `collect ${esc(what)}${what ? " " : ""}from ${esc(c.host)}` +
        (c.expectedOutcome ? ` — expected: ${esc(c.expectedOutcome)}` : "");
      // #3312: the window rides on the button; if the helper is missing, a windowed request is not
      // offered as one click (it would collect all time) and the rest of the page still renders.
      const collectWindowAttrs = typeof veloCollectWindowAttrs === "function" ? veloCollectWindowAttrs(c) : null;
      const windowOk = collectWindowAttrs !== null || !(c.windowStart && c.windowEnd);
      const deployable = veloEnabled && windowOk && knownHostKeys.has(shortHostJs(c.host));
      const btn = deployable
        ? `<button class="collect-deploy" data-host="${escAttr(c.host)}" data-artifact="${escAttr(c.artifact || "")}" data-logsource="${escAttr(c.logSource || "")}"${collectWindowAttrs || ""} title="Launch this collection on ${escAttr(c.host)} via Velociraptor">⬇ Collect on ${esc(c.host)}</button>`
        : `<span class="collect-manual" title="${veloEnabled ? "Host not seen in this case — collect manually" : "Velociraptor API not configured — collect manually"}">manual collection</span>`;
      // #3231: the request key mirrors the server's collectRequestKey (host|source plus the window),
      // so the status slot and Copy request find this directive's entry in /collect-requests.
      const key =
        `${String(c.host).trim().toLowerCase()}|${String(c.logSource || c.artifact || "").trim().toLowerCase()}` +
        (c.windowStart && c.windowEnd ? `|${c.windowStart}|${c.windowEnd}` : "");
      const copy = `<button type="button" class="collect-copy-request" data-collect-key="${escAttr(key)}" title="Copy this request as plain text for someone outside the tool (claim, target, log or artifact, UTC window, importable format)">Copy request</button>`;
      const status = `<span class="collect-window-status" data-collect-key="${escAttr(key)}"></span>`;
      return `<span class="collect-directive"><span class="collect-what">${summary}</span> ${btn} ${copy} ${status}</span>`;
    };

    const ns = state.nextSteps || [];
    document.getElementById("nextSteps").innerHTML = ns.length
      ? ns
          .map((s) => {
            const color = PRIO[s.priority] || "var(--c-9aa4b2)";
            return (
              `<div class="step-row" data-safe-style="--step-color:${color}">` +
              `<span class="step-priority">${esc(String(s.priority || "").toUpperCase())}</span> ${esc(s.action)}${watsonMarkHtml("next_step", s.id, s) || ""}` +
              // Immediate FP cascade (#12): this step advanced a finding just marked false positive.
              (s.staleReSynth
                ? ` <span class="stale-badge" title="A finding this step relied on was marked false positive — press AI Re-synthesize to refresh it.">⏳ stale — press Re-synthesize</span>`
                : "") +
              (s.rationale
                ? `<span class="step-rationale">${esc(s.rationale)}</span>`
                : "") +
              (s.pointer
                ? `<span class="step-pointer">→ ${esc(s.pointer)}</span>`
                : "") +
              collectDirectiveHtml(s.collect) +
              `</div>`
            );
          })
          .join("")
      : "<div data-safe-style='color:var(--text-muted)'>Not assessed yet — run Synthesize.</div>";

    const QSTATUS = {
      answered: "Answered",
      partial: "Partial",
      unknown: "Unknown",
      unanswerable: "Not answerable with available data",
    };
    const kq = state.keyQuestions || [];
    // #3215: the question whose inline answer editor is open renders the editor in place of its answer.
    const canEdit = typeof questionEditHtml === "function" && typeof questionEditorOpen === "function";
    const questionEditing = (q) => canEdit && questionEditorOpen(q.id);
    document.getElementById("keyQuestions").innerHTML = kq.length
      ? kq
          .map((q) => {
            const st = QSTATUS[q.status] ? q.status : "unknown";
            return (
              `<div class="qrow" data-question-id="${escAttr(q.id)}">` +
              `<div class="q-head">${commentChip("question", q.id)} ${tagChip("question", q.id)}` +
              (q.pinned
                ? ` <span class="icon-pinned" title="Pinned">${ICON_PIN}</span>`
                : "") +
              // #2681: a system-made coverage check is marked, so it never reads as an analyst's question.
              (q.coverageGap
                ? ` <span class="q-system" title="Made by DFIR Companion, not by an analyst or the AI: a grouped burst hid command lines the synthesis never read. It marks a coverage gap, not a finding.">System check</span>`
                : "") +
              ` <span class="q-status q-status-${st}">${QSTATUS[st]}</span> <strong>${esc(q.question)}</strong>` +
              (canEdit && !q.coverageGap && !questionEditing(q) ? ` ${questionEditHtml(q)}` : "") +
              // Immediate FP cascade (#12): a finding that backed this answer was just marked false
              // positive; the answer was neutralized now and the next Re-synthesize recomputes it (#1599).
              (q.staleReSynth
                ? ` <span class="stale-badge" title="A finding this answer relied on was marked false positive — this answer was cleared; press AI Re-synthesize to recompute it.">⏳ stale — press Re-synthesize</span>`
                : "") +
              `</div>` +
              (questionEditing(q)
                ? questionEditHtml(q)
                : st === "unknown" && /^\s*(unknown)?\s*$/i.test(q.answer || "")
                  ? "" // the status already says "Unknown"
                  : `<span class="q-answer">${esc(q.answer || "unknown")}</span>`) +
              (typeof questionEditNoteHtml === "function" ? questionEditNoteHtml(q) : "") +
              identityRiskHtml(q) +
              // Contradiction badge (investigation-guidance #3): the negative answer conflicts with
              // ATT&CK-tagged events in the timeline — flag it so a wrong "no" is never read as settled.
              (q.contradicted &&
              q.contradicted.techniques &&
              q.contradicted.techniques.length
                ? ` <span class="q-contradicted" data-safe-style="color:var(--badge-danger-text);font-weight:600" title="The timeline contains events tagged ${esc(q.contradicted.techniques.join(", "))} that contradict this negative answer — review before concluding.">⚠️ contradicted by timeline (${esc(q.contradicted.techniques.join(", "))})</span>`
                : "") +
              (q.pointer
                ? `<span class="q-pointer">→ ${esc(q.pointer)}</span>`
                : "") +
              (q.status !== "answered" && q.status !== "unanswerable" ? collectDirectiveHtml(q.collect) : "") +
              `</div>`
            );
          })
          .join("")
      : "<div data-safe-style='color:var(--text-muted)'>Not assessed yet — run Synthesize.</div>";
    // #3231: fill each directive's coverage status (guarded: a separate script file).
    if (typeof refreshCollectRequests === "function") refreshCollectRequests(state.caseId);

    // Uncertainty ledger (#73): analytical-safety separation of known / inferred / speculated /
    // unknown, so an inferred conclusion is never read as a confirmed fact. Weakest status first —
    // speculated/unknown surface at the top where the open risk is.
    const UNC_META = {
      confirmed: {
        label: "Confirmed",
        color: "var(--c-6bcb77)",
        desc: "directly evidenced",
      },
      inferred: {
        label: "Inferred",
        color: "var(--c-ffd93b)",
        desc: "deduced from indirect evidence",
      },
      speculated: {
        label: "Speculated",
        color: "var(--c-ff9f43)",
        desc: "plausible guess, little evidence",
      },
      unknown: { label: "Unknown", color: "var(--c-9aa4b2)", desc: "no basis yet" },
    };
    const UNC_ORDER = { speculated: 0, unknown: 1, inferred: 2, confirmed: 3 };
    const unc = (state.uncertainties || [])
      .slice()
      .sort((a, b) => (UNC_ORDER[a.status] ?? 9) - (UNC_ORDER[b.status] ?? 9));
    document.getElementById("uncertainties").innerHTML = unc.length
      ? unc
          .map((u) => {
            const m = UNC_META[u.status] || UNC_META.unknown;
            return (
              `<div class="step-row" data-safe-style="--step-color:${m.color}">` +
              `<span class="step-priority" title="${esc(m.desc)}">${esc(m.label)}</span> <strong>${esc(u.topic)}</strong>` +
              (u.basis
                ? `<span class="step-rationale">Basis: ${esc(u.basis)}</span>`
                : "") +
              (u.gap
                ? `<span class="step-pointer">Gap → ${esc(u.gap)}</span>`
                : "") +
              `</div>`
            );
          })
          .join("")
      : "<div data-safe-style='color:var(--text-muted)'>Not assessed yet — run Synthesize.</div>";

    renderIocs(state.iocs || []);
    lastIocs = state.iocs || [];

    // Already scope-projected above (events + findings/IOCs/MITRE consistently).
    // Then hide events the client confirmed as a false positive (preserved in state; just
    // not shown here and excluded from synthesis — un-mark restores them).
    const fpIds = fpEventIdSet();
    const ft = (state.forensicTimeline || []).filter(
      (e) => !fpIds.has(String(e.id).trim().toLowerCase()),
    );
    // Aggregate each finding's evidence from the events that back it: synthesis-made
    // findings carry no sourceScreenshots themselves, but their events do.
    const evByFinding = {};
    const suppEventsByFinding = {}; // finding id -> the forensic events that back it (for the support rows)
    for (const e of ft) {
      for (const fid of e.relatedFindingIds || []) {
        (evByFinding[fid] = evByFinding[fid] || []).push(
          ...(e.sourceScreenshots || []),
        );
        (suppEventsByFinding[fid] = suppEventsByFinding[fid] || []).push(e);
      }
    }
    DfirState.setLastFt(ft);
    const ftIds = new Set(ft.map((e) => e.id)); // session-command notes show only for visible rows (#1594)
    const ftById = new Map(ft.map((e) => [e.id, e])); // a finding's own commands (#4153)
    const loadedIds = new Set((rawState.forensicTimeline || []).map((e) => e.id));
    renderTimelineEvents(ft);
    renderKillChain(ft);
    toggleMemNextSteps(ft); // show the Memory Next Steps panel only when Volatility/Rekall evidence exists (#101)
    if (typeof hasPhases === "function" && hasPhases()) renderPhases(); // refresh expansion details against the new timeline

    const openThreads = state.openThreads.filter((t) => t.status === "open");
    const closedThreads = state.openThreads.filter(
      (t) => t.status === "closed",
    );
    document.getElementById("openThreads").innerHTML =
      openThreads
        .map(
          (t) =>
            `<div class="thread-row"><span class="thread-dot thread-dot-open"></span>${commentChip("thread", t.id)} ${tagChip("thread", t.id)} <span class="thread-id">${esc(t.id)}</span> ${esc(t.description)}</div>`,
        )
        .join("") ||
      "<div data-safe-style='color:var(--text-muted)'>No open threads</div>";
    document.getElementById("closedThreads").innerHTML = closedThreads.length
      ? `<div data-safe-style='margin-top:8px;color:var(--sev-low)'>Closed (${closedThreads.length}):</div>` +
        closedThreads
          .map(
            (t) =>
              `<div class="thread-row thread-row-closed"><span class="thread-dot thread-dot-closed"></span><span class="thread-id">${esc(t.id)}</span> ${esc(t.description)}</div>`,
          )
          .join("")
      : "";
    // Drop findings just confirmed false-positive immediately, client-side — don't wait for the
    // background AI re-synthesis (which can take many seconds) to actually remove them from state.
    const fpMarks = fpFindingMarks();
    const notFp = fpMarks.length
      ? (state.findings || []).filter(
          (f) => !isFindingFalsePositive(f.title, fpMarks, f.id),
        )
      : state.findings || [];
    // Rabbit-hole grouping (investigation-guidance #13): leads (connected/undetermined) first, then
    // Parked (unrelated-but-real), then Possible rabbit holes (disconnected) — so guidance sinks
    // findings with no causal link to the attack path below the real leads. Severity orders within each.
    const relRank = (f) =>
      f.relevance === "disconnected"
        ? 2
        : f.relevance === "unrelated-but-real"
          ? 1
          : 0;
    const sorted = [...notFp].sort(
      (a, b) =>
        relRank(a) - relRank(b) ||
        SEV.indexOf(effectiveSev(a)) - SEV.indexOf(effectiveSev(b)),
    );
    const minConf =
      parseInt(document.getElementById("confFilter").value, 10) || 0;
    // Finding-origin lenses: hide the deterministic backfills (f-auto-*, f-gap-*) so the panel
    // shows only what AI synthesis concluded. Read once per render, like minConf above.
    const hideAuto = document.getElementById("hideAutoFindings").checked;
    const hideGap = document.getElementById("hideGapFindings").checked;
    const activeDashView = DfirState.activeView(); // read once; this function consults it three times
    // Corroboration lens (#35): a finding's sources are the union of its supporting events' tools.
    const _findingCorrob = (f) => {
      if (DfirTimelineView.corrobFindings() <= 1) return true;
      const srcs = new Set();
      for (const e of suppEventsByFinding[f.id] || [])
        for (const s of e.sources || [])
          if (s && s !== "unknown source") srcs.add(s);
      return srcs.size >= DfirTimelineView.corrobFindings();
    };
    const filtered = sorted.filter(
      (f) =>
        (f.confidence === undefined || f.confidence >= minConf) &&
        (!DfirTimelineView.search() ||
          _findingMatchesSearch(f, DfirTimelineView.search())) &&
        !(
          DfirTimelineView.excludeTerms().length &&
          _findingMatchesExclude(f, DfirTimelineView.excludeTerms())
        ) &&
        _findingCorrob(f) &&
        findingPassesOriginLens(f, hideAuto, hideGap) &&
        viewMeetsMinSev(effectiveSev(f)),
    ); // dashboard-view severity floor (#142), on EFFECTIVE severity — a dismissed Critical false
    // positive must not survive a "Critical and above" view.
    const capped = viewTopN() > 0 ? filtered.slice(0, viewTopN()) : filtered; // view top-N cap
    // Findings count in the title bar — mirrors the timeline's count: total in scope, "N of M" when filtered.
    const findingsCountEl = document.getElementById("findingsCount");
    if (findingsCountEl) {
      const totalFindings = sorted.length;
      const shownFindings = capped.length;
      const findingsFiltering =
        minConf > 0 ||
        !!DfirTimelineView.search() ||
        DfirTimelineView.excludeTerms().length > 0 ||
        DfirTimelineView.corrobFindings() > 1 ||
        hideAuto ||
        hideGap ||
        !!(
          activeDashView &&
          activeDashView.filters &&
          (activeDashView.filters.minSeverity || viewTopN())
        );
      findingsCountEl.textContent = findingsFiltering
        ? `(${shownFindings} of ${totalFindings} findings)`
        : `(${totalFindings} finding${totalFindings !== 1 ? "s" : ""})`;
    }
    const findingAllIds = capped.map((f) => f.id);
    const findingAllSel =
      findingAllIds.length > 0 &&
      findingAllIds.every((id) => DfirSelection.findings.has(id));
    const findingSomeSel = findingAllIds.some((id) =>
      DfirSelection.findings.has(id),
    );
    const findingHeaderRow = capped.length
      ? `<div class="finding-header-row">` +
        `<span data-safe-style="grid-column:1/3;display:flex;align-items:center;gap:6px">` +
        `<input type="checkbox" class="finding-cb" id="findingSelectAll" ${findingAllSel ? "checked" : ""} title="Select / deselect all visible findings" /><label for="findingSelectAll" class="visually-hidden">Select all</label>` +
        `</span>` +
        `<span>Severity</span><span>ID</span><span>Finding</span><span>Confidence</span><span></span>` +
        `</div>`
      : "";
    document.getElementById("findings").innerHTML =
      findingHeaderRow +
        capped
          .map((f) => {
            const evidence = [
              ...(f.sourceScreenshots || []),
              ...(evByFinding[f.id] || []),
            ];
            // Citations (#222): prefer the finding's own relatedEventIds (set by synthesis); fall back
            // to the events that back-link to it via relatedFindingIds for findings persisted before
            // this field existed, so nothing regresses.
            const citeIds =
              f.relatedEventIds && f.relatedEventIds.length
                ? f.relatedEventIds
                : (suppEventsByFinding[f.id] || []).map((e) => e.id);
            // Auto-flagged findings (from a Critical/High artifact row synthesis didn't cover)
            // carry the f-auto- id prefix — badge them so the analyst knows to review/refine. Same
            // predicate the origin lens above uses (isAutoBackfillFinding, dashboard-filters.js)
            // rather than a second f-auto- check of its own — two classifiers for one prefix is how
            // the badge and the lens end up disagreeing if that prefix ever changes.
            const auto = isAutoBackfillFinding(f)
              ? ` <span title="Auto-flagged from a ${esc(f.severity)}-severity artifact row — review and refine" data-safe-style="background:var(--info-bg);color:var(--tag-purple-text);border:1px solid var(--info-border);border-radius:4px;padding:0 6px;font-size:10px">AUTO</span>`
              : "";
            // Confidence meter: same high/mid/low tiering as the old badge, now a small bar + %.
            let confMeter = "";
            if (f.confidence !== undefined) {
              const cls =
                f.confidence >= 80
                  ? "conf-high"
                  : f.confidence >= 50
                    ? "conf-mid"
                    : "conf-low";
              const barColor =
                cls === "conf-high"
                  ? "var(--sev-low)"
                  : cls === "conf-mid"
                    ? "var(--help-icon-color)"
                    : "var(--badge-danger-text)";
              const confTitle =
                `AI confidence: ${f.confidence}%` +
                (f.confidenceReason ? ` — ${f.confidenceReason}` : "");
              confMeter = `<span class="fcbar" title="${escAttr(confTitle)}"><span data-safe-style="width:${f.confidence}%;background:${barColor}"></span></span><span class="fcpct">${f.confidence}%</span>`;
            }
            const isSelFinding = DfirSelection.findings.has(f.id);
            const evidenceBody = findingEvidenceDetails(
              f,
              state.caseId,
              evidence,
              suppEventsByFinding[f.id] || [],
              state.iocs,
              citeIds,
            );
            const hasEvidence = !!evidenceBody;
            // A plain <button>, not a native <summary> — <details> hides ALL non-summary children
            // (via content-visibility, not a simple display:none you can override) whenever it's
            // closed, which would blank out the checkbox/severity/id/title too, not just the
            // evidence panel. Toggling is handled by the delegated .finding-chevron click handler.
            const chevron =
              `<button type="button" class="finding-chevron" data-fev-toggle="${escAttr(f.id)}" title="Expand evidence"${hasEvidence ? "" : " disabled"}>` +
              `<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 3l5 5-5 5"/></svg></button>`;
            const tagPillsHtml = tagPills("finding", f.id);
            // Rabbit-hole detection (investigation-guidance #13): a chip that names the finding's relation
            // to the main attack path. 'disconnected' = possible rabbit hole (with the "look for" chip);
            // 'unrelated-but-real' = parked (a genuine but separate issue). Leads carry no chip (default).
            let relChip = "";
            if (f.relevance === "disconnected") {
              relChip = ` <span class="rel-chip rel-rabbit" title="${escAttr(f.relevanceDiscriminator || "No causal link to the main attack path — verify before chasing.")}">🕳️ possible rabbit hole — verify before chasing</span>`;
            } else if (f.relevance === "unrelated-but-real") {
              relChip = ` <span class="rel-chip rel-parked" title="Genuine activity, but not part of this incident's attack path — parked.">🅿️ parked — real but unrelated</span>`;
            }
            relChip += findingSimulationChip(f);
            return (
              `<div class="finding${isSelFinding ? " finding-selected" : ""}" data-fid="${escAttr(f.id)}">` +
              chevron +
              `<input type="checkbox" class="finding-cb finding-row-cb" data-fid="${escAttr(f.id)}" ${isSelFinding ? "checked" : ""} title="Select finding" />` +
              `<span class="finding-sev-cell sev-${esc(f.severity)}"><span class="fsq"></span>${esc(f.severity)}</span>` +
              `<span class="finding-id-cell" title="${escAttr(f.id)}">${esc(f.id)}</span>` +
              `<span class="finding-main-cell">` +
              `<span class="finding-title"><strong>${esc(f.title)}</strong>${auto}${relChip}${watsonMarkHtml("finding", f.id, f) || ""}</span>` +
              `<span class="finding-desc" title="${escAttr(f.description)}">${esc(f.description)}</span>` +
              identityRiskHtml(f) +
              (typeof findingCommandsHtml === "function" ? findingCommandsHtml(citeIds, ftById, loadedIds) : "") +
              sessionCommandsLine(f, ftIds) +
              (tagPillsHtml
                ? `<span class="finding-tagline">${tagPillsHtml}</span>`
                : "") +
              `</span>` +
              `<span class="finding-conf-cell">${confMeter}</span>` +
              `<span class="finding-actions-cell">${findingWorkflowControls(f.id)} ${findingOutcomeControls(f.id, f)} ${commentChip("finding", f.id)} ${tagAddBtn("finding", f.id)} ${pinBtn(f.id)} ${sigmaExportChip(f.id)} ${sigmaCompileChip(f.id)}${typeof containmentCheckChip === "function" ? " " + containmentCheckChip(f.id) : ""} ${ticketPushChips(f.id)} ${fpBtn("finding", f.title, f.title, f.id)}</span>` +
              (typeof containmentCheckPanel === "function" ? containmentCheckPanel(f.id) : "") +
              (hasEvidence
                ? `<div class="finding-evidence-body" id="fev-${escAttr(f.id)}">${evidenceBody}</div>`
                : "") +
              `</div>`
            );
          })
          .join("") ||
      (DfirTimelineView.search() && sorted.length > 0
        ? `<span data-safe-style="color:var(--text-muted)">No findings match the filter.</span>`
        : minConf > 0 && sorted.length > 0
          ? `<span data-safe-style="color:var(--text-muted)">No findings above ${minConf}% confidence.</span>`
          : activeDashView &&
              (viewFilters().minSeverity || viewTopN()) &&
              sorted.length > 0
            ? `<span data-safe-style="color:var(--text-muted)">No findings match the “${esc(activeDashView.name)}” view filter.</span>`
            : sorted.length > 0
              ? emptyStateHtml("No findings match the current filters.")
              : (rawState.findings || []).length > 0
                ? emptyStateHtml("No findings in the current view — the scope or false-positive marks hide them.")
                : emptyStateHtml("No findings yet."));
    const findingSelAllEl = document.getElementById("findingSelectAll");
    if (findingSelAllEl && findingSomeSel && !findingAllSel)
      findingSelAllEl.indeterminate = true;
    updateFindingBulkBar();
    // Investigation Log = state.timeline (import / AI notes) + analyst quick-action audit lines
    // (durable comments tagged with the quick-actions audit mark), merged chronologically.
    // The literal fallback is deliberate: if dashboard-ioc-quick-actions.js fails to load the
    // buttons go away, but audit lines already in the case must still show up here.
    const _auditMark =
      (typeof qaAuditMark === "function" ? qaAuditMark() : null) || "⚑";
    const _logRows = state.timeline.map((t) => ({
      ts: t.timestamp,
      html: esc(countText(t.description)),
    }));
    eachCommentList((list) =>
      list.forEach((c) => {
        if (typeof c.text === "string" && c.text.indexOf(_auditMark) === 0) {
          const who = c.author
            ? ` <span data-safe-style="color:var(--text-muted)">— ${esc(c.author)}</span>`
            : "";
          _logRows.push({ ts: c.createdAt, html: esc(c.text) + who });
        }
      }),
    );
    _logRows.sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
    document.getElementById("timeline").innerHTML =
      _logRows
        .map(
          (r) =>
            `<div class="log-row"><span class="log-time">${esc(r.ts)}</span><span>${r.html}</span></div>`,
        )
        .join("") || emptyStateHtml("No imports or AI notes yet.");
    // MITRE is completed HERE, from the events this view is actually showing — `ft` is the
    // scope-projected timeline minus the ones the analyst dismissed — rather than read from a
    // stored aggregate. The client mirror of the server's eventTechniques.ts (#893). Nothing is
    // persisted, so a dismissal takes effect on the next render and un-marking restores the
    // technique, with no merge and no healing pass in between.
    //
    // THE FINDINGS ARGUMENT IS `notFp`, NOT `state.findings`, and that is the whole of #917. The
    // findings panel a few hundred lines up already renders `notFp` — the list with the
    // just-confirmed false positives dropped — and the server derives MITRE in that same order,
    // withEventTechniques(applyFalsePositive(...)) in reports/reportWriter.ts. Passing the raw list
    // here left a technique whose only support was a finding the analyst had confirmed benign
    // sitting in this panel while the report and every server-side export had already dropped it,
    // until a background re-synthesis happened to land. Pinned by dashboardMitreParity.test.ts.
    // The fourth argument is the server's own id -> name map, carried on the state payload
    // Without it a row appended from an event id showed the bare "T1490" here while
    // the report and every server-side export showed "Inhibit System Recovery".
    const mitreRows = deriveMitreRows(notFp, ft, state.mitreTechniques, state.techniqueNames);
    // An empty case says so (#1767); a scoped view that only hides techniques must not tell the
    // analyst to import evidence the case already holds. The Matrix view shows the same line.
    const mitreEmptyHtml = () =>
      emptyStateHtml(
        DfirScope.isEmpty()
          ? "No techniques yet — import evidence or run Synthesize."
          : "No techniques in the current scope.",
      );
    // The List view, unchanged. The Matrix view (#1764) draws from the SAME rows, so the two views
    // never disagree, and calls this back whenever the analyst's switch says List. With the matrix
    // module missing, the List is all there is.
    const renderMitreList = () => {
      document.getElementById("mitre").innerHTML =
        mitreRows
          .map(
            (m) =>
              `<div class="mitre-row">${mitreLinks([m.id])} <span>${esc(m.name)}</span><span class="mitre-findings">${esc(m.findingIds.join(", "))}</span></div>`,
          )
          .join("") || mitreEmptyHtml();
    };
    if (window.DfirMitreMatrix) {
      window.DfirMitreMatrix.renderPanel({
        rows: mitreRows,
        findings: notFp,
        ft,
        renderList: renderMitreList,
        emptyHtml: mitreRows.length ? "" : mitreEmptyHtml(),
      });
    } else renderMitreList();
    renderPinned(); // pinned-strip titles resolve against the just-rendered findings (#220)
  }

  // For a list that just landed: while a case is opening, the lists that land together share one
  // redraw (js/redraw-coalescer.js); at any other time it redraws at once.
  // The state is read when the redraw runs, so a live push in between is never painted over.
  function renderSoon() {
    if (!DfirState.lastState()) return;
    share(() => render(DfirState.lastState()));
  }
  function share(draw, part) {
    const api = window.DfirCaseLoadProgress;
    if (api && typeof api.redrawSoon === "function") api.redrawSoon(draw, part);
    else draw();
  }
  // The same for a list that changes only the IOC list, or only the timeline.
  function renderIocsSoon() {
    if (!DfirState.lastState()) return;
    share(() => renderIocs(DfirScope.project(DfirState.lastState()).iocs || []), "iocs");
  }
  function renderTimelineSoon() {
    if (!DfirState.lastFt()) return;
    share(() => renderTimelineEvents(DfirState.lastFt()), "timeline");
  }

  window.render = render;
  window.renderSoon = renderSoon;
  window.renderIocsSoon = renderIocsSoon;
  window.renderTimelineSoon = renderTimelineSoon;
})();
