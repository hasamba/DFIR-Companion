// "Now" investigator cockpit (#375) — extracted from dashboard.html (issue #415, tier 3).
//
// Third block freed by correctly measuring the spine. Its 440-line banner read as core machinery
// because render() — 251 lines, the page's central redraw — sat at the end of it. The cockpit
// itself is 187 lines with zero escapes, and was untouchable only by association.
//
// render() stays in the page under its own banner. It is called from the state path, the websocket
// handler and a dozen features; moving it is a different change from moving features out, and one
// that needs a decision rather than a recipe.
//
// "Story so far" (#1487, #1493) renders in dashboard-cockpit-story.js — cockpitStoryHtml and the
// brief live there; the story's click handlers stay here with the panel table they route through.
(function () {
  "use strict";

  // The server composes this from the case's existing findings, hypotheses, contradictions,
  // collection directives, jobs and change metadata. Rendering stays deliberately dumb: no
  // client-side scoring that could disagree between investigators.
  // The fourth field is the box's width, chosen so every row of the 12-column grid fills edge to
  // edge: "wide" is half a row, "" a third, "row" the whole row on wide screens (half below 1100px,
  // where every box is half). leads+changes | hypotheses+steps+contradictions | gaps+activity |
  // blockers. Change one width and re-add the row it sits in, or the right edge goes ragged again.
  const COCKPIT_GROUPS = [
    [
      "leads",
      "Active leads",
      "No active leads yet — import or assess evidence to establish one.",
      "wide",
    ],
    [
      "changes",
      "Since your last review",
      "Nothing new since your last review.",
      "wide",
    ],
    [
      "hypotheses",
      "Open hypotheses",
      "No open hypotheses need attention.",
      "",
    ],
    [
      "steps",
      "Next recommended step",
      "No recommended step yet — synthesis writes the playbook after each import.",
      "",
    ],
    [
      "contradictions",
      "Contradictions & uncertainty",
      "No material contradictions are currently recorded.",
      "",
    ],
    [
      "gaps",
      "Evidence gaps & next collections",
      "No outstanding collection gap is recorded.",
      "wide",
    ],
    [
      "activity",
      "Running / failed work",
      "No imports or analyses are running or failed.",
      "wide",
    ],
    [
      "blockers",
      "Report-readiness blockers",
      "The case is ready for report preparation.",
      "row",
    ],
  ];

  function cockpitGroupHtml(key, label, empty, width) {
    const cards =
      (lastCockpit && lastCockpit.sections && lastCockpit.sections[key]) || [];
    const ready =
      key === "blockers" &&
      lastCockpit &&
      lastCockpit.readiness &&
      lastCockpit.readiness.ready;
    const body = cards.length
      ? cards.map((card) => cockpitCardHtml(card, false)).join("")
      : ready
        ? `<div class="now-ready">✓ ${esc(empty)}</div>`
        : `<div class="now-empty">${esc(empty)}</div>`;
    return `<div class="now-group${width ? ` now-${width}` : ""}"><div class="now-group-head">${esc(label)}<span class="now-group-count">${cards.length}</span></div>${body}</div>`;
  }

  // #3239: the latest published handoff as a SHARED baseline — the same list for every analyst,
  // beside the personal "Since your last review". Absent (older server) or null → nothing shown.
  const HANDOFF_KIND_LABEL = {
    "finding-new": "New finding",
    "finding-changed": "Finding changed",
    "finding-gone": "Finding no longer in the case",
    "status-change": "Status changed",
    "owner-change": "Owner changed",
    "question-answered": "Question answered",
    "question-unanswerable": "Question marked unanswerable",
    "question-reopened": "Question reopened",
    "question-new": "New open question",
    "collection-arrived": "Requested collection arrived",
    import: "Evidence imported",
  };
  function cockpitHandoffHtml(h) {
    if (!h) return "";
    const items = (h.items || [])
      .map(
        (i) =>
          `<article class="now-card"><div class="now-card-title"><strong>${esc(HANDOFF_KIND_LABEL[i.kind] || i.kind)}${i.reversal ? " (reversal)" : ""}: ${esc(i.title)}</strong></div><div class="now-card-summary">${esc(i.detail)}</div></article>`,
      )
      .join("");
    const more = h.count > (h.items || []).length ? `<div class="now-empty">… and ${esc(String(h.count - h.items.length))} more on the Handoff Brief.</div>` : "";
    const body = items || `<div class="now-empty">Nothing changed since this handoff.</div>`;
    return `<div class="now-group now-full"><div class="now-group-head">Since the last handoff — ${esc(h.publishedBy || "analyst")}, ${esc(cockpitAge(h.publishedAt))}<span class="now-group-count">${esc(String(h.count || 0))}</span></div>${body}${more}<div class="now-workspaces"><button data-act="cockpitWorkspace" data-panel="sec-handoff" data-checkpoint="${escAttr(h.id || "")}">Open this handoff</button></div></div>`;
  }

  function renderCockpit(snapshot) {
    const { generatedAt: _generatedAt, readStartedAt: _readStartedAt, ...stableSnapshot } = snapshot;
    const signature = JSON.stringify(stableSnapshot);
    const unchanged =
      lastCockpit &&
      lastCockpit.caseId === snapshot.caseId &&
      signature === lastCockpitRenderSignature;
    lastCockpit = snapshot;
    if (unchanged) return;
    lastCockpitRenderSignature = signature;
    const body = document.getElementById("cockpitBody");
    const phase = document.getElementById("cockpitPhase");
    const reviewMeta = document.getElementById("cockpitReviewMeta");
    if (!body || !snapshot) return;
    const friendlyPhase =
      {
        triage: "Triage",
        "active-investigation": "Active investigation",
        "report-preparation": "Report preparation",
      }[snapshot.phase] || snapshot.phase;
    if (phase) phase.textContent = friendlyPhase;
    if (reviewMeta) {
      const reviewed = snapshot.lastReviewedAt
        ? `last reviewed ${cockpitAge(snapshot.lastReviewedAt)}`
        : "not reviewed yet";
      reviewMeta.textContent = `${snapshot.newSinceReview || 0} new · ${reviewed} · ${snapshot.investigator || "analyst"}`;
    }
    const groups = COCKPIT_GROUPS.map((args) => cockpitGroupHtml(...args)).join(
      "",
    );
    const parked = (snapshot.parked || []).length
      ? `<div class="now-group now-full now-parked"><div class="now-group-head">Dismissed / deferred<span class="now-group-count">${snapshot.parked.length}</span></div>${snapshot.parked.map((card) => cockpitCardHtml(card, true)).join("")}</div>`
      : "";
    const workspaces =
      `<div class="now-workspaces"><span>Focused workspaces:</span>` +
      `<button data-act="cockpitWorkspace" data-view="triage" data-panel="sec-timeline">Timeline</button>` +
      `<button data-act="cockpitWorkspace" data-view="hunt-prep" data-panel="sec-playbook">Hunt</button>` +
      `<button data-act="cockpitWorkspace" data-view="deep-dive" data-panel="sec-evidence">Evidence</button>` +
      `<button data-act="cockpitWorkspace" data-view="hunt-prep" data-panel="sec-iocs">Intelligence</button>` +
      `<button data-act="cockpitWorkspace" data-view="report" data-panel="sec-exec">Report</button></div>`;
    // `|| ""`: the facade stubs cockpitStoryHtml to a no-op when its module 404s, and the rest of
    // the cockpit must still paint rather than print "undefined".
    const story = cockpitStoryHtml(snapshot.story) || "";
    body.innerHTML = `${story}${cockpitContainmentHtml(snapshot.containment)}${workspaces}<div class="now-grid">${cockpitHandoffHtml(snapshot.sinceHandoff)}${groups}${parked}</div>`;
    // #3447: label out-of-scope hosts in the story (js/dashboard-oos-filter.js; absent → no labels).
    if (typeof paintNowStoryOos === "function") paintNowStoryOos();
  }

  // #3230: analyst-recorded containment counts, "of N tracked" — never of every host. Absent → nothing.
  function cockpitContainmentHtml(c) {
    if (!c || !c.tracked) return "";
    const pick = (m, keys) => keys.filter((k) => Number(m[k]) > 0).map((k) => `${Number(m[k])} ${k.replace(/-/g, " ")}`).join(", ");
    const hosts = `${c.tracked.hosts} host${Number(c.tracked.hosts) === 1 ? "" : "s"} tracked${c.tracked.hosts ? `: ${pick(c.hosts || {}, Object.keys(c.hosts || {}))}` : ""}`;
    const accounts = `${c.tracked.accounts} account${Number(c.tracked.accounts) === 1 ? "" : "s"} tracked${c.tracked.accounts ? `: ${pick(c.accounts || {}, Object.keys(c.accounts || {}))}` : ""}`;
    const untracked = c.untracked && (c.untracked.hosts || c.untracked.accounts)
      ? ` · not tracked with High/Critical activity: ${Number(c.untracked.hosts)} host${Number(c.untracked.hosts) === 1 ? "" : "s"}, ${Number(c.untracked.accounts)} account${Number(c.untracked.accounts) === 1 ? "" : "s"}`
      : "";
    const recur = c.recurrences ? ` · <b>${Number(c.recurrences)} recurrence flag${Number(c.recurrences) === 1 ? "" : "s"}</b>` : "";
    return `<div class="now-containment" data-safe-style="font-size:12px;margin:4px 0 8px">Containment (analyst-recorded): ${esc(hosts)} · ${esc(accounts)}${esc(untracked)}${recur}</div>`;
  }

  // now-loading holds the rest of the viewport until the snapshot lands (#1791): the cockpit loads
  // after the panels under it have painted, and growing from one line pushed all of them.
  function showCockpitLoading(body) {
    body.innerHTML = `<div class="now-state now-loading">Loading the current decisions…</div>`;
  }

  // Called at page load, before the case connects, when the URL names a case: the static
  // "Connect to or create a case" line is short, and swapping it for the reserved placeholder
  // later would push the panels below it just the same.
  function cockpitShowLoading() {
    const body = document.getElementById("cockpitBody");
    if (body && !lastCockpit) showCockpitLoading(body);
  }

  // #3620: refreshes wait for a lane in the page's request cap now, so two can be answered out of
  // order. An answer (or failure) older than one already painted is dropped. A newer refresh that
  // has not painted does not block an older one: it may have been abandoned (a case switch or a
  // dropped catch-up), and its answer would then never come.
  let cockpitSeq = 0;
  let cockpitPaintedSeq = 0;

  // The reads on their way, and the one check waiting for them (cockpitReadSince). An abandoned read
  // never settles, so an abandonment starts a new set and drops the check; whatever abandoned the
  // reads (a case switch, a reconnect) reads the cockpit itself.
  let cockpitReads = new Set();
  let cockpitCheck = null; // { caseId, since, read }
  if (typeof addEventListener === "function")
    addEventListener("dfir:panel-requests-abandoned", () => {
      cockpitReads = new Set();
      cockpitCheck = null;
    });
  // Run `read` unless the cockpit of this case was read after `since` (both are the server's clock).
  // A read still on its way is waited for: it usually is the answer.
  function cockpitReadSince(caseId, since, read) {
    cockpitCheck = { caseId, since: Date.parse(since), read };
    settleCockpitCheck();
  }
  function settleCockpitCheck() {
    if (!cockpitCheck || cockpitReads.size > 0) return;
    const { caseId, since, read } = cockpitCheck;
    cockpitCheck = null;
    if (caseId !== document.getElementById("caseId").value.trim()) return;
    const at = lastCockpit && lastCockpit.caseId === caseId ? Date.parse(lastCockpit.readStartedAt) : NaN;
    if (!(at > since)) read();
  }

  async function loadCockpit(caseId) {
    const reads = cockpitReads;
    const token = {};
    reads.add(token);
    try {
      await readCockpit(caseId);
    } finally {
      reads.delete(token);
      if (reads === cockpitReads) settleCockpitCheck();
    }
  }
  async function readCockpit(caseId) {
    caseId = caseId || document.getElementById("caseId").value.trim();
    const body = document.getElementById("cockpitBody");
    if (!caseId || !body) return;
    const seq = ++cockpitSeq;
    const hasCurrentSnapshot = lastCockpit && lastCockpit.caseId === caseId;
    if (!hasCurrentSnapshot) showCockpitLoading(body);
    const investigator = investigatorName();
    try {
      const query = investigator
        ? `?investigator=${encodeURIComponent(investigator)}`
        : "";
      const response = await fetch(
        `/cases/${encodeURIComponent(caseId)}/cockpit${query}`,
      );
      const payload = await response.json().catch(() => ({}));
      if (!response.ok)
        throw new Error(payload.error || `HTTP ${response.status}`);
      if (seq < cockpitPaintedSeq || caseId !== document.getElementById("caseId").value.trim()) return;
      cockpitPaintedSeq = seq;
      renderCockpit(payload);
    } catch (err) {
      if (seq < cockpitPaintedSeq || caseId !== document.getElementById("caseId").value.trim()) return;
      if (!hasCurrentSnapshot) {
        body.innerHTML = `<div class="now-state"><strong>Cockpit could not load.</strong> ${esc(err.message || "Unknown error")} <button data-act="cockpitRetry">Retry</button><br><span>Use Import evidence, Findings, Jobs and Report workspaces directly while this is unavailable.</span></div>`;
      } else {
        console.warn(
          "Cockpit refresh failed; keeping the last stable view:",
          err,
        );
      }
    }
  }

  async function cockpitAction(el) {
    const caseId = document.getElementById("caseId").value.trim();
    const cardId = el.dataset.id;
    const action = el.dataset.cockpitAction;
    if (!caseId || !cardId || !action) return;
    let value = "";
    if (
      action === "dismiss" &&
      !confirm(
        "Dismiss this cockpit card? The action remains in the audit history and can be restored from the parked section.",
      )
    )
      return;
    if (action === "defer") {
      const tomorrow = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
      value =
        prompt("Defer until (date/time or ISO timestamp):", tomorrow) || "";
      if (!value) return;
    }
    if (action === "assign") {
      const assignee = prompt("Assign this lead to:", "");
      if (assignee === null) return;
      value = assignee;
    }
    el.disabled = true;
    const send = async () => {
      const response = await fetch(
        `/cases/${encodeURIComponent(caseId)}/cockpit/cards/${encodeURIComponent(cardId)}`,
        {
          method: "PATCH",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ action, actor: investigatorName(), value }),
        },
      );
      const payload = await response.json().catch(() => ({}));
      if (!response.ok)
        throw new Error(payload.error || `HTTP ${response.status}`);
    };
    try {
      // #3295: an assign writes the finding workflow store too, so it waits its turn in the same
      // queue as every other workflow write — a bulk assign still running cannot overwrite it.
      if (
        action === "assign" &&
        typeof window.queueFindingWorkflowWrite === "function"
      )
        await window.queueFindingWorkflowWrite(send);
      else await send();
      await loadCockpit(caseId);
      if (action === "pin" || action === "unpin") loadPins(caseId);
      if (action === "assign") {
        loadFindingWorkflow(caseId);
        loadHypotheses(caseId);
      }
    } catch (err) {
      alert(`Cockpit action failed: ${err.message}`);
      el.disabled = false;
    }
  }

  // Cockpit panel key → the view that shows it and the section to reveal. One table for the card
  // targets (cockpitOpenTarget) and the story links (cockpitStoryOpen), so the two cannot drift.
  const COCKPIT_PANELS = {
    findings: ["lead", "sec-findings"],
    hypotheses: ["deep-dive", "sec-hypotheses"],
    questions: ["lead", "sec-questions"],
    uncertainties: ["deep-dive", "sec-uncertainties"],
    timeline: ["triage", "sec-timeline"],
    playbook: ["hunt-prep", "sec-playbook"],
    "super-timeline": ["deep-dive", "sec-super-timeline"],
    summary: ["lead", "sec-exec"],
    "attack-path": ["lead", "sec-attack-path"],
    "evidence-gaps": ["lead", "sec-evidence-gaps"],
    report: ["report", "sec-case-details"],
  };

  function cockpitRevealPanel(panelKey) {
    const [viewId, sectionId] = COCKPIT_PANELS[panelKey] || [];
    const view = DASHBOARD_VIEWS.find((item) => item.id === viewId);
    if (view) applyDashboardView(view, { persist: true, rerender: true });
    if (sectionId) setTimeout(() => revealSection(sectionId), 0);
  }

  function cockpitOpenTarget(el) {
    if (!lastCockpit) return;
    const cards = [
      ...Object.values(lastCockpit.sections || {}).flat(),
      ...(lastCockpit.parked || []),
    ];
    const card = cards.find((item) => item.id === el.dataset.id);
    if (!card || !card.target) return;
    const target = card.target;
    if (target.panel === "import") {
      document.getElementById("importBtn").click();
      return;
    }
    if (target.panel === "jobs") {
      document.getElementById("jobsBadge").click();
      return;
    }
    // Deliberately NOT in COCKPIT_PANELS: those entries switch the analyst into
    // another view first, and the duplicate-host panel is reachable from the one they are already
    // in — it is data-gated, and its own module opens the gate. Sending them to Analyst to answer a
    // yes/no question would throw away the cockpit they are working in.
    if (target.panel === "host-duplicates") {
      revealHostDuplicates();
      return;
    }
    cockpitRevealPanel(target.panel);
    if (target.findingId) setTimeout(() => jumpToFinding(target.findingId), 0);
    else if (target.hypothesisId)
      setTimeout(() => jumpToHypothesis(target.hypothesisId), 0);
    else if (target.questionId)
      setTimeout(() => jumpToQuestion(target.questionId), 0);
    else if (target.eventId) setTimeout(() => jumpToEvent(target.eventId), 0);
  }

  // A stage card filters the forensic timeline to exactly that stage's events. The section is
  // revealed first so a profile that hides the timeline still shows the filtered rows. The view's
  // severity floor and the ⊕ corroboration lens stay on (#1658); the filter chip counts the rows
  // they hold back, so a stage card's count and the rows shown can differ (#2065).
  function cockpitStoryStage(el) {
    const stages =
      (lastCockpit && lastCockpit.story && lastCockpit.story.stages) || [];
    const stage = stages.find((item) => item.tactic === el.dataset.tactic);
    if (!stage || !(stage.eventIds || []).length) return;
    revealSection("sec-timeline");
    filterTimelineToEventIds(stage.eventIds, `${stage.tactic} stage`);
  }

  function cockpitStoryOpen(el) {
    cockpitRevealPanel(el.dataset.panel);
  }

  // A card's finding opens the Findings panel on that finding, the way a cockpit card target does.
  function cockpitStoryFinding(el) {
    cockpitRevealPanel("findings");
    setTimeout(() => jumpToFinding(el.dataset.id), 0);
  }

  function cockpitWorkspace(el) {
    const view = DASHBOARD_VIEWS.find((item) => item.id === el.dataset.view);
    if (view) applyDashboardView(view, { persist: true, rerender: true });
    if (el.dataset.panel) setTimeout(() => revealSection(el.dataset.panel), 0);
    // #3239: the handoff card opens the checkpoint it names, with its full since-handoff list.
    const caseId = document.getElementById("caseId").value.trim();
    if (el.dataset.checkpoint && caseId && typeof window.openHandoffCheckpoint === "function")
      window.openHandoffCheckpoint(caseId, el.dataset.checkpoint);
  }

  function cockpitJumpEvent(eventId) {
    const view = DASHBOARD_VIEWS.find((item) => item.id === "triage");
    if (view) applyDashboardView(view, { persist: true, rerender: true });
    setTimeout(() => jumpToEvent(eventId), 0);
  }

  async function markCockpitReviewed() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    const btn = document.getElementById("cockpitReviewBtn");
    btn.disabled = true;
    try {
      const response = await fetch(
        `/cases/${encodeURIComponent(caseId)}/cockpit/review`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ investigator: investigatorName() }),
        },
      );
      const payload = await response.json().catch(() => ({}));
      if (!response.ok)
        throw new Error(payload.error || `HTTP ${response.status}`);
      await loadCockpit(caseId);
    } catch (err) {
      alert(`Could not mark the cockpit reviewed: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  }

  // Another case (or none, after a cancel) owns the screen: the last case's header and cards go at
  // once, because the next read waits for a free lane.
  function onCockpitReset(caseId) {
    if (!lastCockpit || caseId === lastCockpit.caseId) return;
    lastCockpit = null;
    for (const id of ["cockpitPhase", "cockpitReviewMeta"]) {
      const line = document.getElementById(id);
      if (line) line.textContent = "";
    }
    const body = document.getElementById("cockpitBody");
    if (!body) return;
    if (caseId) showCockpitLoading(body);
    else body.innerHTML = `<div class="now-state">Connect to or create a case to see the next investigative decisions.</div>`;
  }

  // Refresh and mark-reviewed. Both bind to markup.
  function initCockpit() {
    if (typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function") DfirPanelDefer.onReset(onCockpitReset);
    document
      .getElementById("cockpitRefreshBtn")
      .addEventListener("click", () => loadCockpit());
    document
      .getElementById("cockpitReviewBtn")
      .addEventListener("click", markCockpitReviewed);
  }

  window.initCockpit = initCockpit;
  window.cockpitAction = cockpitAction;
  window.cockpitJumpEvent = cockpitJumpEvent;
  window.cockpitOpenTarget = cockpitOpenTarget;
  window.cockpitStoryFinding = cockpitStoryFinding;
  window.cockpitStoryOpen = cockpitStoryOpen;
  window.cockpitStoryStage = cockpitStoryStage;
  window.cockpitWorkspace = cockpitWorkspace;
  window.loadCockpit = loadCockpit;
  window.cockpitReadSince = cockpitReadSince;
  window.cockpitShowLoading = cockpitShowLoading;
})();
