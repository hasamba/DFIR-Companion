// Host scope & clearance panel.
//
// Answers "what is affected, and how do we know the rest is clean?" — a status board, a ranked list
// of scope GAPS, and a per-host table. The gap list comes first on purpose: a host three compromised
// machines reached that nobody ever collected is the finding here, and it would be invisible at the
// bottom of a 5,000-row table.
//
// Two things this panel must never do, both of which the server already refuses to do:
//   - show a single "% clean" figure. The evidence-scope and fleet numbers have different
//     denominators, and the fleet one is omitted entirely when there is no inventory snapshot.
//   - describe a cleared host as clean. Clearance means "no evidence of compromise was found, given
//     what was collected".
//
// AN IIFE: this feature owns state, and a top-level `let` in a classic script joins the global
// lexical environment (see js/dashboard-state.js). NOT AN ES MODULE — the inline script calls the
// published names below by bare name.
(function () {
  let hostScopeLedger = null;
  let hostScopeLoadSeq = 0; // generation token: only the latest load may mutate the ledger
  let hostScopeLoadCase = null; // which case the latest load belongs to (decides decision reconciliation)
  let hostScopeFilter = "all";
  // Decisions in flight per case (#3344): { count, skipped }. Overlapping decisions share one load
  // generation, so an older response arriving after a newer one would undo it (a reopen overwritten
  // by the out-of-scope answer before it). While another decision for the case is out, a response is
  // not applied; once the last settles, a skipped one means the board reconciles with a fresh load.
  const decisionsInFlight = new Map();
  // #3443: the case whose ledger is painted, and the hosts saving a decision pressed in the panel,
  // keyed "case\nhost" → { settledAt }. A saving host shows "Saving…" until the board reflects its
  // decision: its own applied answer, or a ledger load that started after it settled (seq > settledAt).
  // Until then a press on it neither prompts nor records the decision a second time.
  let ledgerCase = null;
  const savingHosts = new Map();
  const savingKey = (caseId, host) => `${caseId}\n${host}`;
  // #3449: the submission id of a decision whose answer was lost, keyed like savingHosts →
  // { to, submissionId }. Pressing the same action on that host again is the retry and reuses the
  // id, so the server records it once. Forgotten on any definite answer, when a painted board shows
  // it landed, on a different action for the host, and when another case's board loads — a stale id
  // would make a later genuine repeat of the same call silently disappear.
  const pendingSubmissions = new Map();
  const newSubmissionId = () =>
    typeof crypto !== "undefined" && crypto.randomUUID
      ? crypto.randomUUID()
      : Date.now().toString(36) + Math.random().toString(16).slice(2);

  const STATUS_LABEL = {
    unknown: "Not assessed",
    suspected: "Suspected",
    confirmed: "Confirmed",
    cleared: "Cleared",
    "out-of-scope": "Out of scope",
  };

  const STATUS_ORDER = ["confirmed", "suspected", "unknown", "cleared", "out-of-scope"];

  // Presence is a derived enum, and its raw values sit in a table column next to sentence-case
  // statuses. Capitalisation only — "referenced" and "enrolled-only" are the domain's words and
  // renaming them here would put a second vocabulary in front of the analyst.
  const PRESENCE_LABEL = {
    collected: "Collected",
    referenced: "Referenced",
    "enrolled-only": "Enrolled only",
  };

  function num(n) {
    return Number(n || 0).toLocaleString("en-US");
  }

  // Gap ranking: stale clearances first (a signed assertion the evidence has moved under), then
  // hosts nobody collected, then leads with nothing to analyse, then partial coverage.
  function gapRank(host) {
    if (host.stale) return 0;
    if (host.presence === "referenced") return 1;
    if (host.presence === "enrolled-only") return 2;
    if (host.derivedStatus === "suspected") return 3;
    return 4;
  }

  function gapsOf(ledger) {
    return ledger.hosts
      .filter((h) => h.stale || h.gap)
      .sort((a, b) => gapRank(a) - gapRank(b) || a.name.localeCompare(b.name));
  }

  // #3343: the toolbar search box and exclude chips are the page's GLOBAL filter (the timeline,
  // Findings, IOCs and False Positives already honour them), so a hostname search narrows this
  // panel too. Search is a case-insensitive substring include; an exclude term hides any host it
  // matches. The time range does not apply: a host row has no single timestamp to test.
  // The status board is deliberately NOT filtered — its counts are the case-wide scope figures the
  // reports quote.
  function toolbarFilter() {
    if (typeof DfirTimelineView === "undefined") return { q: "", ex: [] };
    const q = String(DfirTimelineView.search() || "").toLowerCase();
    const ex = (DfirTimelineView.excludeTerms() || [])
      .map((t) => String(t).toLowerCase())
      .filter(Boolean);
    return { q, ex };
  }

  function toolbarFilterActive(f) {
    return Boolean(f.q) || f.ex.length > 0;
  }

  // `names` are the strings a row is matched on: the host name, plus — for a gap row — the
  // collected hosts that named it, so searching a compromised host surfaces what it reached.
  function matchesToolbarFilter(names, f) {
    const hay = names.filter(Boolean).map((n) => String(n).toLowerCase());
    if (f.q && !hay.some((n) => n.includes(f.q))) return false;
    return !f.ex.some((t) => hay.some((n) => n.includes(t)));
  }

  // The board doubles as the table's filter. setHostScopeFilter shipped with nothing on the page
  // able to call it, which left five inert numbers sitting above a table that can run to thousands
  // of rows — a legend where the obvious control belongs.
  function statTile(key, label, count) {
    return (
      `<button type="button" class="hs-stat" data-hs-filter="${escAttr(key)}" ` +
      `aria-pressed="${hostScopeFilter === key ? "true" : "false"}">` +
      `<span class="hs-stat-n">${num(count)}</span>` +
      `<span class="hs-stat-l">${esc(label)}</span></button>`
    );
  }

  function statusBoard(ledger) {
    const c = ledger.counts || {};
    const total = STATUS_ORDER.reduce((sum, k) => sum + Number(c[k] || 0), 0);
    const cells =
      statTile("all", "All hosts", total) +
      STATUS_ORDER.map((k) => statTile(k, STATUS_LABEL[k], c[k])).join("");

    const fleet = ledger.fleet
      ? `<p class="hs-fleet">Evidence collected from <strong>${num(ledger.fleet.collected)}</strong> of ` +
        `<strong>${num(ledger.fleet.enrolled)}</strong> enrolled endpoints ` +
        `(inventory dated ${esc(String(ledger.fleet.snapshotAt).slice(0, 10))}). ` +
        `Enrolled endpoints may not represent the whole estate.</p>`
      : "";

    return `<div class="hs-board">${cells}</div>${fleet}`;
  }

  function nearDuplicateWarnings(ledger) {
    const dupes = ledger.nearDuplicates || [];
    if (!dupes.length) return "";
    const items = dupes
      .map(
        (d) =>
          `<li><code>${esc(d.other)}</code> and <code>${esc(d.canonical)}</code> may be the same host — ` +
          `merge them in the asset graph if so. They are counted separately until you do.</li>`,
      )
      .join("");
    return `<div class="hs-warn"><strong>Possible duplicate hosts</strong><ul>${items}</ul></div>`;
  }

  function gapList(ledger) {
    const all = gapsOf(ledger);
    if (!all.length) return `<p class="hs-empty">No scope gaps.</p>`;
    const f = toolbarFilter();
    const gaps = all.filter((h) => matchesToolbarFilter([h.name, ...(h.referencedBy || [])], f));
    if (!gaps.length) return `<p class="hs-empty">No scope gaps match the current filter.</p>`;
    return `<ol class="hs-gaps">${groupGaps(gaps).map(gapItem).join("")}</ol>`;
  }

  // A reason shared by this many hosts or more folds into one collapsed row. Twenty enrolled-only
  // hosts printed the same sentence twenty times and pushed the rarer reasons out of view; one or
  // two lines of the same reason are not clutter and stay as they are.
  const GAP_FOLD_AT = 3;
  const GAP_PREVIEW = 3;

  function gapReason(h) {
    return String(h.stale ? `clearance needs review — ${h.stale}` : h.gap);
  }

  // Groups keep the rank order: each group sits where its first (highest-ranked) host sat.
  function groupGaps(gaps) {
    const byReason = new Map();
    for (const h of gaps) {
      const why = gapReason(h);
      byReason.set(why, [...(byReason.get(why) || []), h]);
    }
    return [...byReason].map(([why, hosts]) => ({ why, hosts }));
  }

  function gapItem({ why, hosts }) {
    if (hosts.length < GAP_FOLD_AT) {
      return hosts
        .map((h) => `<li><code>${esc(h.name)}</code><span class="hs-why">${esc(why)}</span></li>`)
        .join("");
    }
    const preview = hosts
      .slice(0, GAP_PREVIEW)
      .map((h) => `<code>${esc(h.name)}</code>`)
      .join(", ");
    const more = hosts.length - GAP_PREVIEW;
    const all = hosts.map((h) => `<code>${esc(h.name)}</code>`).join("");
    return (
      `<li class="hs-gap-group"><details><summary>` +
      `<strong class="hs-gap-n">${num(hosts.length)} hosts</strong>` +
      `<span class="hs-why">${esc(why)}</span>` +
      `<span class="hs-gap-preview">${preview}${more > 0 ? ` +${num(more)} more` : ""}</span>` +
      `</summary><div class="hs-gap-hosts">${all}</div></details></li>`
    );
  }

  // The server writes "7 finding(s) reference this host" into the stored criterion; only the screen gets the plural.
  const criterionText = (detail) =>
    String(detail).replace(/(\d+) finding\(s\) reference/g, (_, n) => (n === "1" ? "1 finding references" : `${n} findings reference`));
  function criteriaList(host) {
    const criteria = (host.eligibility && host.eligibility.criteria) || [];
    if (!criteria.length) return "";
    // The tick carries the meaning, so it gets its own element to colour. Inlined in the text it
    // was a glyph in body colour, and a four-line checklist read as four identical lines.
    const items = criteria
      .map(
        (c) =>
          `<li class="${c.met ? "hs-met" : "hs-unmet"}">` +
          `<span class="hs-mark">${c.met ? "✔" : "✖"}</span>` +
          `<span>${esc(criterionText(c.detail))}</span></li>`,
      )
      .join("");
    return `<ul class="hs-criteria">${items}</ul>`;
  }

  // Per-row actions. The reason is REQUIRED for cleared/out-of-scope and the server rejects an
  // empty one, so the prompt is cancelled-safe: no reason, no request.
  function actionsFor(host) {
    const name = escAttr(host.name);
    if (ledgerCase && savingHosts.has(savingKey(ledgerCase, host.name)))
      return `<div class="hs-actions"><button type="button" class="hs-act" disabled aria-busy="true">Saving…</button></div>`;
    const buttons = [];
    if (host.effectiveStatus !== "cleared")
      buttons.push(
        `<button type="button" class="hs-act" data-hs-action="cleared" data-hs-host="${name}" title="Record that no evidence of compromise was found on this host, given the sources collected">Clear…</button>`,
      );
    if (host.effectiveStatus !== "out-of-scope")
      buttons.push(
        `<button type="button" class="hs-act" data-hs-action="out-of-scope" data-hs-host="${name}" title="Mark this host outside the investigation's scope">Out of scope…</button>`,
      );
    // Reopen is offered against any LIVE assertion — cleared and out-of-scope, but also a manual
    // suspected/confirmed escalation, which is equally a decision an analyst may want to retract.
    // Two earlier versions of this gate were wrong in opposite directions: keying on "a decision
    // exists" kept the button on an already-reopened host (a no-op that dirties an append-only log),
    // and narrowing it to the two clearance statuses stranded manual escalations with no way back to
    // automatic. The rule that holds is the server's: `unknown` is a retraction, everything else
    // asserts something, and you can retract exactly what is asserted.
    if (host.decision && host.decision.to !== "unknown")
      buttons.push(
        `<button type="button" class="hs-act" data-hs-action="unknown" data-hs-host="${name}" title="Return this host to its derived status">Reopen</button>`,
      );
    return `<div class="hs-actions">${buttons.join(" ")}</div>`;
  }

  function hostRow(host) {
    const decided = host.decision
      ? `<div class="hs-decision">${esc(STATUS_LABEL[host.decision.to] || host.decision.to)} by ` +
        `${esc(host.decision.analyst)} — ${esc(host.decision.reason)}</div>`
      : "";
    // Chips rather than a comma-joined string: seven tool names on one line pushed every other
    // column narrow, and the run-on read as prose in a cell that holds a set.
    const sources = (host.sources || []).length
      ? host.sources.map((s) => `<span class="hs-src">${esc(s)}</span>`).join("")
      : `<span class="hs-none">—</span>`;
    return (
      `<tr data-host="${escAttr(host.name)}">` +
      `<td class="hs-c-host"><code>${esc(host.name)}</code>${hostFlag(host)}</td>` +
      `<td class="hs-c-status"><span class="hs-badge hs-s-${escAttr(host.effectiveStatus)}">` +
      `${esc(STATUS_LABEL[host.effectiveStatus] || host.effectiveStatus)}</span></td>` +
      `<td class="hs-c-presence">${esc(PRESENCE_LABEL[host.presence] || host.presence)}</td>` +
      `<td class="hs-c-events">${num(host.eventCount)}</td>` +
      `<td class="hs-c-sources">${sources}</td>` +
      `<td class="hs-c-criteria">${criteriaList(host)}${decided}${actionsFor(host)}</td>` +
      `</tr>`
    );
  }

  // The column classes are on the HEADER cells too, and deliberately: the stylesheet sets
  // table-layout:fixed, which reads its widths from the first row and ignores every later one.
  function hostTable(ledger) {
    const byStatus = ledger.hosts.filter(
      (h) => hostScopeFilter === "all" || h.effectiveStatus === hostScopeFilter,
    );
    if (!byStatus.length) return `<p class="hs-empty">No hosts match this filter.</p>`;
    const f = toolbarFilter();
    const rows = byStatus.filter((h) => matchesToolbarFilter([h.name], f));
    if (!rows.length) return `<p class="hs-empty">No hosts match the current filter.</p>`;
    // Nothing is hidden silently: with the toolbar filter active the table says how much it shows.
    const shown = toolbarFilterActive(f)
      ? `<p class="hs-shown">Showing ${num(rows.length)} of ${num(byStatus.length)} hosts.</p>`
      : "";
    return (
      shown +
      `<div class="hs-scroll"><table class="hs-table"><thead><tr>` +
      `<th class="hs-c-host">Host</th><th class="hs-c-status">Status</th>` +
      `<th class="hs-c-presence">Presence</th><th class="hs-c-events">Events</th>` +
      `<th class="hs-c-sources">Sources</th><th class="hs-c-criteria">Clearance criteria</th>` +
      `</tr></thead><tbody>${rows.map(hostRow).join("")}</tbody></table></div>`
    );
  }

  // Pure: the whole panel as a string, so it is testable without a DOM. Order is the contract —
  // gaps above the table.
  function renderHostScope(ledger) {
    if (!ledger) return `<p class="hs-empty">No scope data.</p>`;
    return (
      statusBoard(ledger) +
      nearDuplicateWarnings(ledger) +
      `<h3>Scope gaps</h3>` +
      gapList(ledger) +
      `<h3>Hosts</h3>` +
      hostTable(ledger)
    );
  }

  function paintHostScope() {
    const el = document.getElementById("hostScopeBody");
    if (!el) return;
    el.innerHTML = renderHostScope(hostScopeLedger);
    // Bind here rather than from a page-level init: dashboard.html's inline script is at its size
    // budget, and one delegated listener guarded by a dataset flag is idempotent across repaints.
    if (!el.dataset.hsBound) {
      el.addEventListener("click", onPanelClick);
      el.dataset.hsBound = "1";
    }
  }

  // #3419: why this host needs a look, on the row itself — the gap list's copy of the reason goes the
  // moment the analyst presses Reopen. An out-of-scope host a finding links to is not stale, but the
  // timeline's Hide out-of-scope keeps its events shown, so it says that instead.
  function hostFlag(host) {
    if (host.stale) {
      return ` <span class="hs-stale" title="${escAttr("Needs review: " + host.stale)}">review</span>`;
    }
    if (host.effectiveStatus === "out-of-scope" && host.derivedStatus === "confirmed") {
      const why = "A finding links to this host, so Hide out-of-scope keeps its events shown in the forensic timeline.";
      return ` <span class="hs-stale hs-kept" title="${escAttr(why)}">kept visible</span>`;
    }
    return "";
  }

  // #3230: js/dashboard-containment.js paints the containment block from the same ledger response.
  // A failed or superseded load clears it too, so another case's states never stay on screen.
  function paintContainmentOf(caseId, summary) {
    if (typeof paintContainment === "function") paintContainment(caseId, summary || null);
  }

  // #3344: js/dashboard-oos-filter.js (the forensic timeline's Hide out-of-scope toggle) reads the
  // same ledger response. Fed on every accepted load and decision, null on a failed latest load.
  function feedOutOfScope(caseId, ledger) {
    if (typeof setOutOfScopeHosts === "function") setOutOfScopeHosts(caseId, ledger || null);
  }

  // Until the first answer the body reads "Loading scope…" (dashboard.html): the panel sits in the
  // case-open queue behind slower panels, and a bare "—" there read as empty or broken. A case load
  // stopped before this panel's turn must not keep claiming to load, so on DfirPanelDefer's reset
  // the placeholder becomes the shared "Not loaded" line, and back when the next case opens.
  const LOADING_HTML = `<p class="hs-empty">Loading scope…</p>`;
  function onHostScopeReset(caseId) {
    const el = document.getElementById("hostScopeBody");
    const stopped = typeof DfirPanelDefer !== "undefined" ? DfirPanelDefer.stoppedText : "";
    if (!el || !stopped) return;
    const text = String(el.textContent || "").trim();
    if (caseId === null && text === "Loading scope…") el.innerHTML = `<p class="hs-empty">${esc(stopped)}</p>`;
    else if (caseId !== null && text === stopped) el.innerHTML = LOADING_HTML;
  }
  function listenForReset() {
    if (typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function")
      DfirPanelDefer.onReset(onHostScopeReset); // idempotent
  }
  // #3480: the page calls initHostScope once at load (after dashboard-panel-defer.js and the markup), so a
  // page's FIRST case load stopped before this panel's turn — when loadHostScope never runs — still turns
  // "Loading scope…" into "Not loaded". The loader registers too; onReset dedupes, so that is a no-op.
  function initHostScope() {
    listenForReset();
  }

  async function loadHostScope(caseId) {
    if (!caseId) return;
    listenForReset();
    // A generation token, bumped per load, guards the ledger against out-of-order responses — the
    // same pattern as loadAssetGraph: when the analyst switches cases fast, an older request's
    // late response (success OR failure) must not overwrite or erase the newer case's ledger.
    // And for the LATEST load a failure must CLEAR the ledger and repaint: the per-case resets in
    // js/dashboard-case-connect.js never touch this module's state, so a swallowed failure here
    // kept the PREVIOUS case's clearance board on screen — "Cleared"/"Confirmed" for the wrong
    // case, on the surface analysts use for scoping calls. A transient same-case failure stays
    // harmless: the panel shows the failure until the next successful reload repaints it.
    const seq = ++hostScopeLoadSeq;
    hostScopeLoadCase = caseId;
    // #2854 hidden: load on reveal (after the case-switch reset above). The guard keeps the one-line
    // form every deferred loader shares; the finally tells the timeline's Hide out-of-scope toggle
    // (#3344) that this load was deferred, so it can fetch the ledger itself when the analyst wants it.
    let deferred = true;
    try {
      if (typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.skip("hostScope", caseId)) return;
      deferred = false;
    } finally {
      if (deferred && typeof outOfScopeDeferred === "function") outOfScopeDeferred(caseId);
    }
    try {
      const r = await fetch(`/cases/${encodeURIComponent(caseId)}/host-scope`);
      if (!r.ok) {
        const e = await r.json().catch(() => ({}));
        if (seq !== hostScopeLoadSeq) return; // superseded by a newer load — ignore entirely
        hostScopeLedger = null;
        ledgerCase = null;
        paintContainmentOf(caseId, null);
        feedOutOfScope(caseId, null);
        // 501 means the store is not configured — the default "No scope data." empty state is the
        // honest rendering, not an error. Everything else surfaces: routes/hostScope.ts
        // deliberately 500s with the error message when the ledger file is corrupt (fail-loud),
        // and swallowing that here silenced the design at its last hop.
        if (r.status === 501) {
          paintHostScope();
          return;
        }
        // Null-guarded like paintHostScope: the unit-test harness stubs getElementById to null.
        const el = document.getElementById("hostScopeBody");
        if (el) {
          el.innerHTML = `<p class="hs-empty">Host scope unavailable: ${esc(e.error || "HTTP " + r.status)}</p>`;
        }
        return;
      }
      const ledger = await r.json();
      if (seq !== hostScopeLoadSeq) return; // a stale success must not overwrite the newer case
      hostScopeLedger = ledger;
      ledgerCase = caseId;
      retireSubmissions(caseId, ledger);
      releaseSaving(caseId, (entry) => entry.settledAt !== null && seq > entry.settledAt);
      paintHostScope();
      paintContainmentOf(caseId, ledger.containment); // #3230: the summary rides on the ledger
      feedOutOfScope(caseId, ledger);
    } catch {
      // A panel that cannot load must not take the dashboard down with it — but the LATEST load's
      // network failure still clears and repaints, so a case switch while the companion restarts
      // cannot leave the previous case's clearance decisions on screen.
      if (seq !== hostScopeLoadSeq) return; // superseded by a newer load — ignore entirely
      hostScopeLedger = null;
      ledgerCase = null;
      paintContainmentOf(caseId, null);
      feedOutOfScope(caseId, null);
      const el = document.getElementById("hostScopeBody");
      if (el) {
        el.innerHTML = `<p class="hs-empty">Host scope could not be loaded.</p>`;
      }
    }
  }

  async function decideHostScope(caseId, host, to, reason) {
    await decide(caseId, host, to, reason);
    return true;
  }

  /** Forget pending submission ids of other cases, and of hosts whose painted decision carries it (#3449). */
  function retireSubmissions(caseId, ledger) {
    const hosts = (ledger && ledger.hosts) || [];
    for (const [key, pend] of pendingSubmissions) {
      if (!key.startsWith(`${caseId}\n`)) {
        pendingSubmissions.delete(key);
        continue;
      }
      const row = hosts.find((h) => savingKey(caseId, h.name) === key);
      if (row && row.decision && row.decision.submissionId === pend.submissionId) pendingSubmissions.delete(key);
    }
  }

  /** Forget `key`'s pending submission id if it is still `submissionId` (#3449). */
  function forgetSubmission(key, submissionId) {
    const pend = pendingSubmissions.get(key);
    if (pend && pend.submissionId === submissionId) pendingSubmissions.delete(key);
  }

  /** Free the saving hosts of `caseId` that `done` accepts (#3443). */
  function releaseSaving(caseId, done) {
    for (const [key, entry] of savingHosts) if (key.startsWith(`${caseId}\n`) && done(entry)) savingHosts.delete(key);
  }

  // The decision itself. Resolves { applied, settledAt }: whether this answer was painted, and the
  // load generation when it settled (a load started after that reflects it). A refusal throws with
  // `definite`; a lost answer (network, unreadable body) throws without it: it may have been recorded.
  async function decide(caseId, host, to, reason, submissionId) {
    // Capture the generation token: if a newer ledger load starts while this decision is in
    // flight (a case switch, or a reload), the response's ledger belongs to the superseded state
    // and must not overwrite the newer one — the same rule loadHostScope enforces. The decision
    // itself still landed server-side, so the caller's success flow is unaffected; only the
    // local cache and pane are protected from being repainted with the old case's board.
    const seq = hostScopeLoadSeq;
    const flight = decisionsInFlight.get(caseId) || { count: 0, skipped: false };
    flight.count++;
    decisionsInFlight.set(caseId, flight);
    let ledger;
    try {
      const r = await fetch(
        `/cases/${encodeURIComponent(caseId)}/host-scope/${encodeURIComponent(host)}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(submissionId ? { to, reason, submissionId } : { to, reason }),
        },
      );
      if (!r.ok) {
        // Throw rather than return false: the ledger is append-only and quoted in the report, so a
        // decision that never landed must be SAID — the caller surfaces this, no caller consumed
        // the boolean, and a silent false left the analyst believing their clearance was recorded.
        const e = await r.json().catch(() => ({}));
        // Only a 4xx is a refusal that guarantees nothing was appended; a 5xx can come after the
        // append (the response's own read failed), so its outcome is unknown (#3443).
        throw Object.assign(new Error(e.error || "HTTP " + r.status), { definite: r.status >= 400 && r.status < 500 });
      }
      ledger = await r.json();
    } catch (err) {
      settleDecision(caseId, flight, false);
      throw err;
    }
    const settledAt = hostScopeLoadSeq;
    // #3469: the Now story is built without out-of-scope hosts, so a recorded decision changes it.
    // A quiet refresh (the cockpit keeps its view meanwhile), for the open case only.
    if (typeof loadCockpit === "function" && typeof activeCaseId !== "undefined" && activeCaseId === caseId)
      void loadCockpit(caseId);
    if (!settleDecision(caseId, flight, true)) return { applied: false, settledAt };
    if (seq === hostScopeLoadSeq) {
      hostScopeLedger = ledger;
      ledgerCase = caseId;
      retireSubmissions(caseId, ledger);
      // Every decision of the case has settled and none was skipped: this board reflects them all.
      releaseSaving(caseId, (entry) => entry.settledAt !== null || entry === savingHosts.get(savingKey(caseId, host)));
      paintHostScope();
      feedOutOfScope(caseId, ledger);
      // #3344: offered only on the accepted response; the filter checks the host is hideable.
      if (to === "out-of-scope" && typeof offerHideOutOfScope === "function") offerHideOutOfScope(caseId, host);
    } else if (hostScopeLoadCase === caseId) {
      // A SAME-case reload superseded this response — but that reload's read may predate the
      // append this decision just made, so dropping silently could leave a recorded decision
      // invisible on the board. Reconcile with a fresh load: it takes the latest token, reads
      // post-append state, and wins or loses the token race correctly. A DIFFERENT-case
      // supersession stays dropped — reloading the old case would clobber the new one.
      void loadHostScope(caseId);
    }
    return { applied: seq === hostScopeLoadSeq, settledAt };
  }

  // Counts one decision as settled. True when its response may be applied: no other decision for the
  // case is still out and none was skipped. Otherwise the response is not applied, and the last
  // decision to settle reconciles with a fresh load — unless a different case has taken the panel,
  // where reloading the old case would clobber the new one.
  function settleDecision(caseId, flight, answered) {
    flight.count--;
    if (flight.count > 0) {
      if (answered) flight.skipped = true;
      return false;
    }
    decisionsInFlight.delete(caseId);
    if (!flight.skipped) return answered;
    if (hostScopeLoadCase === caseId) void loadHostScope(caseId);
    return false;
  }

  // DfirTimelineView's `hostScope` painter: the toolbar filter changed, so repaint the loaded
  // ledger — no fetch, the filter is a view over data already here.
  function repaintHostScope() {
    paintHostScope();
  }

  function setHostScopeFilter(status) {
    hostScopeFilter = status || "all";
    paintHostScope();
  }

  // ONE delegated listener on the panel body, bound once. The body's innerHTML is replaced on every
  // repaint, so per-button listeners would be lost each time; delegation survives the repaint and
  // keeps the handler count at one however many hosts a case has.
  function onPanelClick(evt) {
    const target = evt.target && evt.target.closest ? evt.target : null;
    if (!target) return;

    // Filtering is local — no case id, no request, no decision recorded.
    const tile = target.closest("[data-hs-filter]");
    if (tile) {
      setHostScopeFilter(tile.getAttribute("data-hs-filter"));
      return;
    }

    const button = target.closest("[data-hs-action]");
    if (!button) return;
    const host = button.getAttribute("data-hs-host");
    const to = button.getAttribute("data-hs-action");
    if (!host || !to) return;

    // #3443: act on the case whose board is painted, and only while it is still the case on screen.
    const onScreen = String((document.getElementById("caseId") || {}).value || "").trim();
    const caseId = ledgerCase;
    if (!caseId || onScreen !== caseId) return;
    const key = savingKey(caseId, host);
    if (savingHosts.has(key)) return; // already saving: no second prompt, no second decision

    let reason = "";
    if (to === "cleared" || to === "out-of-scope") {
      const asked = prompt(
        to === "cleared"
          ? `Clear ${host}? State what supports it — this is recorded against your name and quoted in the report.`
          : `Mark ${host} out of scope? State why.`,
        "",
      );
      // Cancelled, or an empty reason the server would reject anyway.
      if (asked === null || !asked.trim()) return;
      reason = asked.trim();
    }
    // Failures are surfaced, not swallowed (same convention as hunt-workbench's
    // `void deleteHunt().catch(reportActionError)`): a rejected fetch or a server rejection means
    // the decision never reached the ledger, and the panel is not repainted, so the UI cannot
    // pretend it succeeded.
    // #3449: the same action on this host after a lost answer is the retry — reuse its id. The
    // reason is not compared: a retyped one rarely matches, and if the first landed its reason stands.
    const pend = pendingSubmissions.get(key);
    const submissionId = pend && pend.to === to ? pend.submissionId : newSubmissionId();
    pendingSubmissions.set(key, { to, submissionId });
    const entry = { settledAt: null };
    savingHosts.set(key, entry);
    paintHostScope();
    decide(caseId, host, to, reason, submissionId).then(
      (out) => {
        forgetSubmission(key, submissionId); // answered: recorded once, a later press is a new call
        if (savingHosts.get(key) !== entry) return;
        if (out.applied) savingHosts.delete(key);
        else entry.settledAt = out.settledAt; // freed by the next load that reflects it
        repaintIfShowing(caseId);
      },
      (err) => {
        // A 4xx refusal recorded nothing; a lost answer or a 5xx keeps the id for the retry.
        if (err && err.definite) forgetSubmission(key, submissionId);
        if (savingHosts.get(key) !== entry) return;
        if (err && err.definite) {
          savingHosts.delete(key);
          repaintIfShowing(caseId);
          alert("Could not record decision for " + host + ": " + err.message);
          return;
        }
        // No answer: the server may have appended it. Reload, and keep the host saving until then.
        entry.settledAt = hostScopeLoadSeq;
        if (hostScopeLoadCase === caseId) void loadHostScope(caseId);
        alert(
          "The decision for " + host + " may have been recorded (" + ((err && err.message) || "no answer") +
            "). The board is reloading — check it before pressing again.",
        );
      },
    );
  }

  /** Repaint only while `caseId`'s board is the one shown, so a late answer never covers a newer load. */
  function repaintIfShowing(caseId) {
    if (hostScopeLedger && ledgerCase === caseId && hostScopeLoadCase === caseId) paintHostScope();
  }

  globalThis.renderHostScope = renderHostScope;
  globalThis.loadHostScope = loadHostScope;
  globalThis.decideHostScope = decideHostScope;
  globalThis.setHostScopeFilter = setHostScopeFilter;
  globalThis.repaintHostScope = repaintHostScope;
  globalThis.initHostScope = initHostScope;
})();
