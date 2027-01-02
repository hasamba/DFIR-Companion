// Narrative Timeline — the AI-written case narrative, its editor, and the synthesis metadata strip
// that says which model wrote it and when (#415 tier 3).
//
// IIFE-WRAPPED AS A MATTER OF COURSE. It happens to own no top-level state today, but this is a
// CLASSIC script: any binding added later at this level would join the shared global lexical
// environment and be reachable by name from every other script on the page.
//
// ITS WIRING IS AN INITIALIZER. Four controls — Generate, Edit, Save and Cancel — were bound at
// module scope in the inline block. In a <head> script that queries them before the markup exists
// and binds nothing, silently.
//
// TWO OF THE SIX BINDINGS UNDER THAT BANNER DID NOT COME. importUndoBtn and importRedoBtn call
// doImportUndoRedo, which is declared six hundred lines away and belongs to the import feature.
// They sat between the narrative bindings for no reason other than proximity, and they stay in the
// page with the function they call.
(function () {
  // --- Narrative Timeline -------------------------------------------------------

  // The view is display-formatted prose — escaped paragraphs in a .prose container (proseHtml, in
  // js/dashboard-fragments.js) instead of one full-width block of text.
  //
  // THE RAW TEXT RIDES ALONG IN data-raw, and that is not bookkeeping. The Edit button used to seed
  // its textarea from view.textContent, which is the same string only while the view holds exactly
  // what the server sent. Once the display splits it into paragraphs, textContent concatenates them
  // with nothing between — so an analyst who opened the editor and saved would have written the
  // narrative back with its paragraph boundaries fused. Every writer sets both halves together.
  function setNarrativeView(text) {
    const view = document.getElementById("narrativeView");
    view.dataset.raw = text;
    // narrativeViewHtml shows the empty-state sentence for "—"/blank; data-raw keeps the raw value.
    // Read lastState at the point of use, never cached: callers run after refreshes (#1799).
    view.innerHTML = narrativeViewHtml(text, DfirState.lastState()?.forensicTimeline);
  }

  // Re-read the case after a narrative write so the edit mark and any AI-version note repaint (#3215).
  function narrRefreshState(caseId, live) {
    fetch(`/cases/${caseId}/state`)
      .then((r) => r.json())
      .then((fresh) => live() && typeof render === "function" && render(fresh))
      .catch(() => {});
  }

  function genNarrative() {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    // A hidden dashboard panel must not spend tokens generating AI content (issue #168).
    if (!isSectionVisible("sec-narrative", loadSectionsVis())) return;
    const btn = document.getElementById("genNarrativeBtn");
    const msg = document.getElementById("genNarrativeMsg");
    const editBtn = document.getElementById("editNarrativeBtn");
    // The editor swaps the view out (Edit hides it, Save/Cancel show it again). Generating under an
    // open editor would leave the textarea holding the pre-generate text, and Save would PUT it over
    // the fresh narrative (#2623). Refuse before the fetch: no analyst edit is lost, no tokens spent.
    if (document.getElementById("narrativeView").style.display === "none") {
      msg.textContent = "close the editor (Save or Cancel) before generating";
      return;
    }
    btn.disabled = true;
    // The other order: Edit opened mid-generation would seed the textarea from the OLD text.
    editBtn.disabled = true;
    msg.textContent = "generating… (one AI call)";
    const live = narrLive(caseId);
    fetch(`/cases/${caseId}/narrative`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    })
      .then(async (r) => {
        const d = await r.json().catch(() => ({}));
        // 409 + sectionDisabled: the report's Timeline section (which holds the narrative) is off,
        // so the server skipped the AI call to save tokens (issue #168). Surface why, not a failure.
        if (r.status === 409 && d.sectionDisabled) {
          const e = new Error(d.error || "section disabled");
          e.sectionDisabled = true;
          throw e;
        }
        // A Presidio hold is a question for the analyst, not a failure (#1782).
        if (typeof presidioHold === "function" && presidioHold(r.status, d)) {
          const e = new Error(presidioHoldText("Narrative"));
          e.presidioHold = true;
          throw e;
        }
        // Surface the server's real error (e.g. "Budget limit exceeded", "402 billing") instead of a
        // bare "HTTP 500" — the route returns it in d.error; fall back to the status only when absent.
        if (!r.ok) throw new Error(d.error || "HTTP " + r.status);
        return d;
      })
      .then((d) => {
        if (!live()) return; // #2933: never another case's narrative, nor one from before a cancel
        if (d.error) {
          msg.textContent = "error: " + d.error;
          return;
        }
        // #3961: the model returned no narrative text — the saved one stays, and the line says so.
        if (d.nothingGenerated) {
          msg.textContent = d.message || "the model returned no narrative — the saved narrative is unchanged";
          return;
        }
        // #3215: an edited narrative keeps the analyst's text; the generated one waits beside it.
        msg.textContent = d.aiVersionPending
          ? "kept your edited narrative — the AI version is waiting below it"
          : "generated and saved ✓";
        setNarrativeView(d.narrativeTimeline || "—");
        if (d.aiVersionPending) narrRefreshState(caseId, live); // the "AI has a newer version" note
        setTimeout(() => live() && (msg.textContent = ""), 3000);
      })
      .catch((e) => {
        if (!live()) return;
        msg.textContent = e.sectionDisabled || e.presidioHold
          ? e.message || ""
          : "generate failed: " +
            (e.message || "") +
            " — restart the companion server if this 404s";
      })
      .finally(() => {
        if (!live()) return; // the owner change freed both buttons already
        btn.disabled = false;
        editBtn.disabled = false;
      });
  }

  // #2904: the case whose "what changed" banner is shown, and the newest load. A load for another
  // case hides the previous case's banner at once; only the newest answer for the case on screen paints.
  function synthMetaOnScreen(caseId) {
    const el = document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  }
  let synthMetaCase = null;
  let synthMetaSeq = 0;
  // #2933: a Generate / Save answer paints only in the generation it was sent in. It moves when the
  // owner changes (a cancel too), never on a same-case reload; the buttons and lines are freed then.
  let narrGen = 0;
  const narrLive = (caseId, gen = narrGen) => () => gen === narrGen && synthMetaOnScreen(caseId);
  function narrNewOwner() {
    narrGen++;
    for (const id of ["genNarrativeBtn", "editNarrativeBtn"]) {
      const b = document.getElementById(id);
      if (b) b.disabled = false;
    }
    for (const id of ["genNarrativeMsg", "saveNarrativeMsg"]) {
      const m = document.getElementById(id);
      if (m) m.textContent = "";
    }
  }
  // #2915: a cancelled or failed case load hides the banner; the next open (same case too) reads again.
  // #2940: another case opening does the same at the switch (this loader may never run for it).
  function onSynthMetaReset(caseId) {
    if (caseId !== null && caseId === synthMetaCase) return;
    synthMetaSeq++;
    narrNewOwner();
    synthMetaCase = caseId;
    renderSynthMeta(null);
  }
  function loadSynthMeta(caseId) {
    if (!synthMetaOnScreen(caseId)) return; // a late caller for a case the analyst has left
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onSynthMetaReset);
    if (synthMetaCase !== caseId) {
      narrNewOwner();
      synthMetaCase = caseId;
      renderSynthMeta(null);
    }
    const seq = ++synthMetaSeq;
    fetch(`/cases/${caseId}/synth-meta`)
      .then((r) => r.json())
      .then((m) => seq === synthMetaSeq && synthMetaOnScreen(caseId) && renderSynthMeta(m))
      .catch(() => {});
  }
  function renderSynthMeta(m) {
    const el = document.getElementById("synthMeta");
    if (!el) return;
    if (!m || !m.lastSynthesizedAt) {
      el.innerHTML = "";
      el.style.display = "none";
      return;
    }
    el.style.display = "block";
    const d = m.lastDiff || { added: [], removed: [], severityChanged: [] };
    const a = d.added.length,
      r = d.removed.length,
      c = d.severityChanged.length;
    const counts = [];
    if (a) counts.push(`<span class="sm-added">+${a} new</span>`);
    if (r) counts.push(`<span class="sm-removed">−${r} dropped</span>`);
    if (c) counts.push(`<span class="sm-changed">↕ ${c} severity</span>`);
    const summary = counts.length
      ? counts.join(" · ")
      : "no change in findings";
    let detail = "";
    if (a || r || c) {
      const items = [
        ...d.added.map(
          (t) => `<span class="sm-item sm-added">+ ${esc(t)}</span>`,
        ),
        ...d.removed.map(
          (t) => `<span class="sm-item sm-removed">− ${esc(t)}</span>`,
        ),
        ...d.severityChanged.map(
          (x) =>
            `<span class="sm-item sm-changed">↕ ${esc(x.title)} (${esc(x.from)} → ${esc(x.to)})</span>`,
        ),
      ].join("");
      detail = `<details><summary>what changed since the prior run</summary>${items}</details>`;
    }
    const perfParts = [];
    if (m.durationMs !== undefined)
      perfParts.push(
        `<span title="Synthesis AI call duration">⏱ ${m.durationMs < 60000 ? (m.durationMs / 1000).toFixed(1) + "s" : Math.round(m.durationMs / 60000) + "m"}</span>`,
      );
    if (m.eventCount !== undefined)
      perfParts.push(
        `<span title="Events in case at synthesis time">${m.eventCount.toLocaleString()} events</span>`,
      );
    if (m.iocCount !== undefined)
      perfParts.push(
        `<span title="IOCs in case at synthesis time">${m.iocCount.toLocaleString()} IOCs</span>`,
      );
    const perfSpan = perfParts.length
      ? `<span class="sm-perf">${perfParts.join(" · ")}</span>`
      : "";
    const largeAdvisory =
      m.eventCount !== undefined && m.eventCount >= 5000
        ? `<div data-safe-style="margin-top:5px;color:var(--sev-medium);font-size:11px">⚠ Large case (${m.eventCount.toLocaleString()} events) — consider restricting the investigation scope to a date range for faster synthesis.</div>`
        : "";
    // Second-look loop (#11): the post-synthesis raw re-query result. A green line when it pulled
    // rows up and re-synthesized; a muted line listing collection leads when requests came back empty.
    let secondLook = "";
    const sl = m.secondLook;
    if (sl && (sl.promoted > 0 || (sl.leads && sl.leads.length))) {
      if (sl.promoted > 0) {
        secondLook = `<div data-safe-style="margin-top:5px;color:var(--sev-low);font-size:11px" title="The tool re-queried the complete raw record for the open questions and folded new matches into the conclusions">🔁 ${esc(countText(sl.summary || sl.promoted + " raw event(s) promoted"))}</div>`;
      } else {
        const leads = sl.leads.slice(0, 4).map(esc).join("; ");
        secondLook = `<div data-safe-style="margin-top:5px;color:var(--text-muted);font-size:11px" title="Second-look requests that matched nothing in the raw record — collect these to close the gap">🔎 Second look found no new evidence; collection leads: ${leads}${sl.leads.length > 4 ? ` +${sl.leads.length - 4} more` : ""}</div>`;
      }
    }
    // Evidence mix (#4): the per-class counts of events the model actually saw this run, so the analyst
    // understands the basis — e.g. "3 promoted · 24 anchors · 60 context · 12 corroborated · 8 rare".
    // Promoted leads (#1586): rows the analyst just promoted are shown to the model once as new
    // evidence, and this is where the analyst sees that they reached it.
    let evidenceMix = "";
    const sc = m.selectionCounts;
    if (sc && typeof sc === "object") {
      const LABELS = {
        promoted: "promoted",
        anchor: "anchors",
        earliest: "earliest",
        command: "session commands",
        account: "account logons",
        operation: "cloud operations",
        burst: "busiest-period Medium",
        signin: "sign-ins outside busiest period",
        kind: "not otherwise shown",
        anchor_context: "context",
        corroborated: "corroborated",
        technique: "technique",
        rare: "rare",
        spread: "spread",
      };
      const parts = Object.keys(LABELS)
        .filter((k) => (sc[k] || 0) > 0)
        .map((k) => `${sc[k]} ${LABELS[k]}`);
      if (parts.length)
        evidenceMix = `<div class="sm-perf" data-safe-style="margin-top:4px" title="How many events of each selection class the model saw — the evidence mix behind these conclusions">🧩 saw ${esc(parts.join(" · "))}</div>`;
    }
    // Coverage audit (#62): how many in-window events the model actually read vs left out, and why.
    // A muted line normally; amber when a chunk was dropped for the size limit, so the analyst can see
    // the conclusions rest on a subset (and consider narrowing the scope).
    let coverage = "";
    const cv = m.coverage;
    if (cv && typeof cv === "object" && cv.inWindow > 0) {
      const omitted = (cv.omittedBudget || 0) + (cv.omittedLegitimate || 0);
      let txt = `📊 Considered <strong>${cv.considered.toLocaleString()}</strong> of ${cv.inWindow.toLocaleString()} in-window events`;
      if (omitted > 0) {
        const bits = [];
        if (cv.omittedBudget > 0)
          bits.push(`${cv.omittedBudget.toLocaleString()} size limit`);
        if (cv.omittedLegitimate > 0)
          bits.push(`${cv.omittedLegitimate.toLocaleString()} filtered`);
        txt += ` (${omitted.toLocaleString()} omitted: ${bits.join(", ")})`;
      }
      if (cv.omittedHighSeverity > 0)
        txt += ` · ${cv.omittedHighSeverity} high-severity recovered by the safety net`;
      // #2585: distinct cloud audit operations none of whose rows reached the model.
      if (cv.omittedCloudOperations > 0)
        txt += ` · ${cv.omittedCloudOperations.toLocaleString()} cloud operation${cv.omittedCloudOperations === 1 ? "" : "s"} not sent to the AI`;
      // #3708: where the sent rows fell around the busiest suspicious period, when the size limit cut
      // rows, and how many cross-export duplicate copies were folded before selection.
      if (cv.busyPeriodStart && cv.busyPeriodEnd && cv.omittedBudget > 0) {
        const t = (iso) => `${String(iso).slice(0, 16).replace("T", " ")} UTC`;
        const sent = (cv.sentInBusyPeriod || 0) + (cv.sentOutsideBusyPeriod || 0);
        txt += ` · busiest period ${esc(t(cv.busyPeriodStart))}–${esc(t(cv.busyPeriodEnd))}: ${(cv.sentInBusyPeriod || 0).toLocaleString()} of ${sent.toLocaleString()} sent row${sent === 1 ? "" : "s"} inside, ${(cv.sentOutsideBusyPeriod || 0).toLocaleString()} outside`;
        // #3733: reserved seats for suspicious cloud sign-ins outside that period.
        if (cv.signInSeatsOutsideBusyPeriod > 0)
          txt += ` (${cv.signInSeatsOutsideBusyPeriod.toLocaleString()} kept for suspicious sign-ins)`;
        // #3828: why those hours were chosen (absent on runs recorded before it).
        if (cv.busyPeriodReason) txt += `; chosen as ${esc(cv.busyPeriodReason)}`;
      }
      // #4041: Medium rows of the busiest period the size limit left out, per host.
      const cut = cv.periodMediumCut;
      if (cut && cut.total > 0) {
        const hosts = cut.hosts.map((h) => `${esc(h.host)} ${h.count.toLocaleString()}`);
        const rest = cut.total - cut.hosts.reduce((n, h) => n + h.count, 0);
        if (cut.otherHosts > 0)
          hosts.push(`${rest.toLocaleString()} on ${cut.otherHosts} other host${cut.otherHosts === 1 ? "" : "s"}`);
        txt += ` · ${cut.total.toLocaleString()} Medium row${cut.total === 1 ? "" : "s"} from the busiest period not sent to the AI (${hosts.join(", ")})`;
      }
      if (cv.foldedCopies > 0)
        txt += ` · ${cv.foldedCopies.toLocaleString()} duplicate export cop${cv.foldedCopies === 1 ? "y" : "ies"} folded`;
      // #4417: rows dropped because the model refused the larger prompt; then the provider's own
      // input count when it sent one, else the estimate.
      if (cv.refusedRows > 0)
        txt += ` · ${Number(cv.refusedRows).toLocaleString()} timeline row${cv.refusedRows === 1 ? "" : "s"} left out because the model refused the larger prompt`;
      if (cv.promptTokensReported > 0)
        txt += ` · ${Math.round(cv.promptTokensReported / 1000)}k input tokens (provider's count)`;
      else if (cv.promptTokensEstimate > 0)
        txt += ` · ~${Math.round(cv.promptTokensEstimate / 1000)}k tokens`;
      const warn = cv.omittedBudget > 0 || cv.refusedRows > 0;
      coverage = `<div class="sm-perf" data-safe-style="margin-top:4px${warn ? ";color:var(--sev-medium)" : ""}" title="How much of the in-scope timeline the AI actually read this run. Events omitted for the size limit are still in the case; any Critical/High among them is still covered by the deterministic safety-net backfill.">${txt}</div>`;
    }
    // Per-model quality telemetry (#74): the synthesis model used this run, how many findings it
    // produced vs how many the deterministic safety net had to backfill (a proxy for missed
    // detections), and any parse retries — plus the second-opinion agreement rate when one has run.
    let modelPerf = "";
    if (m.synthModel) {
      const bits = [`🤖 <strong>${esc(m.synthModel)}</strong>`];
      if (m.findingsCount !== undefined)
        bits.push(`${m.findingsCount.toLocaleString()} finding${m.findingsCount === 1 ? "" : "s"}`);
      if (m.highSeverityBackfillCount)
        bits.push(
          `<span data-safe-style="color:var(--sev-medium)">${m.highSeverityBackfillCount} backfilled by safety net</span>`,
        );
      if (m.parseRetries)
        bits.push(
          `<span data-safe-style="color:var(--badge-danger-text)">${m.parseRetries} parse retr${m.parseRetries === 1 ? "y" : "ies"}</span>`,
        );
      modelPerf = `<div class="sm-perf" data-safe-style="margin-top:4px" title="The synthesis model this run, and quality signals to compare DFIR_AI_MODEL / DFIR_AI_SYNTH_MODEL choices empirically">${bits.join(" · ")}</div>`;
    }
    // #2603: the synthesis model's safety filter stopped the answer and the fallback model wrote
    // these findings. Amber, because a different model wrote what the analyst is reading. Absent
    // on a run the synthesis model answered, including one whose retry passed.
    const fb = m.synthFallback;
    if (fb && typeof fb === "object" && fb.to) {
      const n = Number(fb.safetyStops) || 0;
      modelPerf += `<div class="sm-perf synth-fallback" data-safe-style="margin-top:4px;color:var(--sev-medium)" title="The configured synthesis model refused, so the fallback model (DFIR_AI_SYNTH_FALLBACK_MODEL) ran this synthesis. Findings from different models are not directly comparable.">⚠ ${esc(fb.from)}'s safety filter stopped this synthesis ${n} time${n === 1 ? "" : "s"}; the fallback model <strong>${esc(fb.to)}</strong> wrote these findings.</div>`;
    }
    const so = m.secondOpinionPerf;
    if (so && (so.modelA || so.modelB)) {
      const pct = Math.round((so.agreementRate || 0) * 100);
      modelPerf += `<div class="sm-perf" data-safe-style="margin-top:4px" title="How often the second-opinion model agreed with the primary synthesis model on this case">🆚 A: <strong>${esc(so.modelA)}</strong> vs B: <strong>${esc(so.modelB)}</strong>: ${so.agreementCount} agreed, ${so.deltaCount} disagreed (${pct}%)${typeof so.referee === "string" && so.referee ? ` · referee: ${esc(so.referee)}` : ""}</div>`;
    }
    setHtmlKeepingOpen(el, `<div class="sm-line"><span>🧠 Last synthesized <strong>${esc(relTime(m.lastSynthesizedAt))}</strong></span>${perfSpan}<span>${summary}</span></div>${coverage}${modelPerf}${evidenceMix}${detail}${secondLook}${largeAdvisory}`);
  }

  // The four narrative controls the inline block bound at module scope. Order unchanged.
  function initNarrativeTimeline() {
    document
      .getElementById("genNarrativeBtn")
      .addEventListener("click", (e) => {
        e.stopPropagation();
        genNarrative();
      });
    document
      .getElementById("editNarrativeBtn")
      .addEventListener("click", (e) => {
        e.stopPropagation();
        const view = document.getElementById("narrativeView");
        const wrap = document.getElementById("narrativeEditWrap");
        const ta = document.getElementById("narrativeText");
        // data-raw, never textContent — see setNarrativeView. The `??` covers the one case where
        // no writer has run yet: the markup's own "—" placeholder carries no data-raw.
        const raw = view.dataset.raw ?? view.textContent;
        ta.value = !raw || raw.trim() === "—" ? "" : raw;
        // #3215: the text the editor opened on; the server refuses the save if it has since changed.
        ta.dataset.base = DfirState.lastState()?.narrativeTimeline ?? ta.value;
        view.style.display = "none";
        wrap.style.display = "";
        ta.focus();
      });
    document
      .getElementById("saveNarrativeBtn")
      .addEventListener("click", () => {
        const caseId = document.getElementById("caseId").value.trim();
        if (!caseId) return;
        const ta = document.getElementById("narrativeText");
        const text = ta.value;
        const msg = document.getElementById("saveNarrativeMsg"), live = narrLive(caseId);
        msg.textContent = "saving…";
        fetch(`/cases/${caseId}/narrative`, {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ narrativeTimeline: text, baseText: ta.dataset.base ?? "" }),
        })
          .then(async (r) => {
            const d = await r.json().catch(() => ({}));
            if (!r.ok) throw new Error(d.error || "HTTP " + r.status);
            return d;
          })
          .then((d) => {
            if (!live()) return; // #2933: the new case's view and open editor stay as they are
            setNarrativeView(text || "—");
            document.getElementById("narrativeView").style.display = "";
            document.getElementById("narrativeEditWrap").style.display = "none";
            msg.textContent = d.warning ? "saved — but the Activity Log entry failed: " + d.warning : "";
            narrRefreshState(caseId, live); // #3215: the "Edited by" mark
          })
          .catch((e) => {
            if (live()) msg.textContent = "save failed: " + (e.message || "");
          });
      });
    document
      .getElementById("cancelNarrativeBtn")
      .addEventListener("click", () => {
        document.getElementById("narrativeView").style.display = "";
        document.getElementById("narrativeEditWrap").style.display = "none";
      });
  }

  window.genNarrative = genNarrative;
  window.loadSynthMeta = loadSynthMeta;
  window.initNarrativeTimeline = initNarrativeTimeline;
})();
