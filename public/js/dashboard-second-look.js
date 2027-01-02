// Second look (#1554) — its own panel, beside Missed Evidence Review.
//
// IT WAS A CARD INSIDE FINDINGS. It sat under the synthesis strip, on the argument that the strip
// already reports what a sweep found so the control that starts one belongs in the same card. The
// analyst could not find it — twice. A control that writes to the forensic record has to be
// somewhere a person looks for it, and the place they look is the left nav.
//
// ITS PEER IS sec-jev-review, and the two are the same kind of thing: both read the raw
// super-timeline archive, both write rows into the forensic record, both cost nothing to open and
// only spend when a button inside the panel is pressed. They now sit next to each other.
//
// WHAT STAYED BEHIND is the one-line summary on the synthesis strip ("🔁 N raw event(s) promoted",
// or the collection leads). That line is synthesis METADATA — a fact about the last synthesis run —
// so it belongs with the other synthesis facts in js/dashboard-narrative.js, and it is not
// duplicated here.
//
// IIFE-WRAPPED. Every `let` below is this feature's own state; at top level in a classic script it
// would join the shared global lexical environment and be reachable by name from every other
// script on the page.
//
// NO MODULE-SCOPE DOM WORK. The page loads this in <head>, before the markup exists, so every
// getElementById lives inside a function and the wiring waits for initSecondLook().
(function () {
  // ── The analyst presses it, and sees the price first ───────────────────────────────────
  //
  // IT USED TO RUN ITSELF. Every synthesis ended with a sweep that re-queried the raw archive and
  // wrote rows into the forensic record unasked. The record is the product, so what goes into it is
  // the analyst's decision, not a side effect of pressing something else.
  //
  // THE PREVIEW IS NOT AN EXTRA CLICK. It costs nothing — no model call, no write — so making the
  // analyst press the button to learn what the button would do is a worse trade than simply
  // telling them. It loads with the case and says how much would be searched and roughly how many
  // rows would land in the record.
  //
  // NO BROWSER MODAL anywhere in here. confirm() and alert() block the automation harness, and a
  // native dialog cannot show the numbers this panel has to. Every question is inline markup.
  //
  // EVERY SERVER STRING IS ESCAPED. The summary and the leads are built from event text, and event
  // text comes from the machine under investigation.
  let slCaseId = "";
  let slPreview = null; // the last /second-look/preview answer for this case
  let slPreviewError = "";
  let slPreviewState = "idle"; // "idle" | "loading" | "ready" | "error"
  let slResult = null; // the last completed run
  let slRunError = "";
  let slRunPromoted = false; // #2425: the last run promoted rows before it stopped
  let slBusy = false;
  let slRunGen = 0; // whose resolution owns the busy flag
  let slLoadGen = 0;
  // #3351: one preview request at a time. Each one reads the whole case window on the server (up to
  // 100k archive rows), so a state push that lands while one is out queues exactly one more instead
  // of starting a second; the queued one goes out when the first answers. Tied to slLoadGen: a load
  // that supersedes the one in flight owns the flag from then on.
  let slInFlight = false;
  let slQueued = false;
  // #3351: a measure skipped because the section is hidden. The card is out of date; it re-measures
  // once when the section is shown (DfirPanelDefer's show hook, or the toolbar reveal).
  let slDirty = false;

  const slNum = (v) => (typeof v === "number" && isFinite(v) ? v.toLocaleString() : "0");
  const slPlural = (n, one, many) => (n === 1 ? one : many);

  // #3290: a sweep reads at most a fixed number of archive rows from the case window. When the window
  // holds more, "matches nothing" only means "nothing in the rows read", and the panel must say so.
  function slCoverageLine(x) {
    // The archive changed between the first and last page: a row written behind the read was missed.
    const changed =
      x && x.changedDuringRead === true
        ? `<p class="sl-line sl-warn">The archive rows changed while the search read them. A search that` +
          ` found nothing may still have a match in a row added during the search.</p>`
        : "";
    return changed + slCutShortLine(x);
  }

  function slCutShortLine(x) {
    if (!x || typeof x.searchedRows !== "number" || typeof x.windowRows !== "number") return "";
    if (x.searchedRows >= x.windowRows) return "";
    return (
      `<p class="sl-line sl-warn">Searched only the first ${slNum(x.searchedRows)} of ${slNum(x.windowRows)} archive` +
      ` rows in the case window. A search that found nothing may still have a match in the rows not read.</p>`
    );
  }

  /** The counts the preview quotes, as "7 open questions, 3 hypotheses, 12 IOCs". Never a total we invented. */
  function slScopeParts(p) {
    const parts = [];
    if (p.questions > 0) parts.push(`${slNum(p.questions)} open ${slPlural(p.questions, "question", "questions")}`);
    if (p.hypotheses > 0) parts.push(`${slNum(p.hypotheses)} ${slPlural(p.hypotheses, "hypothesis", "hypotheses")}`);
    if (p.iocs > 0) parts.push(`${slNum(p.iocs)} ${slPlural(p.iocs, "IOC", "IOCs")}`);
    if (p.modelRequests > 0)
      parts.push(`${slNum(p.modelRequests)} evidence ${slPlural(p.modelRequests, "request", "requests")} from the model`);
    return parts;
  }

  // WHAT THE PRESS WOULD DO, BEFORE IT IS PRESSED.
  //
  // `wouldPromote` is the server's own count of matching rows, not a guess, so it is stated as a
  // number. When the sweep has nothing to search the panel says so plainly rather than offering a
  // button that would do nothing: an offer that is always there stops meaning anything.
  function slPreviewHtml() {
    const p = slPreview;
    const scope = slScopeParts(p);
    if (!scope.length) {
      return (
        `<p class="sl-line">Nothing to look for yet. A second look searches the raw archive for this case's open` +
        ` questions, hypotheses and IOCs, and this case has none recorded — run synthesis first.</p>`
      );
    }
    const searches = p.requests > 0 ? p.requests : 0;
    const lines = [];
    lines.push(
      `<p class="sl-line">Would search the raw archive for ${esc(scope.join(", "))}` +
        (searches > 0 ? ` — ${slNum(searches)} ${slPlural(searches, "search", "searches")} in all.` : ".") +
        `</p>`,
    );
    if (typeof p.wouldPromote === "number") {
      lines.push(
        p.wouldPromote > 0
          ? `<p class="sl-line"><strong>About ${slNum(p.wouldPromote)} ${slPlural(p.wouldPromote, "row", "rows")}</strong>` +
              ` would be pulled out of the archive and written into this case's forensic timeline.</p>`
          : `<p class="sl-line">No archive row matches any of them right now, so nothing would be written into the` +
              ` forensic timeline.</p>`,
      );
    }
    const leadCount = Array.isArray(p.leads) ? p.leads.length : 0;
    if (leadCount > 0) {
      lines.push(
        `<p class="sl-line sl-muted">${slNum(leadCount)} of those ${slPlural(leadCount, "search matches", "searches match")}` +
          ` nothing in the archive. Each one is recorded as a collection lead — evidence this case does not hold yet.</p>`,
      );
    }
    if (p.shapeHeld > 0) {
      lines.push(
        `<p class="sl-line sl-muted">${slNum(p.shapeHeld)} further ${slPlural(p.shapeHeld, "row is", "rows are")} repeats of a` +
          ` row already being promoted and would be held back. They stay searchable in the archive.</p>`,
      );
    }
    if (p.truncated === true) {
      lines.push(
        `<p class="sl-line sl-warn">More rows match than one sweep reads. This is not full coverage of the archive.</p>`,
      );
    }
    const coverage = slCoverageLine(p);
    if (coverage) lines.push(coverage);
    return lines.join("");
  }

  function slNotConfiguredHtml(reason) {
    return (
      `<p class="sl-line">${esc(reason)}</p>` +
      `<p class="sl-line sl-muted">A second look reads the raw super-timeline archive. Without one there is nothing` +
      ` for it to re-read, and this control stays off.</p>`
    );
  }

  // WHAT HAPPENED, IN THE ANALYST'S TERMS — rows, repeats, leads, and whether the conclusions moved.
  function slResultHtml() {
    const r = slResult;
    const lines = [];
    const promoted = typeof r.promoted === "number" ? r.promoted : 0;
    lines.push(
      promoted > 0
        ? `<p class="sl-line"><strong>${slNum(promoted)} ${slPlural(promoted, "row", "rows")}</strong> moved from the raw` +
            ` archive into this case's forensic timeline. Each one carries a "✓ Promoted" badge in the timeline.</p>`
        : `<p class="sl-line">Nothing matched, so no row was written into the forensic timeline.</p>`,
    );
    const held = typeof r.shapeCapped === "number" ? r.shapeCapped : 0;
    if (held > 0) {
      lines.push(
        `<p class="sl-line sl-muted">${slNum(held)} repeat ${slPlural(held, "row was", "rows were")} held back — same shape as` +
          ` a row already promoted. They were not deleted: they are still in the archive and still searchable there.</p>`,
      );
    }
    // #3212: the leads themselves are listed below the result (js/dashboard-second-look-leads.js),
    // each with its own "Track as collection task" action, so they are counted here, not repeated.
    const leads = Array.isArray(r.leads) ? r.leads : [];
    if (leads.length > 0) {
      lines.push(
        `<p class="sl-line sl-muted">${slNum(leads.length)} ${slPlural(leads.length, "search", "searches")} found no` +
          ` matching rows in the archive. Each is recorded as a collection lead, listed below — track one to put it` +
          ` on the Playbook.</p>`,
      );
    }
    if (r.truncated === true) {
      lines.push(
        `<p class="sl-line sl-warn">Not every matching row was read — the sweep hit its own limit, so this is not full` +
          ` coverage of the archive.</p>`,
      );
    }
    const coverage = slCoverageLine(r);
    if (coverage) lines.push(coverage);
    lines.push(
      r.resynthesized === true
        ? `<p class="sl-line sl-muted">The conclusions were written again afterwards, so they take these rows into account.</p>`
        : `<p class="sl-line sl-warn">The conclusions were NOT written again. They are still the ones from before these rows` +
            ` arrived — re-synthesise when you want them to catch up.</p>`,
    );
    if (r.summary) lines.push(`<p class="sl-line sl-muted">${esc(String(r.summary))}</p>`);
    return lines.join("");
  }

  function renderSecondLook() {
    const card = document.getElementById("secondLookCard");
    if (!card) return;
    const prev = document.getElementById("secondLookPreview");
    const statusEl = document.getElementById("secondLookStatus");
    const resultEl = document.getElementById("secondLookResult");
    const btn = document.getElementById("secondLookRunBtn");
    const resynth = document.getElementById("secondLookResynth");

    const configured = slPreviewState === "ready" && slPreview && slPreview.configured === true;
    const nothingToDo = configured && slScopeParts(slPreview).length === 0;
    card.style.display = slCaseId ? "block" : "none";

    if (prev) {
      if (slPreviewState === "loading") prev.innerHTML = `<p class="sl-line sl-muted">Measuring what a second look would find…</p>`;
      else if (slPreviewState === "error")
        prev.innerHTML =
          `<p class="sl-line sl-warn">Could not measure what a second look would find (${esc(slPreviewError)}).` +
          ` Nothing here says the archive holds no answers.</p>`;
      else if (slPreviewState === "ready" && !configured) prev.innerHTML = slNotConfiguredHtml(slPreviewError || "The super-timeline archive is not configured for this case.");
      else if (configured) prev.innerHTML = slPreviewHtml();
      else prev.innerHTML = "";
    }

    // The button is locked by the SAME flag the run reads; `disabled` is only what the analyst
    // sees of it. A second press cannot start a concurrent run even if the attribute is edited.
    if (btn) {
      btn.disabled = slBusy || !slCaseId || !configured || nothingToDo;
      btn.textContent = slBusy ? "Looking…" : "Run second look";
      btn.title = configured
        ? "Search the raw archive for this case's open questions, hypotheses and IOCs, promote every row that matches into the forensic timeline, then re-synthesise."
        : "The super-timeline archive is not configured — see the note above.";
    }
    if (resynth) resynth.disabled = slBusy;

    if (statusEl) {
      let msg = "";
      if (!slCaseId) msg = "Connect to a case to run a second look.";
      else if (slBusy) msg = "Re-reading the raw archive. Nothing is on screen yet; rows are written when it finishes.";
      else if (slRunError) msg = slRunError;
      statusEl.textContent = msg;
    }
    if (resultEl) resultEl.innerHTML = slBusy || !slResult ? "" : slResultHtml();
  }

  // The promoted count of a run that stopped (#2425, #2833): a whole number of rows, or 0. Anything
  // else the answer carries — missing, negative, fractional, text — is no count at all.
  function promotedCount(body) {
    const n = body ? body.promoted : undefined;
    return typeof n === "number" && Number.isSafeInteger(n) && n > 0 ? n : 0;
  }

  // #2833: both analyst gates fire in the re-synthesis, AFTER the sweep wrote its rows. The hold
  // sentence alone would hide a change to the evidence record. A second press finds nothing new to
  // promote and so does not re-synthesise, which is why the sentence names the button to press.
  // With nothing promoted the hold sentence is returned untouched.
  function withPromotedNote(holdText, promoted) {
    if (!(promoted > 0)) return holdText;
    const lead = /[.!?]$/.test(holdText) ? holdText : `${holdText}.`;
    return (
      `${lead} ${promoted} raw event${promoted === 1 ? " was already promoted" : "s were already promoted"} and the conclusions are marked ` +
      "out of date — re-synthesise after you decide."
    );
  }

  // ONE RUN AT A TIME, AND THE FLAG COMES OFF ON EVERY PATH.
  //
  // A cancelled or errored load that leaves an in-flight flag on wedges the control for the rest of
  // the session — a bug class this codebase has shipped before. The flag is cleared in a `finally`,
  // and generation-stamped so a resolution that no longer owns it lets go rather than unlocking a
  // newer run. loadSecondLookPreview() clears it too, which covers a case switch mid-run.
  function runSecondLook() {
    if (slBusy || !slCaseId) return;
    const caseId = slCaseId;
    const box = document.getElementById("secondLookResynth");
    const resynthesize = !box || box.checked !== false;
    const gen = ++slRunGen;
    slBusy = true;
    slRunError = "";
    slRunPromoted = false;
    slResult = null;
    renderSecondLook();
    return fetch(`/cases/${encodeURIComponent(caseId)}/second-look`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ resynthesize }),
    })
      .then((r) => r.json().then((body) => ({ ok: r.ok, code: r.status, body })))
      .then((r) => {
        if (slCaseId !== caseId || slRunGen !== gen) return;
        // #2425: a run can stop AFTER it promoted rows. The count is read before any ending is
        // worded, and only a whole number above zero counts — it is the server's, and it is shown.
        const promoted = promotedCount(r.body);
        if (promoted > 0) slRunPromoted = true;
        // A Presidio hold waits for the analyst — it is not a failure (#1782). The status line is muted.
        if (!r.ok && typeof presidioHold === "function" && presidioHold(r.code, r.body)) {
          slRunError = withPromotedNote(presidioHoldText("Second look"), promoted);
          return;
        }
        // So does the duplicate-host gate (#2828): the re-synthesis inherits it. Say what to do,
        // never the raw code.
        if (!r.ok && typeof hostMergeHold === "function" && hostMergeHold(r.code, r.body)) {
          slRunError = withPromotedNote(hostMergeHoldText("Second look", r.body), promoted);
          return;
        }
        // A 501 is a refusal made BEFORE the sweep (re-synthesis asked for, no AI provider set).
        // Nothing changed, and the reason names the opt-out, so show it as it came.
        if (r.code === 501 && r.body && r.body.error) {
          slRunError = String(r.body.error);
          return;
        }
        // A cancel (499) words itself — it may have promoted rows before the analyst stopped it.
        // Any other failure AFTER rows were promoted must not read "did not run": the rows are in
        // the case, and only the re-synthesis is missing (the server marked the conclusions stale).
        if (r.code === 499 && r.body && r.body.error) {
          slRunError = String(r.body.error);
          return;
        }
        if (!r.ok && promoted > 0) {
          slRunError =
            `The second look promoted ${promoted} raw event${promoted === 1 ? "" : "s"}, but the re-synthesis did not finish: ` +
            `${r.body && r.body.error ? String(r.body.error) : `HTTP ${r.code}`}. The conclusions are marked out of date.`;
          return;
        }
        if (!r.ok) {
          slRunError = `The second look did not run: ${r.body && r.body.error ? String(r.body.error) : `HTTP ${r.code}`}`;
          return;
        }
        slResult = r.body && typeof r.body === "object" ? r.body : null;
        if (!slResult) slRunError = "The second look returned nothing this panel can read.";
      })
      .catch((err) => {
        if (slCaseId !== caseId || slRunGen !== gen) return;
        slRunError = `The second look did not run: ${String((err && err.message) || err)}`;
      })
      .finally(() => {
        // The generation check is not an escape from "always clear it": loadSecondLookPreview() has
        // already cleared the flag for the run this resolution belongs to, and a newer run may own
        // it now. Clearing it here would unlock a run still in flight — the same wedge, one case on.
        if (slRunGen !== gen) return;
        slBusy = false;
        renderSecondLook();
        // ONLY AFTER A RUN THAT LANDED. Rows are in the case now, so the synthesis strip and the
        // preview's own figures are both stale. A run that FAILED changed nothing, and re-measuring
        // would replace the reason on screen with a spinner and disable the button the analyst
        // needs in order to try again.
        // A run that promoted rows and then stopped changed the case too (#2425): refresh, but keep
        // its message on screen — the re-measure below leaves slRunError alone for the same case.
        if (!slResult && !slRunPromoted) return;
        slRunPromoted = false;
        if (typeof loadSynthMeta === "function") loadSynthMeta(caseId);
        loadSecondLookPreview(caseId);
      });
  }

  // #2940: another case opening (or a cancelled load) is the same exit path, taken at the switch
  // itself — the fan-out may never reach this loader for that case, and until it did the old run's
  // answer still painted (on B, or on A again after A -> B -> A). A reopen of the same case is not.
  function onSlReset(c) {
    const id = c || "";
    if (id === slCaseId) return;
    slCaseId = id;
    slBusy = false;
    slRunGen++;
    slLoadGen++;
    slResult = null;
    slRunError = "";
    slRunPromoted = false;
    slPreview = null;
    slPreviewError = "";
    slPreviewState = id ? "loading" : "idle";
    slInFlight = false;
    slQueued = false;
    slDirty = false;
    renderSecondLook();
    // #3212; a read the case switch sends by itself, so a page-wide background lane (#3620)
    if (typeof loadSecondLookLeads === "function")
      (typeof dfirBackgroundRead === "function" ? dfirBackgroundRead : (k, fn) => fn())("slLeads", () => loadSecondLookLeads(id), id);
  }

  /** Measure, never spend. Called on case connect, and again after a run so the panel re-costs. */
  function loadSecondLookPreview(caseId, opts) {
    // A CASE SWITCH IS AN EXIT PATH for a run started under the previous case: the flag goes off
    // and the generation moves on, so that run's `finally` cannot touch either again.
    //
    // A RE-MEASURE OF THE SAME CASE IS NOT. The last thing this function does after a successful
    // run is call itself, and clearing the result there would wipe the report of the run the
    // analyst had just pressed — one render after it appeared.
    slHookDefer();
    const switched = slCaseId !== caseId;
    slCaseId = caseId;
    slBusy = false;
    slRunGen++;
    if (switched) {
      slResult = null;
      slRunError = "";
      slQueued = false;
    }
    // #3212: the last sweep's collection leads re-read with every measure — case connect, a run that
    // landed, a reveal. They are recorded facts, so this costs a synth-meta read, not a sweep. They
    // also show outside this card, so they load even while the card is hidden.
    if (typeof loadSecondLookLeads === "function") loadSecondLookLeads(caseId);
    // #3351: HIDDEN — the cleanup above ran (a case switch must still drop the old run), but the
    // whole-window measure waits until the analyst can see the card.
    if (!slShown()) {
      slDirty = true;
      slLoadGen++; // an answer still on its way is for a card nobody is looking at
      slInFlight = false;
      if (switched || slPreviewState !== "ready") {
        slPreview = null;
        slPreviewError = "";
        slPreviewState = "idle";
      }
      renderSecondLook();
      return Promise.resolve();
    }
    slDirty = false;
    // #2622: a quiet re-measure of the same case (synthesis landed) keeps the old numbers on screen
    // until the new ones arrive, so the card does not flash a spinner on every state push.
    const quiet = !!(opts && opts.keep) && !switched && slPreviewState === "ready";
    if (!quiet) {
      slPreview = null;
      slPreviewError = "";
      slPreviewState = "loading";
      renderSecondLook();
    }
    const gen = ++slLoadGen;
    slInFlight = true;
    return fetch(`/cases/${encodeURIComponent(caseId)}/second-look/preview`)
      .then((r) => r.json().then((body) => ({ ok: r.ok, code: r.status, body })))
      .then((r) => {
        if (slCaseId !== caseId || slLoadGen !== gen) return;
        // A 501 IS an answer — "no super-timeline archive here" — and belongs in the panel as the
        // reason, not as a request failure the analyst can do nothing with.
        if (!r.ok) {
          if (r.code === 501 && r.body && r.body.error) {
            slPreview = { configured: false };
            slPreviewError = String(r.body.error);
            slPreviewState = "ready";
            return;
          }
          throw new Error(`HTTP ${r.code}`);
        }
        slPreview = r.body && typeof r.body === "object" ? r.body : { configured: false };
        slPreviewError = "";
        slPreviewState = "ready";
      })
      .catch((err) => {
        if (slCaseId !== caseId || slLoadGen !== gen) return;
        if (quiet) return; // a failed quiet refresh leaves the last good measure showing
        slPreviewError = String((err && err.message) || err);
        slPreviewState = "error";
      })
      .finally(() => {
        if (slCaseId !== caseId || slLoadGen !== gen) return; // superseded: the newer load owns the flags
        slInFlight = false;
        renderSecondLook();
        // A state push arrived while this one was out: its answer may predate that write.
        if (slQueued) {
          slQueued = false;
          remeasureSecondLook();
        }
      });
  }

  /**
   * #3351: is the card where the analyst can see it? The same rule as js/dashboard-panel-defer.js:
   * the stored layout or this page load's reveal. FAILS OPEN — without the section-visibility
   * functions every card counts as shown, so a missing module costs the saving, never the card.
   */
  function slShown() {
    if (typeof isSectionVisible !== "function" || typeof loadSectionsVis !== "function") return true;
    try {
      if (isSectionVisible("sec-second-look", loadSectionsVis())) return true;
      return typeof isSectionRevealed === "function" && !!isSectionRevealed("sec-second-look");
    } catch {
      return true;
    }
  }

  /** #3351: shown again after a skipped measure — measure once. Called on every section repaint. */
  function slOnShown() {
    if (!slDirty || !slCaseId || slBusy || !slShown()) return;
    loadSecondLookPreview(slCaseId, { keep: true });
  }

  // DfirPanelDefer may load after this file, so the hooks are attached on first use.
  function slHookDefer() {
    if (typeof DfirPanelDefer === "undefined") return;
    if (typeof DfirPanelDefer.onReset === "function") DfirPanelDefer.onReset(onSlReset);
    if (typeof DfirPanelDefer.onShown === "function") DfirPanelDefer.onShown(slOnShown);
  }

  /**
   * #2622: re-measure what a second look would find, after the record changed under the card.
   * Never while a run is in flight (loadSecondLookPreview resets the busy flag and the run
   * generation, which would orphan that run). The old preview stays on screen until the new one
   * lands, and a failed run's message is left alone.
   */
  function remeasureSecondLook() {
    if (!slCaseId || slBusy) return;
    // #3351: hidden — mark it out of date; the leads still refresh (they show outside this card).
    if (!slShown()) {
      slDirty = true;
      if (typeof loadSecondLookLeads === "function") loadSecondLookLeads(slCaseId);
      return;
    }
    // #3351: one at a time. The request already out may predate the write this push reports, so
    // exactly one more goes out when it answers — never a second one beside it.
    if (slInFlight) {
      slQueued = true;
      return;
    }
    if (slPreviewState === "loading") return;
    loadSecondLookPreview(slCaseId, { keep: true });
  }

  // The live `state` push calls this on every change. The preview route is behind the heavy-read
  // gate, so the re-measure is debounced well clear of an import's burst of pushes. No minimum
  // interval beyond that (#3351): the single-flight queue above bounds the rate instead, and a card
  // stale by a fixed time would be a product call nobody made.
  let slReloadTimer = null;
  function scheduleSecondLookReload(caseId) {
    if (!caseId || caseId !== slCaseId) return;
    clearTimeout(slReloadTimer);
    slReloadTimer = setTimeout(remeasureSecondLook, 800);
  }

  /**
   * The toolbar button OPENS the panel; it never starts the sweep. A second look writes rows into
   * the forensic record, and a toolbar click that spends nothing is the only kind that can be
   * pressed by accident safely. Same contract as the Missed evidence button beside it.
   *
   * The reveal is the page's own idiom: a view profile may have hidden the section outright, and
   * scrollIntoView() on a display:none element is a silent no-op.
   */
  function revealSecondLook() {
    const sec = document.getElementById("sec-second-look");
    if (!sec) return;
    if (typeof markSectionRevealed === "function") markSectionRevealed("sec-second-look");
    sec.classList.remove("collapsed");
    sec.scrollIntoView({ behavior: "smooth", block: "start" });
    // #2622: the counts on the card may predate the synthesis that just ran. #3351: the reveal may
    // already have started that measure (the show hook), and one reveal is one request — it never
    // queues a second behind it.
    if (!slInFlight) remeasureSecondLook();
  }

  function initSecondLook() {
    slHookDefer();
    document.getElementById("secondLookBtn")?.addEventListener("click", revealSecondLook);
    const btn = document.getElementById("secondLookRunBtn");
    if (!btn) return;
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      runSecondLook();
    });
    const box = document.getElementById("secondLookResynth");
    if (box) box.addEventListener("change", renderSecondLook);
    renderSecondLook();
  }

  // Only the three that are called from outside this file: initSecondLook from the inline script at
  // load, loadSecondLookPreview from the case-panel loaders in js/dashboard-case-connect.js, and
  // runSecondLook, which the panel's own suite drives the way the button does. The render and every
  // piece of state stay inside the closure.
  window.loadSecondLookPreview = loadSecondLookPreview;
  window.scheduleSecondLookReload = scheduleSecondLookReload;
  window.runSecondLook = runSecondLook;
  window.initSecondLook = initSecondLook;
})();
