// The AI status banner — what the provider is doing right now, and clearing it when it stops
// (#415 tier 3).
//
// The singleton cluster under the import-progress heading. Nothing in it touches the progress bar
// and nothing there touches this.
(function () {
  function applyAiStatus(evt) {
    // A push is newer than any correction still in flight; that correction must not repaint over it.
    aiStateSeq++;
    // Any newer state ends the Presidio offer; only an error can bring it back (#1945).
    hidePresidioActions();
    // Same for the skip offer (#2498): the next ai-state read brings it back if a hold remains.
    hideHeldSkip();
    if (evt.status === "analyzing") {
      // Drive the progress bar from server-side "kind import — N/M" updates (40 → 95%).
      const m =
        evt.detail && evt.detail.match(/import\s*[—\-]\s*(\d+)\/(\d+)/i);
      if (m) {
        const d = +m[1],
          t = +m[2];
        if (t > 0) showImportProgress(40 + (d / t) * 55);
      }
      // Deterministic evidence import/ingest is NOT AI work: it runs even with AI switched off
      // (resynthesizeInBackground gates the LLM on the per-case toggle server-side). The import
      // routes only reuse this AI-status channel to drive the progress bar, so relabel their
      // updates honestly instead of claiming "AI: processing…" while the AI is off. Import
      // updates are recognisable by the detail text ("importing …" / "<kind> import — N/M");
      // screenshot extraction + synthesis (genuine AI) keep the AI label.
      // NOTE: the `!aiEnabled` fallback below is belt-and-suspenders for the AUTO live-analysis loop
      // ONLY — aiEnabled is the per-case "live analysis paused/resumed" toggle, not "is AI configured".
      // Manual on-demand AI (Re-synthesize, Second opinion, Ask …) can run while that toggle is OFF,
      // so every server route emitting one of those MUST set `phase: "synthesizing"` (checked first,
      // below) rather than relying on this fallback — otherwise a genuine AI call gets mislabeled
      // "deterministic import — not AI" whenever the analyst has paused live analysis (found live: the
      // second-opinion badge showed that exact false label with the toggle off — see aiSynthesis.ts).
      const isIngest =
        !!m || (evt.detail && /^importing\b/i.test(evt.detail)) || !aiEnabled;
      // Deep pass (#204) carries its own phase because its detail already reads as a full sentence
      // ("deep pass (Medium+) — reading batch 2 of 5") and it is the longest AI run in the product:
      // it must never fall through to the isIngest branch, which would label it a deterministic
      // import whenever live analysis is paused — a deep pass runs regardless of that toggle.
      if (evt.phase === "deep-pass")
        setAi("analyzing", evt.detail || "deep pass running…");
      else if (evt.phase === "backing-up")
        // #3696: the pre-synthesis backup has its own line, so a long one is not read as a slow AI call.
        setAi("analyzing", evt.detail || "backing up the case…");
      else if (evt.phase === "synthesizing")
        setAi("analyzing", "synthesizing findings… " + (evt.detail || ""));
      else if (evt.detail && /^enriching IOC/.test(evt.detail)) {
        const el = document.getElementById("aiStatus");
        el.className = "ai-analyzing";
        el.textContent = evt.detail;
        el.title = evt.detail;
      } else if (isIngest) paintIngest(evt.detail || "importing evidence…");
      else setAi("analyzing", "processing evidence… " + (evt.detail || ""));
    } else if (evt.status === "idle") {
      hideImportProgress();
      setAi("idle", "idle — up to date (" + fmtTime(evt.at) + ")");
      clearTransientStatus(); // re-synthesis finished → drop the "…re-synthesizing" line
      // "Idle" is the event most likely to be WRONG about a case, because it is emitted by whichever
      // run just finished and that run knows nothing about a gate still holding the next one. Verify
      // it against the case rather than let a stale "up to date" sit over an unresolved decision.
      refreshAiState(activeCaseId);
      // Every import path answers 202 before its background job lands the new events in the
      // timeline (see js/dashboard-unified-import.js), so this "run just finished" event — not the
      // fetch resolving — is the earliest safe point to re-check for a near-duplicate host (e.g.
      // "HOST" vs "HOST.domain") the import just introduced. Runs on every idle, not only imports,
      // but loadHostDuplicates is a cheap GET and this is the only reliable "import settled" signal
      // available client-side, including when AI is off.
      loadHostDuplicates(activeCaseId);
      // Same signal, same reason (#679): an import that lands a C2 domain already sitting in
      // another case is exactly when the analyst should be told, and the Related Cases panel is
      // otherwise only loaded on case connect — so the link would stay invisible until the next
      // page load.
      loadRelatedCases(activeCaseId);
    } else if (evt.status === "blocked") {
      // A GATE, not a failure: the pipeline stopped on purpose and is waiting for a decision (a
      // Presidio approval, a duplicate-host merge). Both used to arrive as "error", which painted
      // a red "AI: error" over a question — analysts read it as a broken provider and never went
      // looking for the buttons that would release the run. Amber, and it says "on hold".
      hideImportProgress();
      setAi(
        "blocked",
        "on hold — " + (evt.detail || "waiting on your decision"),
      );
      window.setJobsGateCleared?.(activeCaseId, false);
      clearTransientStatus();
      // Refresh BOTH pending lists rather than parse the detail text: the two gates share this
      // status, each list is a cheap request, and whichever one is empty simply hides its chip.
      loadPresidioPending(activeCaseId);
      loadHostDuplicates(activeCaseId);
    } else if (evt.status === "error") {
      hideImportProgress();
      setAi("error", "error — " + (evt.detail || "see server log"));
      clearTransientStatus();
      // Imports are fire-and-forget (202 immediately, pipeline runs in the background) — when the
      // Presidio approval gate stops one, there is no synchronous response to carry a 409, so this
      // is how that case surfaces at all. Re-check the persisted pending list rather than assume
      // the error text; it's cheap and this is the ONLY path a stopped import gets noticed on.
      //
      // STILL CHECKED HERE even though the gates now report "blocked": a gate that fires on a path
      // which reports its own generic error (rather than routing through sendPipelineError) would
      // otherwise leave the chip down, and this check is what caught that case before.
      loadPresidioPending(activeCaseId);
      // Same reason as the Presidio line above: an import is fire-and-forget, so a gate that fires
      // mid-import has no response to carry its 409. This is the only path it surfaces on.
      loadHostDuplicates(activeCaseId);
      // #1945: when the analyzer is down, offer the two ways on. Asks the server's health probe,
      // never the error text, so a wording change cannot hide the buttons or show them wrongly.
      offerPresidioActions(activeCaseId);
      // #2498: a failed screenshot window may have opened a hold. Ask the case, never the text.
      syncHeldSkip(activeCaseId);
    }
  }

  // ── Screenshots the AI could not analyze: Skip them (#2498) ──────────────────────────────────
  //
  // The only exit used to be a retry (AI off and on). Skipping is an evidentiary choice: the
  // screenshots stay saved as evidence, the AI never reads them, and the route records the choice in
  // the case activity log. The button carries the hold's token, so a hold that changed after it was
  // shown is refused (409) rather than skipped blind.
  let heldSkipOffer = null; // { caseId, token } — what the visible button would skip
  function hideHeldSkip() {
    heldSkipOffer = null;
    const b = document.getElementById("heldSkipBtn");
    if (b) b.style.display = "none";
  }
  function showHeldSkip(caseId, hold) {
    const b = document.getElementById("heldSkipBtn");
    if (!b) return;
    if (!hold || !hold.count || !hold.token) return hideHeldSkip();
    heldSkipOffer = { caseId, token: hold.token };
    const why = hold.lastError
      ? ` Last error: ${hold.lastError}. New screenshots may fail the same way.`
      : "";
    b.setAttribute(
      "data-tip",
      `Stop trying to analyze the ${hold.count} screenshot${hold.count === 1 ? " the AI could not analyze. It stays" : "s the AI could not analyze. They stay"} ` +
        "saved as evidence, but the AI never reads " + (hold.count === 1 ? "it" : "them") + ". The case activity log records this " +
        "choice." +
        why,
    );
    b.onclick = () => skipHeldScreenshots(caseId);
    b.style.display = "";
  }
  // Toggles the button only — the pushed status already painted the pill. Any newer push or
  // correction bumps aiStateSeq, and then this answer is stale and dropped.
  async function syncHeldSkip(caseId) {
    if (!caseId || caseId !== activeCaseId) return;
    const seq = aiStateSeq;
    try {
      const s = await getJson(`/cases/${encodeURIComponent(caseId)}/ai-state`);
      if (seq !== aiStateSeq || caseId !== activeCaseId) return;
      showHeldSkip(caseId, s.screenshotHold);
    } catch {
      // An older server without the field, or a failed read: leave the button hidden.
    }
  }
  async function skipHeldScreenshots(caseId) {
    const offer = heldSkipOffer, live = aiLive(caseId);
    // Bound to the case it was shown for (#2442): never act on a case the analyst left.
    if (!offer || offer.caseId !== caseId || caseId !== activeCaseId) return hideHeldSkip();
    const status = document.getElementById("status");
    try {
      const r = await fetch(
        `/cases/${encodeURIComponent(caseId)}/ai-state/skip-held-screenshots`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ token: offer.token }),
        },
      );
      const body = await r.json().catch(() => ({}));
      if (!live()) return; // #2933: the analyst switched case, or cancelled and reopened it
      if (r.status === 409) {
        status.textContent =
          "Nothing skipped: the screenshots waiting for analysis changed. Check the AI status, then press Skip again.";
        hideHeldSkip();
        refreshAiState(caseId, { now: true });
        return;
      }
      if (!r.ok) throw new Error(body.error || "HTTP " + r.status);
      aiStateSeq++; // an ai-state read still in flight predates the skip
      hideHeldSkip();
      status.textContent =
        `skipped AI analysis of ${body.skipped} screenshot${body.skipped === 1 ? "" : "s"} — kept as evidence` +
        (body.remaining ? `; ${body.remaining} still queued behind a newer screenshot` : "") +
        (body.warning ? `. The activity log entry could not be written: ${body.warning}` : "");
      refreshAiState(caseId, { now: true });
    } catch (e) {
      if (live()) status.textContent = "Could not skip the screenshots: " + e.message;
    }
  }

  // ── Presidio unreachable: Retry, or Continue without Presidio for this case (#1945) ──────────
  //
  // The gate fails closed and is never retried, so an AI call with the analyzer down stops at once.
  // These two buttons are the analyst's way on. Neither runs by itself: continuing without the
  // layer is an evidentiary choice, and the route's activity entry records it.
  let presidioOfferSeq = 0;
  function presidioButtons() {
    return [
      document.getElementById("presidioRetryBtn"),
      document.getElementById("presidioContinueBtn"),
    ];
  }
  function hidePresidioActions() {
    presidioOfferSeq++; // an offer still in flight must not show the buttons after this
    for (const b of presidioButtons()) if (b) b.style.display = "none";
  }
  async function getJson(url) {
    const r = await fetch(url);
    if (!r.ok) throw new Error("HTTP " + r.status);
    return r.json();
  }
  const anonControlUrl = (caseId) => `/cases/${encodeURIComponent(caseId)}/anon-control`;
  async function offerPresidioActions(caseId) {
    if (!caseId) return;
    const seq = ++presidioOfferSeq;
    try {
      const c = await getJson(anonControlUrl(caseId));
      // No analyzer, or the case already stands it down: Presidio cannot be what failed.
      if (!c.presidioConfigured || c.presidio === false) return;
      const h = await getJson("/system/presidio-health");
      if (seq !== presidioOfferSeq || caseId !== activeCaseId || h.reachable !== false) return;
      showPresidioActions(caseId, h.url);
    } catch {
      // An older server without the probe: leave the pill and its message as they are.
    }
  }
  function showPresidioActions(caseId, url) {
    const [retry, cont] = presidioButtons();
    if (!retry || !cont) return;
    const where = url ? " at " + url : "";
    retry.setAttribute(
      "data-tip",
      `Check the Presidio analyzer${where} again. If it answers, AI Re-synthesize starts.`,
    );
    cont.setAttribute(
      "data-tip",
      "Untick Presidio for this case only, then run AI Re-synthesize. Real names are no longer " +
        "detected; the built-in masking (IPs, hosts, users, secrets) stays on. No restart. The " +
        "case activity log records this choice. Tick it again in the Anonymization panel.",
    );
    retry.onclick = () => retryPresidio(caseId);
    cont.onclick = () => continueWithoutPresidio(caseId);
    retry.style.display = "";
    cont.style.display = "";
  }
  async function retryPresidio(caseId) {
    // The buttons are bound to the case they were shown for (#2442): never act on a case left behind.
    if (caseId !== activeCaseId) return hidePresidioActions();
    const status = document.getElementById("status"), live = aiLive(caseId);
    status.textContent = "checking Presidio…";
    try {
      const h = await getJson("/system/presidio-health");
      if (!live()) return;
      if (h.reachable === false) {
        status.textContent =
          "Presidio is still not reachable" +
          (h.url ? " at " + h.url : "") +
          ". Start the analyzer, or continue without Presidio for this case.";
        return;
      }
      hidePresidioActions();
      resynthesize();
    } catch (e) {
      if (live()) status.textContent = "Presidio check failed: " + e.message;
    }
  }
  async function continueWithoutPresidio(caseId) {
    if (caseId !== activeCaseId) return hidePresidioActions(); // no anon-control write to it (#2442)
    const status = document.getElementById("status"), live = aiLive(caseId);
    try {
      // The version the switch is saved against (#1839): a stale one is refused, never overwritten.
      const c = await getJson(anonControlUrl(caseId));
      if (!live()) return; // #2933: a pre-read from before a cancel sends no switch-off
      const r = await fetch(anonControlUrl(caseId), {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ presidio: false, version: c.version }),
      });
      if (!live()) return;
      if (r.status === 409) {
        status.textContent =
          "Nothing changed: another window changed this case's anonymization settings. Press Continue again.";
        return;
      }
      if (!r.ok) throw new Error("HTTP " + r.status);
      hidePresidioActions();
      loadAnonToggle(caseId);
      resynthesize();
    } catch (e) {
      if (live()) status.textContent = "Could not switch Presidio off for this case: " + e.message;
    }
  }

  // Reset the #status line to the normal connected state, but only when it is
  // showing a transient background-work message (so we don't clobber e.g. a
  // "report written: …" notice).
  function clearTransientStatus() {
    const el = document.getElementById("status");
    // An import summary that reports failed files keeps its per-file reasons (#1786): in a mixed
    // batch the landed file's job pushes this idle seconds later, and clearing then erased the only
    // place that said which file failed and why. The next import or action replaces it.
    if (/\d+ file\(s\) failed|screenshot\(s\)[^·]*, \d+ failed/.test(el.textContent)) return;
    // "catching up" is the optimistic message toggleAi() writes when AI is switched on; it must
    // be cleared once the backfill reports idle, or it stays stuck (it's not a live indicator).
    // A finished second opinion's result line ("second opinion: N disagreements …", or its failure)
    // is stale once any later run ends; it outlived an import and a re-synthesis before. Anchored so
    // the in-flight "running second opinion …" line survives the idle its inner synthesis pushes.
    if (
      /synthesiz|applying scope|marking false positive|import|catching up|^second opinion(:| failed| error| not run)/i.test(
        el.textContent,
      )
    ) {
      el.textContent =
        ws && ws.readyState === 1 ? "connected (live)" : "disconnected";
    }
  }

  // ── The correction ───────────────────────────────────────────────────────────────────────────
  //
  // Everything above reacts to a PUSHED event. That was the pill's only source of state, and it is
  // why three bugs were possible: a wrong event (it announced a synthesis the merge gate would
  // refuse), an absent event (it stayed "on hold" after the last Presidio approval cleared), and no
  // event at all (a page reload set it from /health — which is server-wide and cannot know anything
  // about a case — so a reload on a held case read "ready (waiting for activity)").
  //
  // GET /cases/:id/ai-state derives the answer from the case instead. Pushed events stay the fast
  // path for live progress; this is what the pill falls back to whenever it needs the truth rather
  // than the latest rumour.

  // Deterministic ingest on the pill: amber (it is work in flight) but no "AI:" prefix, and the
  // hover says so. Shared by the pushed path above and the derived path below so the two cannot
  // disagree about what an import is.
  function paintIngest(raw) {
    const label = countText(raw);
    const el = document.getElementById("aiStatus");
    el.className = "ai-analyzing";
    el.textContent = label; // no "AI:" prefix — this is deterministic ingest
    el.title = label + " (deterministic import — not AI)";
  }

  /** Render a derived AiState (see companion/src/analysis/aiState.ts) onto the pill. */
  function paintAiState(s, caseId) {
    // The jobs menu offers Re-run on a held job only once no gate holds the case.
    window.setJobsGateCleared?.(caseId, !(s.holds && s.holds.length));
    // A hold rides ALONGSIDE the state: a running import is real work even while synthesis is held,
    // so the pill names the work and appends the hold rather than hiding either one.
    const heldNote = s.holds && s.holds.length ? " (analysis on hold)" : "";
    showHeldSkip(caseId, s.screenshotHold); // #2498
    if (s.state === "off") setAi("off", s.detail || "off");
    else if (s.state === "blocked")
      setAi("blocked", "on hold — " + (s.detail || "waiting on your decision"));
    else if (s.state === "error")
      setAi("error", "error — " + (s.detail || "see server log"));
    else if (s.state === "analyzing") {
      // "analyzing" is derived from ANY active job, and the case's import slot is one of them: a
      // Velociraptor hunt collect holds it as an import-kind job for the whole write phase. That is
      // deterministic ingest, not the model — the same distinction the pushed path draws with
      // isIngest — so an import job paints the way an import event does. Prefixing it "AI:" read as
      // "the AI is synthesizing" to an analyst who had live analysis paused (#1525).
      const first = s.running && s.running[0];
      if (first && first.kind === "import") paintIngest((s.detail || first.label) + heldNote);
      else setAi("analyzing", (s.detail || "working…") + heldNote);
    } else if (s.outOfDate)
      // #1599: a case change that started no synthesis. Not the green "up to date" — the stored
      // conclusions no longer match the case until the analyst presses AI Re-synthesize.
      setAi("stale", s.detail || "conclusions out of date — press Re-synthesize");
    else setAi("idle", s.detail || "up to date");
  }

  // Newest request wins (#1675). The socket reconnect, a tab waking and the Re-synthesize button all
  // call this now, and an answer that lands late — for a case the analyst has left, or behind a
  // newer answer for the same case — must not repaint the pill over the truth.
  let aiStateSeq = 0;
  let aiReadSeq = 0; // #3620: one per refresh call; an answer older than the one painted is dropped
  let aiPaintedRead = 0;
  // #2904: the case the pill was last derived for. The first correction for ANOTHER case puts the
  // pill back to the page's "AI: —" at once, so the case left's state (and its held-screenshot offer)
  // never shows on this one — not even when this case's read fails.
  let aiStateCase = null;
  // #2933: an action's answer (Skip, Retry, Continue) paints only in the generation it was sent in; it
  // moves when the pill's owner changes or a load is cancelled, never on a same-case refresh.
  let aiActGen = 0;
  const aiLive = (caseId, gen = aiActGen) => () => gen === aiActGen && caseId === activeCaseId;
  function resetAiPill() {
    const el = document.getElementById("aiStatus");
    if (el) {
      el.className = "ai-unknown";
      el.textContent = el.title = "AI: —";
    }
    hideHeldSkip();
  }
  // #2915: a cancelled or failed case load puts the pill back to "AI: —" too (no case is loaded).
  // #2940: so does another case opening, at the switch itself — this loader may never run for it, and
  // an action from the first visit to A must not paint after A -> B -> A. A reopen of A keeps it.
  function onAiStateReset(caseId) {
    if (caseId !== null && caseId === aiStateCase) return;
    aiStateSeq++;
    aiActGen++;
    aiStateCase = caseId;
    resetAiPill();
  }
  // `opts.now`: the read follows an analyst's own action (a skip, a Presidio decision, Synthesize), so
  // it goes out at once instead of waiting for a background lane (#3620). The stale guards still apply.
  async function refreshAiState(caseId, opts) {
    // An inactive case is rejected BEFORE the counter moves: a late call for a case the analyst left
    // must not invalidate a correction still in flight for the case on screen.
    if (!caseId || caseId !== activeCaseId) return;
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onAiStateReset);
    if (aiStateCase !== caseId) aiActGen++;
    if (aiStateCase !== null && aiStateCase !== caseId) resetAiPill();
    aiStateCase = caseId;
    // #3620: up to three callers ask at once while a case opens or a job ends (the socket opening,
    // the job refresh, the case load), and on a large case each copy held a connection for minutes
    // outside the page's four-lane cap — an analyst's click waited behind them. One read in flight
    // plus one queued after it. A newer refresh no longer voids the read in flight (it would leave
    // the pill unpainted until the queued read lands); a push, a skip or a case switch still does.
    const read = ++aiReadSeq;
    const lanes = window.DfirCaseLoadProgress;
    if (!(opts && opts.now) && lanes && typeof lanes.runLatestPanelReload === "function")
      return void lanes.runLatestPanelReload("aiState", caseId, () => readAiState(caseId, read));
    return readAiState(caseId, read);
  }
  async function readAiState(caseId, read) {
    const seq = aiStateSeq; // taken when the read starts: a push before that is older than its answer
    try {
      const r = await fetch(`/cases/${encodeURIComponent(caseId)}/ai-state`);
      if (!r.ok) return; // leave the pill as it is; a failed correction must not invent a state
      const s = await r.json();
      if (seq !== aiStateSeq || read < aiPaintedRead || caseId !== activeCaseId) return;
      aiPaintedRead = read;
      aiStateSeq++; // a painted correction is newer than any held-skip answer still in flight
      paintAiState(s, caseId);
    } catch {
      // Never let the corrector be the thing that breaks the page it exists to fix.
    }
  }

  window.applyAiStatus = applyAiStatus;
  window.clearTransientStatus = clearTransientStatus;
  window.refreshAiState = refreshAiState;
})();
