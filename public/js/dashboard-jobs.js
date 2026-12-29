// Background jobs (#225) — the jobs badge, its menu, and the live event/IOC counters —
// extracted from dashboard.html (issue #415, tier 3). The last banner holding feature code.
//
// It took three commits to get here, and none of them were about this feature:
//   - esc() and escAttr() were declared under this banner with 125 and 66 call sites. Page
//     vocabulary; moved to sit with SEV.
//   - the deep-pass panel's five controls were wired here, so the initializer range was two
//     features' load-time work interleaved.
//   - three guard stanzas from earlier extractions sit inside the line range and stay put.
//
// What is left has one escape: _jobsCache, read by js/dashboard-deep-pass.js to answer 'is a
// deep pass running'. It asks runningJob(kind) now — a question, not the array, so nothing
// outside can mutate the cache the badge renders from.
(function () {
  "use strict";

  // clicking it opens a popover to view recent jobs and cancel a long/stuck one. Fed by GET
  // /api/jobs and refreshed on the job_changed WS event.
  let _jobsCache = [];
  // WHICH CASE _jobsCache DESCRIBES. A job id only means anything inside its own case, and every
  // Cancel button in the popover POSTs one — so a cache drawn under the wrong case offers to kill
  // work in a case the analyst has already left. Nothing needed this while a failed read emptied
  // the cache; now that a failed read KEEPS it (see loadJobs), the cache outlives a case switch and
  // has to say whose it is.
  let _jobsCacheCaseId = "";
  let _jobsMenuShape = "";
  let _jobsLoadPromise = null;
  let _jobsLoadCaseId = "";
  let _jobsLoadSeq = 0; // the newest read; only its answer may write the cache (#2400)
  const JOB_UI_REFRESH_MS = 1000;
  const JOBS_MENU_ROWS = 12; // rows the popover renders; active jobs are never crowded out of them
  let _jobUiRefreshTimer = null;
  let _jobUiRefreshRunning = false;
  let _jobUiRefreshQueued = false;
  let _jobUiRefreshCaseId = "";
  let _jobUiRefreshGen = 0; // bumped when an abandonment releases a refresh stuck on a dead read
  // Does any gate (Presidio, duplicate host) still hold the case? Fed by the AI pill's derived
  // state (js/dashboard-ai-status.js). Unknown counts as holding, so no Re-run is offered on a guess.
  let _gateClearedCaseId = "";
  function setJobsGateCleared(caseId, cleared) {
    const next = cleared ? caseId : "";
    if (next === _gateClearedCaseId) return;
    _gateClearedCaseId = next;
    renderJobs();
  }
  function gateCleared() {
    return !!_gateClearedCaseId && _gateClearedCaseId === jobsCaseId();
  }
  // Resolve the connected case id from the input element. NOTE: a bare `caseId` at this outer
  // script scope resolves to the #caseId DOM ELEMENT (browsers expose id'd elements as window
  // globals), NOT the string — so we must read `.value` here rather than trust any argument.
  function jobsCaseId() {
    const el = document.getElementById("caseId");
    return el && typeof el.value === "string" ? el.value.trim() : "";
  }
  // The cache, but only when it belongs to the case on screen. THE ONE READ EVERY CONSUMER USES —
  // the badge, the popover, the deep-pass lock and runningJob() — because a stale-case answer is
  // wrong for all four in the same way, and one of them can cancel the wrong job.
  function jobsForCurrentCase() {
    return _jobsCacheCaseId && _jobsCacheCaseId === jobsCaseId() ? _jobsCache : [];
  }
  function loadJobs() {
    const cid = jobsCaseId();
    if (!cid) return Promise.resolve();
    if (_jobsLoadPromise && _jobsLoadCaseId === cid) return _jobsLoadPromise;
    _jobsLoadCaseId = cid;
    const seq = ++_jobsLoadSeq;
    // THROW, don't substitute an empty list. A non-ok answer — an expired session's 401, a 500, a
    // request the server dropped while it was overloaded — used to be mapped to `{ jobs: [] }`,
    // which emptied the cache and hid the badge: the case was drawn as idle at the exact moment the
    // analyst needed to see (and cancel) the run the header pill was claiming. Reported as "the AI
    // chip still shows running, no jobs chip at all". A failed read means we learned nothing, so
    // fall through to the catch and keep the last known answer — the same rule refreshAiState
    // follows in js/dashboard-ai-status.js. Only a real answer may empty the badge.
    //
    // "The last known answer" is scoped to the case it was read for. jobsForCurrentCase() enforces
    // that on every read; the render in the catch is what repaints a badge still showing the case
    // the analyst just left.
    const request = fetch(`/api/jobs?caseId=${encodeURIComponent(cid)}`)
      .then((r) => {
        if (!r.ok) throw new Error("jobs HTTP " + r.status);
        return r.json();
      })
      .then((d) => {
        if (cid !== jobsCaseId()) return;
        if (seq !== _jobsLoadSeq) return; // a newer read superseded this one; its answer wins
        _jobsCache = Array.isArray(d.jobs) ? d.jobs : [];
        _jobsCacheCaseId = cid;
        renderJobs();
      })
      .catch(() => renderJobs())
      .finally(() => {
        if (_jobsLoadPromise === request) {
          _jobsLoadPromise = null;
          _jobsLoadCaseId = "";
        }
      });
    _jobsLoadPromise = request;
    return request;
  }
  // AN ABANDONED READ NEVER SETTLES (#2400). The case load and the reconnect catch-up hand an
  // abandoned request a promise that stays pending for ever (js/case-load-progress.js), and
  // runPanelLoaders announces each abandonment. Without this, a cancelled load followed by a retry of
  // the same case got that dead promise back from loadJobs for the rest of the session, and
  // runJobUiRefresh, awaiting it, held its running flag on — so no job_changed push refreshed the
  // chip, the cockpit or the parked provenance panels again. A refresh still waiting on its timer is
  // dropped rather than re-armed: a case switch and a reconnect both re-read jobs themselves, and
  // after a cancel nothing may read the case the analyst walked out of.
  function resetJobsLoads() {
    _jobsLoadPromise = null;
    _jobsLoadCaseId = "";
    _jobUiRefreshGen++;
    clearTimeout(_jobUiRefreshTimer);
    _jobUiRefreshTimer = null;
    _jobUiRefreshQueued = false;
    _jobUiRefreshRunning = false;
  }
  if (typeof addEventListener === "function")
    addEventListener("dfir:panel-requests-abandoned", resetJobsLoads);
  // WHICH CASE THE SOCKET HAS FED (#1453). Once a push has carried a job list for the case on
  // screen, the refresh stops re-reading it over HTTP: the push IS the answer, and the HTTP read is
  // the thing that never arrived while an import was running — every lane held by a panel read
  // waiting on the case worker, "importing" in the header pill, no jobs chip anywhere. A bare push
  // from an older server (no `jobs` field) leaves this empty and keeps the HTTP read.
  let _jobsPushCaseId = "";
  // A `job_changed` push. `jobs` is the case's job list when the server sends one (#1453): it is
  // applied and drawn synchronously — the chip must not wait on an HTTP lane — and the provenance
  // hand-off (#1447) runs at once so a finished import releases the parked reloads without a
  // round trip. The timed refresh still follows for the cockpit (and, without a list, the read).
  // `snapshotAt` marks the list the server sends when the socket connects. It reports no change, so
  // the refresh reads the cockpit only when the one on screen was read before it (cockpitReadSince).
  // Any real push in the same wait makes it a plain refresh again.
  let _jobUiRefreshSince = null;
  function scheduleJobUiRefresh(caseId, jobs, snapshotAt) {
    const cid = caseId || jobsCaseId();
    if (!cid) return;
    const waiting = _jobUiRefreshQueued && _jobUiRefreshCaseId === cid;
    _jobUiRefreshSince = snapshotAt && (!waiting || _jobUiRefreshSince) ? snapshotAt : null;
    if (Array.isArray(jobs)) applyJobsPush(cid, jobs);
    _jobUiRefreshCaseId = cid;
    _jobUiRefreshQueued = true;
    if (_jobUiRefreshTimer || _jobUiRefreshRunning) return;
    _jobUiRefreshTimer = setTimeout(runJobUiRefresh, JOB_UI_REFRESH_MS);
  }
  function applyJobsPush(cid, jobs) {
    if (cid !== jobsCaseId()) return; // a push for the case the analyst just left
    _jobsCache = jobs;
    _jobsCacheCaseId = cid;
    _jobsPushCaseId = cid;
    renderJobs();
    if (typeof flushDeferredIocProvenanceReloads === "function") flushDeferredIocProvenanceReloads();
    // The last job ending is the one moment no ai_status event covers (#1525): a hunt collect
    // pushes "idle" BEFORE it releases the import slot, so the pill's re-read on that event still
    // finds the slot running and paints it — and the release itself arrives only as this push.
    // Re-derive here, and only at rest: while a job runs, the pushed detail ("evtx import — 3/10")
    // is richer than the derived label and must not be overwritten. Not gated on "the cache saw it
    // running" — a reload mid-hunt never did, and the pill still has to clear.
    if (!jobs.some(isActiveJob)) window.refreshAiState?.(cid);
  }
  function isActiveJob(j) {
    return j.status === "running" || j.status === "queued";
  }
  // #3620: the refresh's cockpit read lands as the case-load overlay closes, so it takes one of the
  // page's four background lanes. Its answer is awaited: an abandoned read never settles, and
  // resetJobsLoads releases the refresh then. A run the reloader drops never starts its loader.
  function pooledCockpit(cid) {
    const api = window.DfirCaseLoadProgress;
    if (!api || typeof api.runPanelReload !== "function") return loadCockpit(cid);
    let out = null;
    api.runPanelReload("jobCockpit", cid, () => {
      out = loadCockpit(cid);
    });
    return out || Promise.resolve();
  }
  function refreshCockpit(cid, since) {
    if (!since || typeof cockpitReadSince !== "function") return pooledCockpit(cid);
    cockpitReadSince(cid, since, () => pooledCockpit(cid));
    return Promise.resolve();
  }
  async function runJobUiRefresh() {
    _jobUiRefreshTimer = null;
    const since = _jobUiRefreshSince;
    _jobUiRefreshSince = null;
    const cid = _jobUiRefreshCaseId;
    if (!cid || cid !== jobsCaseId()) {
      _jobUiRefreshQueued = false;
      return;
    }
    _jobUiRefreshQueued = false;
    _jobUiRefreshRunning = true;
    const gen = _jobUiRefreshGen;
    try {
      const jobsRead = _jobsPushCaseId === cid ? Promise.resolve() : loadJobs();
      await Promise.all([jobsRead, refreshCockpit(cid, since)]);
      if (gen !== _jobUiRefreshGen) return; // released by an abandonment; a newer refresh owns this
      // #1447: the IOC-provenance panels park their reloads while an import runs; now that the
      // cache knows the current job set, let them fire if the import is gone.
      if (typeof flushDeferredIocProvenanceReloads === "function") flushDeferredIocProvenanceReloads();
    } finally {
      if (gen === _jobUiRefreshGen) {
        _jobUiRefreshRunning = false;
        if (_jobUiRefreshQueued && _jobUiRefreshCaseId === jobsCaseId()) {
          _jobUiRefreshTimer = setTimeout(runJobUiRefresh, JOB_UI_REFRESH_MS);
        }
      }
    }
  }
  function rebuildJobsMenu(menu, views, synthLine) {
    menu.innerHTML =
      `<h3>Background jobs</h3>` +
      `<div class="jobs-last-synth">${esc(synthLine)}</div>` +
      (views.length
        ? views.map(jobRowHtml).join("")
        : `<div class="jobs-empty">No jobs yet.</div>`);
    menu
      .querySelectorAll(".job-cancel")
      .forEach((b) =>
        b.addEventListener("click", () => cancelJob(b.dataset.job, b)),
      );
    menu
      .querySelectorAll(".job-resume")
      .forEach((b) =>
        b.addEventListener("click", () => resumeJob(b.dataset.job, b)),
      );
    menu
      .querySelectorAll(".job-rerun")
      .forEach((b) =>
        b.addEventListener("click", () => rerunJob(b.dataset.job, b)),
      );
  }
  function renderJobs() {
    const badge = document.getElementById("jobsBadge");
    const menu = document.getElementById("jobsMenu");
    if (!badge || !menu) return;
    const cached = jobsForCurrentCase();
    const running = cached.filter(
      (j) => j.status === "running" || j.status === "queued",
    );
    const attention = cached.filter(
      (j) =>
        j.resumable &&
        (j.status === "interrupted" ||
          (j.status === "failed" && j.failure && j.failure.retryable)),
    );
    // ALWAYS SHOWN, "⚙ 0 jobs" at rest. A chip that hid at zero could not answer "did the last
    // re-synthesis run, and when?" — the history lived behind a button that was not there.
    let badgeText;
    if (running.length) {
      badgeText = `⚙ ${running.length} job${running.length > 1 ? "s" : ""}`;
    } else if (attention.length) {
      badgeText = `⚠ ${attention.length} job${attention.length > 1 ? "s" : ""} need attention`;
    } else {
      badgeText = "⚙ 0 jobs";
    }
    badge.style.display = "";
    if (badge.textContent !== badgeText) badge.textContent = badgeText;
    const synthLine = lastSynthesisLine(cached);
    const badgeTitle = `Background jobs — click to view or cancel running work. ${synthLine}`;
    if (badge.title !== badgeTitle) badge.title = badgeTitle;
    // EVERY job the badge counts, then the newest finished rows to fill the remaining budget.
    // Taking the newest 12 rows outright let a burst of finished rows fill all 12 and push the
    // work the badge was counting off the end — "⚙ 3 jobs" over a list with no queued row in it.
    // Order is preserved (newest first): this only chooses WHICH rows fit, never reorders them.
    const shown = new Set(running.concat(attention).map((j) => j.id));
    for (const j of cached) {
      if (shown.size >= JOBS_MENU_ROWS) break;
      shown.add(j.id);
    }
    const cleared = gateCleared();
    // The list is newest first, so the first job of a kind is the newest one.
    const newest = new Map();
    for (const j of cached) if (!newest.has(j.kind)) newest.set(j.kind, j.id);
    const views = cached
      .filter((j) => shown.has(j.id))
      .map((j) =>
        jobMenuView(j, { gateCleared: cleared, newestOfKind: newest.get(j.kind) === j.id }),
      );
    const shape = JSON.stringify(
      views.map((v) => [v.job.id, v.cancel, v.resume, v.rerun]),
    );
    if (shape !== _jobsMenuShape) rebuildJobsMenu(menu, views, synthLine);
    else {
      menu
        .querySelectorAll(".job-row")
        .forEach((row, i) => updateJobRow(row, views[i]));
      const synthEl = menu.querySelector && menu.querySelector(".jobs-last-synth");
      if (synthEl && synthEl.textContent !== synthLine) synthEl.textContent = synthLine;
    }
    _jobsMenuShape = shape;
    applyHeavyAiJobLock(); // deep pass ↔ synthesis mutual lock + the deep-pass progress line (#204)
  }
  function cancelJob(id, btn) {
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Cancelling…";
    }
    fetch(`/api/jobs/${encodeURIComponent(id)}/cancel`, { method: "POST" })
      .then((r) => {
        if (!r.ok && r.status === 404)
          document.getElementById("status").textContent =
            "Job endpoint missing — restart the companion server.";
      })
      .catch(() => {})
      .finally(() => loadJobs());
  }
  function resumeJob(id, btn) {
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Resuming…";
    }
    fetch(`/api/jobs/${encodeURIComponent(id)}/resume`, { method: "POST" })
      .then(async (r) => {
        const body = await r.json().catch(() => ({}));
        if (!r.ok)
          document.getElementById("status").textContent =
            body.error || "Job could not resume.";
      })
      .catch(() => {})
      .finally(() => loadJobs());
  }

  // Start a held run again, once its gate has cleared. A hold is final on the server, so this is a
  // NEW run, started by the same control the analyst would press — its own locks and checks apply.
  function rerunJob(id, btn) {
    const job = jobsForCurrentCase().find((j) => j.id === id);
    if (!job) return;
    const say = (text) => (document.getElementById("status").textContent = text);
    // Re-run never disables itself. The target control locks itself synchronously, so a second
    // press lands on the check below and says why. A Re-run disable had no path back when the
    // start ran nothing — a cancelled confirm or a refused POST left it dead (#2196).
    const press = (buttonId) => {
      const b = document.getElementById(buttonId);
      if (!b) return say(`Cannot re-run the ${job.kind} — its control is not on this page. Reload the dashboard.`);
      if (b.disabled) return say(`Cannot re-run the ${job.kind} now — ${b.title || "another AI job is running"}.`);
      b.click();
    };
    if (job.kind === "synthesis") return press("synthesize");
    if (job.kind === "second-opinion") return press("secondOpinion");
    if (job.kind === "deep-pass") {
      const floor = job.parameters && job.parameters.minSeverity;
      if (typeof floor !== "string" || !floor) return say("Cannot re-run this deep pass — its severity floor is unknown. Open Deep pass and pick one.");
      if (deepPassBusy() || runningJob("synthesis")) return say("Cannot re-run the deep pass now — a heavy AI job is already running for this case.");
      // Show the panel, so the run's progress and result are on screen.
      document.getElementById("deepPassBtn")?.click();
      runDeepPass(floor);
    }
  }

  // Deep pass (#282) moved to js/dashboard-deep-pass.js (#415 tier 3). Its guarded wiring
  // block below is what reports it missing.

  // The job registry's `exclusive` flag only supersedes jobs of the SAME kind, and the deep pass's
  // own closing synthesize() is not registered as a "synthesis" job — so a Re-synthesize started
  // mid-run would race the deep pass's write and one of the two results would be silently lost.
  // Nothing server-side prevents that, so the buttons lock each other out here.
  function applyHeavyAiJobLock() {
    const dp = deepPassBusy();
    const synth = jobsForCurrentCase().some(
      (j) =>
        j.kind === "synthesis" &&
        (j.status === "running" || j.status === "queued"),
    );
    const synthBtn = document.getElementById("synthesize");
    const soBtn = document.getElementById("secondOpinion");
    for (const btn of [synthBtn, soBtn]) {
      if (!btn) continue;
      btn.disabled = dp;
      if (dp)
        btn.title =
          "A deep pass is running — it ends in a synthesis of its own, so this would overwrite it.";
      else btn.removeAttribute("title");
    }
    // #1753 — this push runs mid-run too, and it used to re-enable the button the click had just
    // disabled; a second click then started an overlapping run whose result replaced the first.
    const soRunning = jobsForCurrentCase().some(
      (j) =>
        j.kind === "second-opinion" &&
        (j.status === "running" || j.status === "queued"),
    );
    // No native title here: the button carries a data-tip, and a title would stack a second
    // tooltip on it (noDoubleTooltip.test.ts). The status line already says a run is in progress.
    if (soBtn && soRunning) soBtn.disabled = true;
    // Same for Re-synthesize (#1800 triage): a running synthesis, or a click whose POST has not
    // settled yet (its job may not be in this list), keeps the button off.
    if (synthBtn && (synth || window.resynthesizeInFlight?.())) synthBtn.disabled = true;
    const cancel = document.getElementById("deepPassCancel");
    if (cancel) cancel.style.display = deepPassJob() ? "" : "none";
    const prog = document.getElementById("deepPassProgress");
    const job = deepPassJob();
    if (prog && job) {
      // The detail already names the batch ("reading batch 2 of 3"); a done/total count beside
      // it differs by one and reads as a second, conflicting number.
      prog.textContent = countText(job.detail) || "running";
    }
    if (synth && !dp) {
      const run = document.getElementById("deepPassRun");
      if (run) {
        run.disabled = true;
        run.title = "A synthesis is running — wait for it to finish.";
        return;
      }
    }
    applyDeepPassGate();
  }

  // GUARDED AS A BLOCK, and these two names are the sentinel. Both are passed as REFERENCES, so a
  // ReferenceError fires while the argument is evaluated — before addEventListener is entered —
  // and takes the rest of this script with it. Same shape as the KEV block (#475).
  //
  // Deliberately NOT stubbed by js/dashboard-facade.js: a stub would make this test pass, wire a
  // no-op to the button, and silence the chip. A name that a guard tests is evidence, and the
  // facade may only ever replace work.
  // The deep-pass panel's own controls moved with the feature to js/dashboard-deep-pass.js

  // Poll the capture count (new screenshots arrive via the extension, not the WS) every 5s while
  // the tab is VISIBLE; pause entirely when it's hidden — background tabs were just emitting an
  // idle GET/min (browser-throttled) for no benefit. Resumes (and refreshes once) on re-focus.
  function startCount() {
    if (!countTimer && countUpdate && !document.hidden)
      countTimer = setInterval(countUpdate, 5000);
  }
  function stopCount() {
    if (countTimer) {
      clearInterval(countTimer);
      countTimer = null;
    }
  }
  // Retire the poller for good, as opposed to stopCount()'s "pause while hidden".
  //
  // CLEARING countUpdate IS THE WHOLE POINT. stopCount() only drops the timer, and countUpdate
  // still closes over the case id it was built for — so the visibilitychange handler below, which
  // calls countUpdate() and startCount() on every return to the tab, would resurrect a 5-second
  // poll against a case the analyst has cancelled. Used by the case-load cancel path, which has no
  // replacement case to re-point the poller at.
  function retireCount() {
    stopCount();
    countUpdate = null;
  }

  // SINGLE-FLIGHT (#3486). A tick that finds this poller's request still out sends nothing. On a
  // large case the browser's six connections were held by slow panel reads; every 5 s tick queued
  // one more count request behind them (dozens, each Stalled for minutes), and once the jam cleared
  // they all went out together. The poll function IS the poller's identity: pollCount replaces
  // countUpdate and retireCount clears it, so an old case's request neither blocks the new case's
  // first one (countBusy names a different function) nor paints over it (countUpdate moved on).
  let countBusy = null; // the poll function whose request is on the wire
  function pollCount(caseId) {
    stopCount();
    // #3486 review: the case on screen moves before the new case's loader replaces this poll, so a
    // tick or an answer for the case just left is dropped by the on-screen check too.
    const onScreen = () => {
      const el = document.getElementById("caseId");
      return !el || typeof el.value !== "string" || el.value.trim() === caseId;
    };
    const tick = () => {
      if (countBusy === tick || !onScreen()) return;
      countBusy = tick;
      let started = false;
      const read = () => {
        started = true;
        fetch(`/cases/${caseId}/captures/count`)
          .then((r) => r.json())
          .then((d) => {
            if (countUpdate === tick && onScreen()) document.getElementById("captureCountNum").textContent = d.count;
          })
          .catch(() => {})
          .then(() => {
            if (countBusy === tick) countBusy = null;
          });
      };
      // #3620: the 5 s tick read outside the page's four-lane cap, so it took one of the two
      // connections kept free for the analyst's clicks. It now takes a lane (inline when the case
      // load is already running it). A tick the reloader drops — the case it names is no longer the
      // one on screen — never starts, and must not leave the poller marked busy for good.
      const api = window.DfirCaseLoadProgress;
      if (api && typeof api.runPanelReload === "function") api.runPanelReload("captureCount", caseId, read);
      else read();
      if (!started && countBusy === tick) countBusy = null;
    };
    countUpdate = tick;
    countUpdate();
    startCount();
  }

  // Inline IOC quick-actions (#221) live in public/js/dashboard-ioc-quick-actions.js.

  // What dashboard-deep-pass.js asks: the running/queued job of a kind, if any.
  function runningJob(kind) {
    return jobsForCurrentCase().find((j) => j.kind === kind && isActiveJob(j));
  }

  // The badge and the outside-click close. Both bind to markup.
  function initJobs() {
    // The visibility pause. It ran at MODULE scope in the inline script, where that was harmless;
    // here it is load-time work like any other listener. Third time in #415 I have split the main
    // range and not the tail I appended to it — the lifecycle gate caught all three.
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) stopCount();
      else {
        if (countUpdate) countUpdate();
        startCount();
      }
    });

    document.getElementById("jobsBadge").addEventListener("click", () => {
      const menu = document.getElementById("jobsMenu");
      const show = menu.style.display === "none";
      menu.style.display = show ? "" : "none";
      if (show) loadJobs();
    });
    document.addEventListener("click", (e) => {
      const menu = document.getElementById("jobsMenu");
      if (!menu || menu.style.display === "none") return;
      if (!menu.contains(e.target) && e.target.id !== "jobsBadge")
        menu.style.display = "none";
    });
  }

  window.initJobs = initJobs;
  window.runningJob = runningJob;
  window.applyHeavyAiJobLock = applyHeavyAiJobLock;
  window.cancelJob = cancelJob;
  window.loadJobs = loadJobs;
  window.setJobsGateCleared = setJobsGateCleared;
  window.pollCount = pollCount;
  window.retireCount = retireCount;
  window.scheduleJobUiRefresh = scheduleJobUiRefresh;
})();
