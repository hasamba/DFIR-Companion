// Collect requests (#3231): the coverage status of each collect directive on the Next Steps and Key
// Questions panels, and its Copy request button.
//
// The server works out what a later import covered (GET /cases/:id/collect-requests, from the forensic
// timeline only) and writes the plain-text request; this module only fills the status slot that
// collectDirectiveHtml (js/dashboard-render.js) leaves on each directive, and copies the text. The key
// is the server's request key (host|source plus the window), so two requests for one mailbox on two
// days never share a button.
(function () {
  let requests = new Map();
  // #3530: the case whose answer filled `requests` ("" when empty), the case the newest read is for,
  // and the case whose directives render() last drew. Request keys are host|source|window, so two
  // cases can share one: nothing may paint or copy unless all of these agree with the case on screen.
  let cacheCaseId = "";
  let currentCaseId = "";
  let renderedCaseId = "";
  let loadGen = 0;
  let timer = null;
  // #3502: the newest read for this case failed. A failure keeps the statuses already painted (marked
  // as not refreshed) and never paints "not imported yet" from an empty list it never received.
  let loadFail = false;
  const le = () => (typeof DfirLoadError === "undefined" ? null : DfirLoadError);
  const read = (u) => (le() ? le().read(u) : fetch(u).then((r) => r.json().then((d) => ({ r, d }))));
  const isList = (res) => !!(res && res.r && res.r.ok && res.d && Array.isArray(res.d.requests));
  const onScreen = () => ((document.getElementById("caseId") || {}).value || "").trim();
  const defer = () => (typeof DfirPanelDefer === "undefined" ? null : DfirPanelDefer);
  // #3530: true while the case `caseId` is still the one open (no switch, cancel or reopen since).
  const caseLive = (caseId) => {
    const d = defer();
    const live = d && typeof d.actionLive === "function" ? d.actionLive(caseId) : null;
    return () => (live ? live() : true) && onScreen() === caseId;
  };

  const STATUS_TEXT = {
    open: "not imported yet",
    satisfied: "covered by a later import",
  };

  function paint() {
    // #3530: a list for another case than the drawn directives is no list at all.
    const usable = cacheCaseId !== "" && cacheCaseId === renderedCaseId;
    document.querySelectorAll(".collect-window-status[data-collect-key]").forEach((el) => {
      const r = usable ? requests.get(el.getAttribute("data-collect-key")) : null;
      if (!r) {
        el.textContent = loadFail ? "coverage unknown — could not load" : "";
        el.className = "collect-window-status";
        return;
      }
      const state = r.status === "partial" ? r.missingText || "partly covered" : STATUS_TEXT[r.status] || "";
      const stale = loadFail ? " · could not refresh" : "";
      el.textContent = (r.windowText ? `window ${r.windowText} · ${state}` : state) + stale;
      el.className = `collect-window-status collect-status-${r.status}`;
    });
  }

  // #3530: a new case drops the old one at once — its queued refresh, its reads in flight (the
  // generation moves) and its cached list — instead of waiting for the debounced load.
  function resetForCase(caseId) {
    clearTimeout(timer);
    timer = null;
    loadGen++;
    requests = new Map();
    cacheCaseId = "";
    loadFail = false;
    currentCaseId = caseId;
  }

  function load(caseId) {
    if (!caseId || onScreen() !== caseId) return; // #3530: a refresh queued for a case left
    const gen = ++loadGen;
    currentCaseId = caseId;
    return read(`/cases/${encodeURIComponent(caseId)}/collect-requests`)
      .then((res) => {
        if (gen !== loadGen || caseId !== currentCaseId || onScreen() !== caseId) return;
        loadFail = !isList(res);
        if (!loadFail) (requests = new Map(res.d.requests.map((r) => [r.requestKey, r]))), (cacheCaseId = caseId);
        paint();
      })
      .catch(() => {});
  }

  // Called by render() each time the directives are redrawn, with the case they belong to: repaint
  // from the cache at once, then refresh it (debounced) — an import may have changed what is covered.
  function refreshCollectRequests(drawnCaseId) {
    const caseId = onScreen();
    renderedCaseId = typeof drawnCaseId === "string" && drawnCaseId ? drawnCaseId.trim() : caseId;
    if (caseId !== currentCaseId) resetForCase(caseId);
    paint();
    clearTimeout(timer);
    timer = setTimeout(() => loadLatest(caseId), 400);
  }

  // #3620: render() calls the refresh above on every redraw, and a case open redraws ~25 times. The
  // read now goes through the page's four-lane cap, one in flight plus one trailing read, so it no
  // longer stacks copies on the connections an analyst's click needs. Without the cap module (a
  // cached old copy) it reads directly, as before.
  function loadLatest(caseId) {
    const api = window.DfirCaseLoadProgress;
    if (caseId && api && typeof api.runLatestPanelReload === "function")
      api.runLatestPanelReload("collectRequests", caseId, () => load(caseId));
    else load(caseId);
  }

  // `live` (#3530): checked again before the textarea fallback, which runs after a rejected
  // clipboard write — by then another case may be open.
  function copyText(text, done, live) {
    const fallback = () => {
      if (live && !live()) return;
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        done(true);
      } catch {
        done(false);
      }
      ta.remove();
    };
    if (navigator.clipboard && navigator.clipboard.writeText)
      navigator.clipboard.writeText(text).then(() => done(true), fallback);
    else fallback();
  }

  function flash(btn, label) {
    const old = btn.getAttribute("data-label") || btn.textContent;
    btn.setAttribute("data-label", old);
    btn.textContent = label;
    setTimeout(() => (btn.textContent = old), 1600);
  }

  function onCopyClick(ev) {
    const btn = ev.target && ev.target.closest && ev.target.closest(".collect-copy-request");
    if (!btn) return;
    const key = btn.getAttribute("data-collect-key");
    const caseId = onScreen();
    if (!caseId) return;
    // #3530: the button belongs to the case render() last drew. Until the case on screen is drawn,
    // a button left from the previous case copies nothing — not its old list, not the new case's.
    if (renderedCaseId !== caseId) return flash(btn, "Not available yet");
    const live = caseLive(caseId);
    const run = (r) => {
      if (!live()) return;
      if (!r || !r.copyText) return flash(btn, "Not available yet");
      copyText(r.copyText, (ok) => live() && flash(btn, ok ? "Copied" : "Copy failed"), live);
    };
    // #3530: the cache is used only when it holds the list of the case on screen.
    const have = cacheCaseId === caseId ? requests.get(key) : null;
    if (have) return run(have);
    const gen = ++loadGen; // #3502: the newest read owns the cache, whichever path made it
    read(`/cases/${encodeURIComponent(caseId)}/collect-requests`)
      .then((res) => {
        if (!live()) return; // #3502/#3530: an answer for a case left (or reopened) neither paints nor copies
        if (!isList(res)) return flash(btn, "Could not load");
        const fresh = new Map(res.d.requests.map((r) => [r.requestKey, r]));
        if (gen === loadGen)
          (requests = fresh), (cacheCaseId = caseId), (currentCaseId = caseId), (loadFail = false), paint();
        run(fresh.get(key));
      })
      .catch(() => live() && flash(btn, "Copy failed"));
  }

  // #3530: a case open, reopen or cancelled load drops the old case's list and reads at once, even
  // before render() draws the new case. The drawn directives stay the old case's until it does.
  // Reopening the case already shown retires its timer and reads but keeps its last good list, so a
  // failed next read still shows that coverage, marked as not refreshed (#3502).
  function onCollectReset(caseId) {
    const id = typeof caseId === "string" ? caseId.trim() : "";
    if (id && id === cacheCaseId) {
      clearTimeout(timer);
      timer = null;
      loadGen++;
      currentCaseId = id;
    } else resetForCase(id);
    paint();
  }

  // Bound once from the page's init: one delegated handler for every Copy request button.
  let bound = false;
  function initCollectRequests() {
    if (bound) return;
    bound = true;
    document.addEventListener("click", onCopyClick);
    const d = defer();
    if (d && typeof d.onReset === "function") d.onReset(onCollectReset);
  }

  window.initCollectRequests = initCollectRequests;
  window.refreshCollectRequests = refreshCollectRequests;
})();
