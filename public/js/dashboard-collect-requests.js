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
  let currentCaseId = "";
  let loadGen = 0;
  let timer = null;
  // #3502: the newest read for this case failed. A failure keeps the statuses already painted (marked
  // as not refreshed) and never paints "not imported yet" from an empty list it never received.
  let loadFail = false;
  const le = () => (typeof DfirLoadError === "undefined" ? null : DfirLoadError);
  const read = (u) => (le() ? le().read(u) : fetch(u).then((r) => r.json().then((d) => ({ r, d }))));
  const isList = (res) => !!(res && res.r && res.r.ok && res.d && Array.isArray(res.d.requests));
  const onScreen = () => ((document.getElementById("caseId") || {}).value || "").trim();

  const STATUS_TEXT = {
    open: "not imported yet",
    satisfied: "covered by a later import",
  };

  function paint() {
    document.querySelectorAll(".collect-window-status[data-collect-key]").forEach((el) => {
      const r = requests.get(el.getAttribute("data-collect-key"));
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

  function load(caseId) {
    if (!caseId) return;
    const gen = ++loadGen;
    currentCaseId = caseId;
    read(`/cases/${encodeURIComponent(caseId)}/collect-requests`)
      .then((res) => {
        if (gen !== loadGen || caseId !== currentCaseId) return;
        loadFail = !isList(res);
        if (!loadFail) requests = new Map(res.d.requests.map((r) => [r.requestKey, r]));
        paint();
      })
      .catch(() => {});
  }

  // Called by render() each time the directives are redrawn: repaint from the cache at once, then
  // refresh it (debounced) — an import may have changed what is covered.
  function refreshCollectRequests() {
    const el = document.getElementById("caseId");
    const caseId = el ? el.value.trim() : "";
    if (caseId !== currentCaseId) (requests = new Map()), (loadFail = false);
    paint();
    clearTimeout(timer);
    timer = setTimeout(() => load(caseId), 400);
  }

  function copyText(text, done) {
    const fallback = () => {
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
    const have = requests.get(key);
    const run = (r) => {
      if (!r || !r.copyText) return flash(btn, "Not available yet");
      copyText(r.copyText, (ok) => flash(btn, ok ? "Copied" : "Copy failed"));
    };
    if (have) return run(have);
    const caseId = onScreen();
    if (!caseId) return;
    const gen = ++loadGen; // #3502: the newest read owns the cache, whichever path made it
    read(`/cases/${encodeURIComponent(caseId)}/collect-requests`)
      .then((res) => {
        if (onScreen() !== caseId) return; // #3502: an answer for a case left neither paints nor copies
        if (!isList(res)) return flash(btn, "Could not load");
        const fresh = new Map(res.d.requests.map((r) => [r.requestKey, r]));
        if (gen === loadGen) (requests = fresh), (currentCaseId = caseId), (loadFail = false), paint();
        run(fresh.get(key));
      })
      .catch(() => flash(btn, "Copy failed"));
  }

  // Bound once from the page's init: one delegated handler for every Copy request button.
  let bound = false;
  function initCollectRequests() {
    if (bound) return;
    bound = true;
    document.addEventListener("click", onCopyClick);
  }

  window.initCollectRequests = initCollectRequests;
  window.refreshCollectRequests = refreshCollectRequests;
})();
