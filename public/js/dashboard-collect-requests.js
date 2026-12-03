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

  const STATUS_TEXT = {
    open: "not imported yet",
    satisfied: "covered by a later import",
  };

  function paint() {
    document.querySelectorAll(".collect-window-status[data-collect-key]").forEach((el) => {
      const r = requests.get(el.getAttribute("data-collect-key"));
      if (!r) {
        el.textContent = "";
        el.className = "collect-window-status";
        return;
      }
      const state = r.status === "partial" ? r.missingText || "partly covered" : STATUS_TEXT[r.status] || "";
      el.textContent = r.windowText ? `window ${r.windowText} · ${state}` : state;
      el.className = `collect-window-status collect-status-${r.status}`;
    });
  }

  function load(caseId) {
    if (!caseId) return;
    const gen = ++loadGen;
    currentCaseId = caseId;
    fetch(`/cases/${encodeURIComponent(caseId)}/collect-requests`)
      .then((r) => (r.ok ? r.json() : { requests: [] }))
      .then((j) => {
        if (gen !== loadGen || caseId !== currentCaseId) return;
        requests = new Map((j.requests || []).map((r) => [r.requestKey, r]));
        paint();
      })
      .catch(() => {});
  }

  // Called by render() each time the directives are redrawn: repaint from the cache at once, then
  // refresh it (debounced) — an import may have changed what is covered.
  function refreshCollectRequests() {
    const el = document.getElementById("caseId");
    const caseId = el ? el.value.trim() : "";
    if (caseId !== currentCaseId) requests = new Map();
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
    const el = document.getElementById("caseId");
    const caseId = el ? el.value.trim() : "";
    if (!caseId) return;
    fetch(`/cases/${encodeURIComponent(caseId)}/collect-requests`)
      .then((r) => (r.ok ? r.json() : { requests: [] }))
      .then((j) => {
        requests = new Map((j.requests || []).map((r) => [r.requestKey, r]));
        currentCaseId = caseId;
        paint();
        run(requests.get(key));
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
