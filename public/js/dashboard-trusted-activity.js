// Trusted-source activity on the forensic timeline (#2561). The analyst marks an IP, an AWS access key
// id or an AWS principal ARN (the account root included) as "ours" or "responder" — from an IOC row's
// label selector or the "Mark a source" form in the IOC panel — and the server tags that source's
// ROUTINE rows `trusted-activity` (grade unchanged; high-impact actions are never tagged). This file:
//   - loads the rows whose trusted tag still holds (GET /cases/:id/trusted-activity — the server
//     re-checks every tag against the current marks, so a stale tag never hides anything);
//   - the "Hide trusted" toggle in the timeline header and the "N trusted" count beside the total;
//   - the "Mark a source" form (value + label) that PUTs the existing attribution route.
// The timeline render (dashboard.html renderTimelineEvents) asks trustedRowsHidden / isTrustedRow /
// trustedCountIn; every read is guarded, so the page works before this file has loaded.
(function () {
  let rows = {};
  let owner = null; // the case the loaded rows belong to; another case's rows are never applied
  let hide = false;

  function owned() {
    return typeof activeCaseId !== "undefined" && owner && owner === activeCaseId ? rows : {};
  }
  function trustedInfo(id) {
    const hit = owned()[String(id)];
    return hit && typeof hit === "object" ? hit : null;
  }
  function isTrusted(id) {
    return !!trustedInfo(id);
  }
  function trustedHidden() {
    return hide;
  }
  function trustedCountIn(list) {
    let n = 0;
    for (const e of list || []) if (e && isTrusted(e.id)) n++;
    return n;
  }
  function trustedTotal() {
    return Object.keys(owned()).length;
  }
  function paintButton() {
    const b = document.getElementById("evTrustedFilterBtn");
    if (!b) return;
    const total = trustedTotal();
    b.hidden = total === 0 && !hide;
    b.textContent = hide ? `Trusted hidden (${total})` : `Hide trusted (${total})`;
    b.classList.toggle("active", hide);
    b.setAttribute("aria-pressed", hide ? "true" : "false");
  }
  function repaintTimeline() {
    paintButton();
    if (typeof renderTimelineEvents === "function" && typeof DfirState !== "undefined")
      renderTimelineEvents(DfirState.lastFt() || []);
  }
  // #3512: a failed read (HTTP 500, an un-retried 503, no answer, a malformed body) keeps the marks
  // this case already has, so "Hide trusted" keeps hiding, and says so in #trustedLoadErr; only a
  // real answer replaces them. Newest read wins. Fails open without js/dashboard-load-error.js.
  const ERR = "trustedLoadErr", WHAT = "the trusted-activity marks";
  let seq = 0, errCase = null;
  const le = () => (typeof DfirLoadError === "undefined" ? null : DfirLoadError);
  function readRows(url) {
    if (le()) return le().read(url);
    return fetch(url).then(
      (r) => r.json().then((d) => ({ r, d }), () => ({ r, d: null })),
      () => ({ r: null, d: null }),
    );
  }
  function rowsOk(res) {
    const d = res && res.r && res.r.ok ? res.d : null;
    return !!(d && d.rows && typeof d.rows === "object" && !Array.isArray(d.rows));
  }
  function clearErr() {
    errCase = null;
    if (le()) return le().clear(ERR);
    const e = document.getElementById(ERR);
    if (e) (e.textContent = ""), (e.style.display = "none");
  }
  function showErr(caseId, res, hasList) {
    errCase = caseId;
    const retry = () => typeof activeCaseId !== "undefined" && activeCaseId === caseId && loadTrustedActivity(caseId);
    if (le()) return le().show(ERR, WHAT, res, { hasList, onRetry: retry });
    const e = document.getElementById(ERR);
    if (e) (e.textContent = `Could not load ${WHAT}.`), (e.style.display = "block");
  }
  function failed(caseId, res) {
    const hasList = owner === caseId;
    if (!hasList) {
      // A newly opened case: the other case's marks and toggle never carry over, as on success.
      const wasHiding = hide || Object.keys(rows).length > 0;
      (rows = {}), (owner = null), (hide = false);
      if (wasHiding) repaintTimeline();
      else paintButton();
    }
    showErr(caseId, res, hasList);
  }
  function loadTrustedActivity(caseId) {
    if (!caseId) return Promise.resolve();
    const mine = ++seq;
    if (errCase && errCase !== caseId) clearErr(); // another case's line never shows over this one
    if (le()) le().busy(ERR);
    return readRows(`/cases/${encodeURIComponent(caseId)}/trusted-activity`)
      .then((res) => {
        if (mine !== seq) return;
        if (typeof activeCaseId !== "undefined" && caseId !== activeCaseId) return;
        if (!rowsOk(res)) return failed(caseId, res);
        clearErr();
        const next = res.d.rows;
        const changed = owner !== caseId || JSON.stringify(next) !== JSON.stringify(rows);
        rows = next;
        if (owner !== caseId) hide = false; // a case switch never carries the toggle over
        owner = caseId;
        if (changed && typeof renderTimelineSoon === "function") paintButton(), renderTimelineSoon();
        else if (changed) repaintTimeline();
        else paintButton();
      })
      .catch((err) => console.warn(`[DFIR] trusted-activity rows failed to load: ${err && err.message}`));
  }
  function toggleTrustedHidden() {
    hide = !hide;
    repaintTimeline();
  }

  // The "Mark a source" form: a value the IOC list may not hold (the account root never becomes an
  // IOC) and a friendly label. Reuses setIocAttribution, which writes the custody entry server-side.
  function markSourceFromForm() {
    const input = document.getElementById("trustedSourceValue");
    const sel = document.getElementById("trustedSourceLabel");
    const value = input ? String(input.value || "").trim() : "";
    const label = sel ? sel.value : "";
    if (!value) {
      if (typeof showToast === "function") showToast("Type an IP, an AWS access key id or an ARN first", "warn");
      return Promise.resolve();
    }
    if (typeof setIocAttribution !== "function") return Promise.resolve();
    return setIocAttribution(value, label === "ours" || label === "responder" ? label : null).then(() => {
      if (input) input.value = "";
      return loadTrustedActivity(typeof activeCaseId !== "undefined" ? activeCaseId : null);
    });
  }

  // The two buttons dispatch through js/dashboard-data-act.js (trustedToggleHidden, trustedMarkSource).
  window.loadTrustedActivity = loadTrustedActivity;
  window.trustedRowInfo = trustedInfo;
  window.isTrustedRow = isTrusted;
  window.trustedRowsHidden = trustedHidden;
  window.trustedCountIn = trustedCountIn;
  window.trustedRowTotal = trustedTotal;
  window.toggleTrustedHidden = toggleTrustedHidden;
  window.markTrustedSourceFromForm = markSourceFromForm;
})();
