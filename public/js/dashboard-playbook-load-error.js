// The Playbook panel's load-error line (#3494). Its own element (#pbLoadErr) above the task list, so
// a failed refresh never rebuilds the list: tasks already on screen, and anything the analyst is
// typing in a hunt box, stay exactly as they are. Before this, any error answer was drawn as an
// empty playbook ("No tasks yet"), which read as the playbook having been wiped.
//
// show() says what is true: "Could not load" when this case has no list yet, "Could not refresh ...
// showing the tasks from the last successful load" when it has one. The server's own message goes in
// the tooltip only (it can be an exception string). Retry is disabled while a load is out, so repeated
// clicks never stack whole-case syncs. No automatic retry: busy answers are already retried by
// dashboard-busy-retry.js, and the next live playbook push reloads anyway.
// NOT AN ES MODULE: published as window.DfirPlaybookLoadError.
(function () {
  "use strict";

  function el() {
    return document.getElementById("pbLoadErr");
  }

  function clear() {
    const e = el();
    if (!e) return;
    e.innerHTML = "";
    e.style.display = "none";
  }

  /** opts: { hasList, reason, detail, loading, onRetry } */
  function show(opts) {
    const e = el();
    if (!e) return;
    const head = opts.hasList ? "Could not refresh the playbook" : "Could not load the playbook";
    const tail = opts.hasList ? " Showing the tasks from the last successful load." : "";
    e.style.display = "block";
    e.innerHTML =
      `<span title="${escAttr(opts.detail || "")}">${esc(head)} (${esc(opts.reason)}).${esc(tail)}</span> ` +
      `<button id="pbLoadRetry" type="button">Retry</button>`;
    const retry = document.getElementById("pbLoadRetry");
    if (!retry) return;
    retry.disabled = !!opts.loading;
    retry.onclick = () => {
      if (!retry.disabled) opts.onRetry();
    };
  }

  /** null when the answer is a real task list; otherwise { reason, detail } for show(). */
  function failureOf(r, d) {
    if (r && r.ok && d && Array.isArray(d.tasks)) return null;
    const reason = !r ? "the server did not answer" : r.ok ? "unexpected answer" : `HTTP ${r.status}`;
    return { reason, detail: d && typeof d.error === "string" ? d.error : "" };
  }

  /** The panel's whole load state in one call: no failure clears the line. */
  function renderState(fail, opts) {
    return fail ? show({ ...fail, ...opts }) : clear();
  }

  /**
   * GET the case's playbook and decide whether the answer is a real task list: resolves
   * { d, fail } where `fail` is null for a usable list. Decoding is part of the read, so a render
   * error in the caller can never be mistaken for a network failure. The fetch is issued in the
   * caller's synchronous body, so a lane-capped panel load still counts it (case-load-progress.js).
   */
  function read(caseId) {
    return fetch(`/cases/${caseId}/playbook`).then(
      (r) =>
        r.json().then(
          (d) => ({ d, fail: failureOf(r, d) }),
          () => ({ d: null, fail: failureOf(r, null) }),
        ),
      () => ({ d: null, fail: failureOf(null, null) }),
    );
  }

  window.DfirPlaybookLoadError = { show, clear, failureOf, renderState, read };
})();
