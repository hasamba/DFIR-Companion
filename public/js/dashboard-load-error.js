// A panel's load-error line (#3502). Before this, eleven panels turned any failed read (HTTP 500, an
// un-retried 503, a 404, the server not answering) into an empty list, so a failure read as "nothing
// here": no custody records, nothing pending Presidio approval, no handoff checkpoints...
//
// The rule every caller follows: only a real list may replace what is on screen. read() never
// rejects, so a failure is a value the panel can act on; ok() says whether the answer is a real list;
// show() says what is true in the panel's own error element: "Could not load <what>" when the panel
// has nothing for this case yet, "Could not refresh <what> ... showing the last successful load" when
// it has rows on screen. The server's own message goes in the tooltip only (it can be an exception
// string), escaped. Retry, where a panel asks for one, disables itself on click and while a load is
// out, so repeated clicks never stack requests. No automatic retry: busy answers are already retried
// by dashboard-busy-retry.js.
//
// Same idea as the Playbook's own line (dashboard-playbook-load-error.js, #3494).
// NOT AN ES MODULE: published as window.DfirLoadError. Panels fail open without it.
(function () {
  "use strict";

  /** GET url; resolves { r, d }: r null when the server did not answer, d null when it was not JSON. */
  function read(url) {
    return fetch(url).then(
      (r) => r.json().then((d) => ({ r, d }), () => ({ r, d: null })),
      () => ({ r: null, d: null }),
    );
  }

  /** True when the answer is a real list: an OK response whose body has an array under `key`. */
  function ok(res, key) {
    const d = res && res.d;
    if (!res || !res.r || !res.r.ok || !d || typeof d !== "object") return false;
    return key === undefined || Array.isArray(d[key]);
  }

  function reasonOf(res) {
    const r = res && res.r;
    return !r ? "the server did not answer" : r.ok ? "unexpected answer" : `HTTP ${r.status}`;
  }

  /** The sentence for a failure, plain text (the caller escapes or uses textContent). */
  function text(what, res, hasList) {
    return hasList
      ? `Could not refresh ${what} (${reasonOf(res)}). Showing the last successful load.`
      : `Could not load ${what} (${reasonOf(res)}).`;
  }

  /**
   * Writes the failure into element #id. opts: { hasList, onRetry, panel } — Retry only when onRetry
   * is given. `panel` is the panel's js/dashboard-panel-defer.js key: with no list (the caller has
   * blanked another case's rows) the section mask may come off, so this line and Retry can be seen.
   */
  function show(id, what, res, opts) {
    const e = document.getElementById(id);
    if (!e) return;
    const o = opts || {};
    const d = res && res.d;
    const detail = d && typeof d.error === "string" ? d.error : "";
    e.style.display = "block";
    e.innerHTML =
      `<span title="${escAttr(detail)}">${esc(text(what, res, o.hasList))}</span>` +
      (o.onRetry ? ` <button id="${escAttr(id)}Retry" type="button">Retry</button>` : "");
    const defer = typeof DfirPanelDefer !== "undefined" ? DfirPanelDefer : null;
    if (!o.hasList && o.panel && defer && typeof defer.ownLine === "function") defer.ownLine(o.panel);
    const retry = o.onRetry ? document.getElementById(`${id}Retry`) : null;
    if (!retry) return;
    retry.disabled = false;
    retry.onclick = () => {
      if (retry.disabled) return;
      retry.disabled = true;
      o.onRetry();
    };
  }

  function clear(id) {
    const e = document.getElementById(id);
    if (!e) return;
    e.innerHTML = "";
    e.style.display = "none";
  }

  /** A load is out: a Retry already on screen cannot start another one. */
  function busy(id) {
    const retry = document.getElementById(`${id}Retry`);
    if (retry) retry.disabled = true;
  }

  window.DfirLoadError = { read, ok, text, show, clear, busy };
})();
