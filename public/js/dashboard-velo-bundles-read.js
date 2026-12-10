// The Velociraptor bundle read and its load-error line (#3512). One GET /bundles feeds two surfaces:
// the run list on the dashboard (js/dashboard-velo-collect.js) and the shared library in Settings →
// Velociraptor (js/dashboard-velo-triage.js). Before this, a failed read (HTTP 500, an un-retried 503,
// no answer) became an empty list, so both surfaces said "No bundles yet".
//
// veloBundlesRead() resolves the list only for the NEWEST read with a real answer: an OK response
// whose body is an array of bundles carrying an id and an artifact list (what the renderers read).
// Anything else resolves null and both surfaces say the load failed — "Could not load" when nothing
// was loaded yet, "Could not refresh ... showing the last successful load" when a list is on screen —
// and keep what they show. The triage module owns the list itself; this file holds only the read's
// sequence number. veloBundlesInvalidate() retires a read in flight, for a write (a saved time-scope
// correction) that patches the list in place. Fails open without js/dashboard-load-error.js.
// NOT AN ES MODULE: classic script, published names below.
(function () {
  "use strict";
  const ERR_IDS = ["veloRunLoadErr", "veloBundlesLoadErr"];
  const WHAT = "the Velociraptor bundles";
  let seq = 0;

  const le = () => (typeof DfirLoadError === "undefined" ? null : DfirLoadError);

  function read(url) {
    if (le()) return le().read(url);
    return fetch(url).then(
      (r) => r.json().then((d) => ({ r, d }), () => ({ r, d: null })),
      () => ({ r: null, d: null }),
    );
  }

  function bundlesOk(res) {
    const d = res && res.r && res.r.ok ? res.d : null;
    return (
      Array.isArray(d) &&
      d.every((b) => b && typeof b === "object" && typeof b.id === "string" && Array.isArray(b.artifacts))
    );
  }

  function clear() {
    for (const id of ERR_IDS) {
      if (le()) le().clear(id);
      else {
        const e = document.getElementById(id);
        if (e) (e.textContent = ""), (e.style.display = "none");
      }
    }
  }

  function show(res, hasList, onRetry) {
    for (const id of ERR_IDS) {
      if (le()) le().show(id, WHAT, res, { hasList, onRetry });
      else {
        const e = document.getElementById(id);
        if (e) (e.textContent = `Could not load ${WHAT}.`), (e.style.display = "block");
      }
    }
  }

  /** Resolves the bundle list, or null when this read failed or a newer one superseded it. */
  function veloBundlesRead(hasList, onRetry) {
    const mine = ++seq;
    if (le()) ERR_IDS.forEach((id) => le().busy(id)); // a Retry on either surface cannot stack reads
    return read("/bundles").then((res) => {
      if (mine !== seq) return null;
      if (!bundlesOk(res)) {
        show(res, hasList, onRetry);
        return null;
      }
      clear();
      return res.d;
    });
  }

  // The retired read never answers, so a Retry it disabled is freed here; the line stays as it was.
  function veloBundlesInvalidate() {
    seq++;
    for (const id of ERR_IDS) {
      const retry = document.getElementById(`${id}Retry`);
      if (retry) retry.disabled = false;
    }
  }

  window.veloBundlesRead = veloBundlesRead;
  window.veloBundlesInvalidate = veloBundlesInvalidate;
})();
