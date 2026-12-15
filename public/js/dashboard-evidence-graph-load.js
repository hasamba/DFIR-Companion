// The Evidence Chain graph's two reads — the graph and the lateral-movement paths — and their
// load-error lines (#3642). Split out of js/dashboard-evidence-graph.js, which was at its size cap.
//
// Before this, a failed read (HTTP 500, an un-retried 503, the server not answering, a malformed
// body) was kept as the data: the graph said "No causal chains yet", the paths list "No lateral
// movement…", and a layer toggle redrew that from the cached error. Now each read follows the
// shared rule (js/dashboard-load-error.js, #3502): only a real answer replaces what is on screen; a
// failure says so in the panel's own line with Retry, keeps this case's last good load on a refresh,
// and never leaves another case's graph or chains on screen. Like the asset graph (#3638), while
// nothing could be read the panel says "Not loaded", even on a redraw.
//
// The data itself stays in js/dashboard-evidence-graph.js, which hands each read its hooks:
// set(data) stores (null drops), paint() redraws. state() is the text the panel shows while it has
// no data for the case on screen: "" (draw normally), loading, not loaded, or stopped.
// NOT AN ES MODULE: published as window.DfirEvGraphRead. Fails open without DfirLoadError.
(function () {
  "use strict";
  const LOADING = "Loading this case's data…";
  const le = () => (typeof DfirLoadError === "undefined" ? null : DfirLoadError);
  function read(url) {
    if (le()) return le().read(url);
    return fetch(url).then(
      (r) => r.json().then((d) => ({ r, d }), () => ({ r, d: null })),
      () => ({ r: null, d: null }),
    );
  }
  function onScreen(caseId) {
    const el = document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  }
  const isObj = (d) => !!d && typeof d === "object";
  // Only what the renderers can draw counts as an answer.
  const graphUsable = (d) => isObj(d) && Array.isArray(d.nodes) && Array.isArray(d.edges);
  const pathsUsable = (d) => Array.isArray(d) && d.every((p) => isObj(p) && Array.isArray(p.hostIds) && Array.isArray(p.hops));

  // One read: a seq token (only the newest load paints), the case whose data is held, the case whose
  // error line is up, and the text shown while there is no data.
  function reader(errId, what, usable, hooks) {
    let seq = 0, owner = null, errCase = null, state = "";
    const line = (fn, ...a) => le() && le()[fn](errId, ...a);
    const drop = (text) => ((owner = null), (state = text), hooks.set(null), hooks.paint());
    // A cancelled case load: nothing is loading any more, and the error line was another load's.
    function reset(caseId) {
      if (caseId !== null) return;
      seq++, (errCase = null), line("clear");
      if (state === LOADING) {
        const stopped = typeof DfirPanelDefer !== "undefined" && DfirPanelDefer.stoppedText;
        drop(stopped || "Not loaded — the case load was stopped.");
      }
    }
    function fail(caseId, res) {
      const hasList = owner === caseId;
      if (!hasList) drop(`Not loaded — ${what} could not be read.`);
      errCase = caseId;
      line("show", what, res, { hasList, panel: "evidenceGraph", onRetry: () => hooks.retry(caseId) });
    }
    function load(caseId, url) {
      if (typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function")
        DfirPanelDefer.onReset(reset);
      const mine = ++seq;
      if (errCase !== caseId) (errCase = null), line("clear"); // another case's line goes now
      // Another case's data goes at once; so does its "Not loaded".
      if ((owner !== null && owner !== caseId) || (owner === null && state && state !== LOADING)) drop(LOADING);
      line("busy");
      const live = () => mine === seq && onScreen(caseId);
      return read(url)
        .then((res) => {
          if (!live()) return;
          if (!(res.r && res.r.ok && usable(res.d))) return fail(caseId, res);
          (owner = caseId), (errCase = null), (state = ""), line("clear");
          hooks.set(res.d);
          hooks.paint();
        })
        .catch(() => {
          // The read never rejects, so the renderer choked on the answer: say so, draw nothing of it.
          if (live()) (owner = null), fail(caseId, { r: { ok: true }, d: null });
        });
    }
    return { load, state: () => state };
  }

  /** hooks: { graph: { set, paint, retry }, paths: { set, paint, retry } } */
  function create(hooks) {
    return {
      graph: reader("evGraphLoadErr", "the evidence graph", graphUsable, hooks.graph),
      paths: reader("evPathsLoadErr", "the lateral movement paths", pathsUsable, hooks.paths),
    };
  }

  window.DfirEvGraphRead = { create };
})();
