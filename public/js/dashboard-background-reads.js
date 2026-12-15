// Background reads (#3620): a read the dashboard sends by itself — a start-up check, a case-open
// extra, a timer's poll — takes one of the page's four background lanes (js/case-load-progress.js),
// so two of the browser's six connections to the server stay free for whatever the analyst clicks.
//
// Wrap the AUTOMATIC call site, never the function: the same function called from a click still goes
// out at once. `dfirBackgroundRead(key, fn)` runs fn as one page-wide background read (never dropped
// or abandoned); `dfirBackgroundRead(key, fn, caseId)` runs it as one of that case's reads, dropped
// when the case is not on screen and abandoned (its promise never settles) on a switch — use that
// only where nothing holds a lock across the read. Returns the promise fn returned (or a resolved one).
//
// The inline boot script runs before the ES modules do, and a module can run before the lane module
// has. So until DOMContentLoaded (by which time every module has run) a call with no lanes yet waits
// for it; after that, no lanes means an old cached module: fn runs directly, as before this change.
// `dfirBackgroundFetch(url)` is the one-read shorthand: a page-wide background `fetch(url)`.
(function () {
  let ready = typeof document === "undefined" || document.readyState === "complete";
  const waiting = [];
  if (!ready)
    document.addEventListener(
      "DOMContentLoaded",
      () => {
        ready = true;
        waiting.splice(0).forEach((go) => go());
      },
      { once: true },
    );

  function lanes() {
    const api = typeof window !== "undefined" ? window.DfirCaseLoadProgress : null;
    return api && typeof api.runBackground === "function" ? api : null;
  }

  function start(key, fn, caseId) {
    const api = lanes();
    if (!api) return fn();
    let out;
    const loader = () => {
      out = fn();
    };
    if (caseId) api.runPanelReload(key, caseId, loader);
    else api.runBackground(key, loader);
    return out;
  }

  function dfirBackgroundRead(key, fn, caseId) {
    if (ready || lanes()) return Promise.resolve(start(key, fn, caseId));
    return new Promise((resolve, reject) => {
      waiting.push(() => {
        try {
          resolve(start(key, fn, caseId));
        } catch (err) {
          reject(err);
        }
      });
    });
  }

  window.dfirBackgroundRead = dfirBackgroundRead;
  // One background GET, for a fire-and-forget `fetch(url).then(...)` chain at an automatic call site.
  window.dfirBackgroundFetch = (url, init) => dfirBackgroundRead(String(url), () => fetch(url, init));
})();
