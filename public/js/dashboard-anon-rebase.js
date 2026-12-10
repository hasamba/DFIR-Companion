// The Anonymization modal's stale-save rebase (#1839), moved out of dashboard-presidio.js (#3526) to
// keep that file under its 800-line limit. Pure: no DOM, no state, no fetch.
//
// NOT AN ES MODULE: published as window.DfirAnonRebase. dashboard-presidio.js re-exports it as
// window.rebaseAnonCustom so its merge rules stay unit-tested through the old name.
(function () {
  "use strict";

  // #1839: re-apply the analyst's unsaved edits on top of the list another window saved. Additions
  // and category changes are kept. A removal is NOT re-applied: the other window may have just hidden
  // that value again, and the stricter choice wins — the analyst removes it again on purpose.
  function rebase(base, working, server, max) {
    const key = (e) => e.value.trim().toLowerCase();
    const baseBy = new Map(base.map((e) => [key(e), e]));
    const workBy = new Set(working.map(key));
    const merged = server.map((e) => ({ ...e }));
    const at = new Map(merged.map((e, i) => [key(e), i]));
    let kept = 0;
    let dropped = 0;
    for (const w of working) {
      const b = baseBy.get(key(w));
      if (b && b.value === w.value && b.category === w.category && b.match === w.match) continue; // not an edit
      if (at.has(key(w))) merged[at.get(key(w))] = { ...w };
      else if (merged.length >= max) {
        dropped++;
        continue;
      } else {
        at.set(key(w), merged.length);
        merged.push({ ...w });
      }
      kept++;
    }
    const removed = base.filter((e) => !workBy.has(key(e)) && at.has(key(e))).map((e) => e.value);
    return { merged, kept, dropped, removed };
  }

  window.DfirAnonRebase = { rebase };
})();
