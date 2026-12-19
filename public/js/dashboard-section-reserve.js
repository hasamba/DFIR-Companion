// Section height reserve (#3917).
//
// On a reload the sections fill in one by one as the case's reads answer, and each one that grows
// (or the cockpit's viewport-tall "Loading…" placeholder, #1791, shrinking to its real height)
// moves every section under it. In the Analyst view, where many sections are on screen, that came
// to a layout shift of 0.24-0.40 several seconds after the page appeared.
//
// So each section's settled height is remembered per case and window-width bucket, and when the
// URL opens that case the next time, the height is held as the section's min-height until its own
// content reaches it. Once loaded, the page is the same as without the reserve:
//   - a section's reserve comes off as soon as its content is as tall as the reserve;
//   - every reserve comes off once the case-open panel reads are in and the sections have been
//     quiet for QUIET_MS, and at HOLD_MAX_MS at the latest (not at the analyst's first click: that
//     would move the page under the pointer);
//   - a collapsed section never keeps one (dashboard-layout.css applies it only to open sections).
// The heights are stored when the sections settle, and never after the analyst's first input, so
// a row the analyst expands does not inflate the next reload's reserve. A stale reserve (the case
// got smaller) is corrected at the next settle.
(function () {
  const STORE_KEY = "dfir.sectionReserve";
  const MAX_ENTRIES = 20; // case + width-bucket entries kept, most recent last
  const MAX_PX = 6000;
  const BUCKET_PX = 50; // same bucket width as the header reserve (#3855)
  const QUIET_MS = 4000;
  const HOLD_MAX_MS = 30000;
  const HELD_ATTR = "data-height-reserved";
  const RESERVE_VAR = "--section-reserve";

  let started = false;

  function bucketKey(caseId) {
    return caseId + "|" + Math.round(window.innerWidth / BUCKET_PX);
  }
  function sane(px) {
    const n = Number(px);
    return Number.isFinite(n) && n > 0 && n <= MAX_PX ? Math.round(n) : 0;
  }
  function readAll() {
    try {
      const v = JSON.parse(localStorage.getItem(STORE_KEY) || "{}");
      return v && typeof v === "object" && !Array.isArray(v) ? v : {};
    } catch {
      return {};
    }
  }
  function readEntry(key) {
    const v = readAll()[key];
    const out = {};
    if (!v || typeof v !== "object") return out;
    for (const [id, px] of Object.entries(v)) if (sane(px)) out[id] = sane(px);
    return out;
  }
  function writeEntry(key, map) {
    try {
      const all = readAll();
      delete all[key]; // re-inserted last, so the oldest entries are the ones trimmed
      all[key] = map;
      const keys = Object.keys(all);
      for (const k of keys.slice(0, Math.max(0, keys.length - MAX_ENTRIES))) delete all[k];
      localStorage.setItem(STORE_KEY, JSON.stringify(all));
    } catch {
      /* storage unavailable or full: the reserve just does not carry to the next reload */
    }
  }
  const sections = () => [...document.querySelectorAll("main > section[id]")];

  // The section's border-box height without the reserve: the lowest child edge plus the bottom
  // padding and border (the same measure as the header reserve's).
  function naturalHeight(sec) {
    const top = sec.getBoundingClientRect().top;
    let bottom = top;
    for (const child of sec.children) {
      const r = child.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) continue; // not rendered
      const mb = parseFloat(getComputedStyle(child).marginBottom) || 0;
      bottom = Math.max(bottom, r.bottom + mb);
    }
    const ss = getComputedStyle(sec);
    const pad = (parseFloat(ss.paddingBottom) || 0) + (parseFloat(ss.borderBottomWidth) || 0);
    return Math.ceil(bottom - top + pad);
  }

  // The case-open panel strip (case-load-progress.js) is up and short of 100% while the case's
  // panel reads are still being answered. A slow read can leave the sections quiet for seconds.
  function panelsLoading() {
    const bar = document.getElementById("panelProgressBar");
    if (!bar || !bar.classList.contains("ppb-active")) return false;
    return parseFloat(bar.style.getPropertyValue("--ppb-w")) < 100;
  }

  /** Hold the remembered section heights for the case the URL opens. Once per page load. */
  function initSectionReserve(caseId) {
    if (started || !caseId) return;
    started = true;
    const key = bucketKey(caseId);
    const map = readEntry(key);
    const held = new Map();
    let recording = true;
    let quietTimer = null;
    let checkQueued = false;

    function release(sec) {
      sec.removeAttribute(HELD_ATTR);
      sec.style.removeProperty(RESERVE_VAR);
      held.delete(sec);
    }
    function releaseAll() {
      for (const sec of [...held.keys()]) release(sec);
    }
    function record() {
      if (!recording) return;
      if (bucketKey(caseId) !== key) {
        recording = false; // the window was resized: these heights belong to another bucket
        return;
      }
      for (const sec of sections()) {
        if (held.has(sec) || sec.classList.contains("collapsed")) continue;
        const h = sane(sec.getBoundingClientRect().height); // 0 for a hidden section: kept as is
        if (h) map[sec.id] = h;
      }
      writeEntry(key, { ...map });
    }
    function settle() {
      quietTimer = null;
      if (!held.size && !recording) return; // nothing left to do on this page
      if (panelsLoading()) {
        quietTimer = setTimeout(settle, QUIET_MS); // a pause between answers, not the end of them
        return;
      }
      releaseAll();
      record();
    }
    function check() {
      checkQueued = false;
      for (const [sec, px] of [...held]) {
        if (sec.classList.contains("collapsed") || naturalHeight(sec) >= px - 1) release(sec);
      }
      if (quietTimer) clearTimeout(quietTimer);
      quietTimer = setTimeout(settle, QUIET_MS);
    }
    // Read a frame later, never inside the observer callback, like the header reserve.
    function queueCheck() {
      if (checkQueued) return;
      checkQueued = true;
      requestAnimationFrame(check);
    }
    // The reserves stay: letting go here would shrink every section still loading, under the
    // pointer that just pressed. Only the recording stops.
    function onInput() {
      recording = false;
      window.removeEventListener("pointerdown", onInput, true);
      window.removeEventListener("keydown", onInput, true);
    }

    for (const sec of sections()) {
      const px = map[sec.id];
      if (!px) continue;
      sec.style.setProperty(RESERVE_VAR, px + "px");
      sec.setAttribute(HELD_ATTR, "");
      held.set(sec, px);
    }
    window.addEventListener("pointerdown", onInput, true);
    window.addEventListener("keydown", onInput, true);
    setTimeout(releaseAll, HOLD_MAX_MS);
    if (window.ResizeObserver) {
      // A held section keeps its size while its content grows, so its children are watched too.
      const ro = new ResizeObserver(queueCheck);
      for (const sec of sections()) {
        ro.observe(sec);
        if (held.has(sec)) for (const child of sec.children) ro.observe(child);
      }
    }
    queueCheck();
  }

  window.initSectionReserve = initSectionReserve;
})();
