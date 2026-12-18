// Responsive toolbar: collapse the button row into an overflow menu when it will not fit
// (#415 tier 3).
//
// WIRING ONLY — no state at module scope. So the module publishes only its initializer, and in
// a <head> script it would measure a toolbar that does not exist yet and collapse nothing.
(function () {
  // Header height reserve (#3855). Connecting a case reveals more toolbar controls, which can wrap
  // the toolbar to a second row 1.5 to 2 s after the page appears and push the case content down.
  // The header's settled height is remembered per window-width bucket and applied as its
  // min-height at init, so a reload at a width already used opens at its final height. The live
  // reserve only rises during a session; a lower settled height is stored once the toolbar has
  // been quiet for SETTLE_MS, so a stale reserve corrects itself on the next reload.
  const RESERVE_VAR = "--header-reserve";
  const RESERVE_KEY = "dfir.headerReserve.";
  const RESERVE_MAX_PX = 400;
  const BUCKET_PX = 50;
  const SETTLE_MS = 5000;

  function readReserve(key) {
    try {
      const n = Number(localStorage.getItem(key));
      return Number.isFinite(n) && n > 0 && n <= RESERVE_MAX_PX ? Math.round(n) : 0;
    } catch {
      return 0;
    }
  }
  function writeReserve(key, px) {
    try {
      localStorage.setItem(key, String(px));
    } catch {
      /* storage unavailable or full: the reserve just does not carry to the next reload */
    }
  }
  // The header's height without the reserve: the lowest child edge plus the bottom padding.
  function naturalHeight(hdr) {
    const top = hdr.getBoundingClientRect().top;
    let bottom = top;
    for (const child of hdr.children) {
      const r = child.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) continue; // not rendered
      const mb = parseFloat(getComputedStyle(child).marginBottom) || 0;
      bottom = Math.max(bottom, r.bottom + mb);
    }
    const hs = getComputedStyle(hdr);
    const pad = (parseFloat(hs.paddingBottom) || 0) + (parseFloat(hs.borderBottomWidth) || 0);
    return Math.ceil(bottom - top + pad);
  }
  function createHeaderReserve(hdr) {
    const rootStyle = document.documentElement.style;
    let key = "";
    let live = 0;
    let peak = 0;
    let settleTimer = null;
    function apply(px) {
      live = px;
      if (px > 0) rootStyle.setProperty(RESERVE_VAR, px + "px");
      else rootStyle.removeProperty(RESERVE_VAR);
    }
    function settle() {
      settleTimer = null;
      if (peak > 0 && peak < readReserve(key)) writeReserve(key, peak);
    }
    function syncBucket() {
      const next = RESERVE_KEY + Math.round(window.innerWidth / BUCKET_PX);
      if (next === key) return;
      key = next;
      peak = 0;
      apply(readReserve(key));
    }
    // Called after every toolbar refit and header resize, once layout has settled for the frame.
    function note() {
      syncBucket();
      const h = naturalHeight(hdr);
      if (h <= 0 || h > RESERVE_MAX_PX) return;
      peak = Math.max(peak, h);
      if (h > live) apply(h);
      if (h > readReserve(key)) writeReserve(key, h);
      if (settleTimer) clearTimeout(settleTimer);
      settleTimer = setTimeout(settle, SETTLE_MS);
    }
    syncBucket();
    return { note };
  }

  // The statements the inline block ran at module scope, in their original order.
  function initResponsiveToolbar() {
    (function () {
      const tb = document.getElementById("toolbarMain");
      if (!tb) return;
      let queued = false;
      const hdr = document.querySelector("header");
      const reserve = hdr ? createHeaderReserve(hdr) : null;
      let noteQueued = false;
      // The reserve is raised a frame later, never inside the ResizeObserver callback, so raising
      // it cannot feed back into the observer that reported the growth.
      function noteReserve() {
        if (!reserve || noteQueued) return;
        noteQueued = true;
        requestAnimationFrame(() => {
          noteQueued = false;
          reserve.note();
        });
      }
      // One action-row height, from a real visible action button. Never the clear button inside
      // the case box (#2870): it comes first in the toolbar, is hidden while the box is empty
      // (height 0) and is only 18px tall otherwise, so it made every width look wrapped (#2883).
      function actionRowHeight() {
        for (const b of tb.querySelectorAll("button")) {
          if (b.closest(".case-picker-wrap")) continue;
          if (b.offsetHeight > 0) return b.offsetHeight;
        }
        return 34;
      }
      function fitToolbar() {
        if (queued) return;
        queued = true;
        requestAnimationFrame(() => {
          queued = false;
          tb.classList.remove("icons-only"); // measure with full labels showing
          const rowH = actionRowHeight();
          if (tb.scrollHeight > rowH * 1.6) tb.classList.add("icons-only"); // it wrapped → collapse
          if (reserve) reserve.note();
        });
      }
      // React to viewport width changes via the (full-width, height-stable) header, so toggling
      // the class on toolbarMain — which only changes its HEIGHT — never re-triggers a loop. A
      // height change only updates the reserve.
      if (window.ResizeObserver && hdr) {
        let lastW = -1;
        new ResizeObserver((es) => {
          const w = es[0].contentRect.width;
          if (Math.abs(w - lastW) > 1) {
            lastW = w;
            fitToolbar();
          } else {
            noteReserve();
          }
        }).observe(hdr);
      } else {
        window.addEventListener("resize", fitToolbar);
      }
      // React to dynamic label changes (Enrich/Anon/AI toggle text, Collapse/Expand, case load),
      // and to a badge shown or hidden after load (#3812): the observer runs before the next
      // paint and the refit in the frame after, so a toolbar that would wrap collapses before the
      // wrapped row is ever painted. `class` is watched because safe-dom.js turns every
      // element.style write into a generated class, so a `style.display` reveal never touches
      // the style attribute. Attribute changes on toolbarMain itself are skipped: they are our
      // own icons-only toggle, and reacting to them would loop.
      if (window.MutationObserver) {
        new MutationObserver((changes) => {
          const affectsToolbarLayout = changes.some((change) => {
            if (change.type === "attributes" && change.target === tb) return false;
            const target =
              change.target.nodeType === 1
                ? change.target
                : change.target.parentElement;
            return !target || !target.closest("#jobsMenu");
          });
          if (affectsToolbarLayout) fitToolbar();
        }).observe(tb, {
          childList: true,
          characterData: true,
          subtree: true,
          attributes: true,
          attributeFilter: ["hidden", "style", "class"],
        });
      }
      fitToolbar();
    })();
  }

  window.initResponsiveToolbar = initResponsiveToolbar;
})();
