// Responsive toolbar: collapse the button row into an overflow menu when it will not fit
// (#415 tier 3).
//
// WIRING ONLY — one statement forty lines long, no declarations and no state. So the module
// publishes only its initializer, and in a <head> script that statement would measure a toolbar
// that does not exist yet and collapse nothing.
(function () {
  // The statements the inline block ran at module scope, in their original order.
  function initResponsiveToolbar() {
    (function () {
      const tb = document.getElementById("toolbarMain");
      if (!tb) return;
      let queued = false;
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
        });
      }
      // React to viewport width changes via the (full-width, height-stable) header, so toggling
      // the class on toolbarMain — which only changes its HEIGHT — never re-triggers a loop.
      const hdr = document.querySelector("header");
      if (window.ResizeObserver && hdr) {
        let lastW = -1;
        new ResizeObserver((es) => {
          const w = es[0].contentRect.width;
          if (Math.abs(w - lastW) > 1) {
            lastW = w;
            fitToolbar();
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
