// Custom tooltip — the hover card the dashboard shows instead of the browser's own title text
// (#415 tier 3).
//
// Wiring only. The responsive-toolbar guard that sits at the end of this range belongs to another
// extraction and stays in the page.
(function () {
  // ── Custom tooltip ────────────────────────────────────────────────────────
  // Native `title` tooltips can't be CSS-styled (Chrome rendered the first line brighter
  // than the rest). For toolbar controls we use `data-tip` + this one styled element,
  // positioned below the control and clamped to the viewport. Uniform flat colour.

  // The statements the inline block ran at module scope.
  function initTooltip() {
    (function () {
      const tip = document.createElement("div");
      tip.className = "tip";
      tip.id = "sharedTip";
      tip.setAttribute("role", "tooltip");
      tip.style.display = "none";
      document.body.appendChild(tip);
      let cur = null;
      function show(el) {
        const t = el.getAttribute("data-tip");
        if (!t) return;
        tip.textContent = t;
        tip.style.display = "block";
        el.setAttribute("aria-describedby", tip.id); // read out with the control
        const z = window.pageZoom ? window.pageZoom() : 1; // text-size zoom (js/dashboard-theme.js)
        const r = el.getBoundingClientRect();
        const tw = tip.offsetWidth * z,
          th = tip.offsetHeight * z;
        let left = Math.min(r.left, window.innerWidth - tw - 8);
        if (left < 8) left = 8;
        let top = r.bottom + 6;
        if (top + th > window.innerHeight - 8) top = r.top - th - 6;
        tip.style.left = left / z + "px";
        tip.style.top = Math.max(8, top) / z + "px";
      }
      function hide() {
        tip.style.display = "none";
        if (cur) cur.removeAttribute("aria-describedby");
        cur = null;
      }
      document.addEventListener("mouseover", (e) => {
        const el = e.target.closest && e.target.closest("[data-tip]");
        if (el && el !== cur) {
          hide();
          cur = el;
          show(el);
        }
      });
      document.addEventListener("mouseout", (e) => {
        const el = e.target.closest && e.target.closest("[data-tip]");
        if (el && el === cur) hide();
      });
      document.addEventListener("focusin", (e) => {
        const el = e.target.closest && e.target.closest("[data-tip]");
        if (el) {
          hide();
          cur = el;
          show(el);
        }
      });
      document.addEventListener("focusout", hide);
      // Tabbing to a control below the fold scrolls the page; the tip follows it instead of closing.
      const onScroll = () => {
        const r = cur && cur.matches(":focus-visible") && cur.getBoundingClientRect();
        if (r && r.bottom > 0 && r.top < window.innerHeight) show(cur);
        else hide();
      };
      window.addEventListener("scroll", onScroll, true);
    })();
  }

  window.initTooltip = initTooltip;
})();
