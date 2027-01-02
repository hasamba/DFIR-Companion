// One press, one request. A dialog button that sends something is held while its request runs: a
// second press does nothing, the buttons that would close the dialog are disabled, and neither
// Escape nor a click on the backdrop takes the dialog, and with it the outcome, off the screen.
//
// The dialog carries aria-busy="true" meanwhile, the mark js/a11y/modal.js already honours (#2463).
// NOT AN ES MODULE: published as window.DfirBusy.
(function () {
  "use strict";

  const waiting = new Map(); // overlay id -> requests out
  const closed = new Map(); // overlay id -> closing buttons held until the last request is answered
  const byId = (id) => document.getElementById(id);

  function mark(overlayId, step) {
    const out = (waiting.get(overlayId) || 0) + step;
    if (out > 0) waiting.set(overlayId, out);
    else waiting.delete(overlayId);
    if (out <= 0) {
      for (const b of closed.get(overlayId) || []) b.disabled = false;
      closed.delete(overlayId);
    }
    const overlay = byId(overlayId);
    if (!overlay) return;
    if (out > 0) overlay.setAttribute("aria-busy", "true");
    else overlay.removeAttribute("aria-busy");
  }

  /**
   * The click handler for #buttonId: runs `action`, ignores presses until it settles.
   * `overlay` is the dialog's id, `closers` the ids of the buttons that would close it.
   */
  function hold(buttonId, action, { overlay, closers = [] }) {
    let out = false;
    return async function (...args) {
      if (out) return undefined;
      out = true;
      let held = null;
      let marked = false;
      try {
        // Runs up to the action's first await, so its own checks see the buttons as the analyst did.
        const pending = action.apply(this, args);
        const enabled = (id) => (byId(id) && !byId(id).disabled ? byId(id) : null);
        held = enabled(buttonId);
        if (held) held.disabled = true;
        const shut = closers.map(enabled).filter(Boolean);
        for (const b of shut) b.disabled = true;
        closed.set(overlay, [...(closed.get(overlay) || []), ...shut]);
        mark(overlay, 1);
        marked = true;
        return await pending;
      } finally {
        if (held) held.disabled = false;
        if (marked) mark(overlay, -1);
        out = false;
      }
    };
  }

  // Capture phase: before a dialog's own Escape and backdrop handlers.
  function onKeydown(e) {
    if (e.key !== "Escape") return;
    if (![...waiting.keys()].some((id) => byId(id)?.classList.contains("open"))) return;
    e.preventDefault();
    e.stopImmediatePropagation();
  }
  function onClick(e) {
    if (e.target && waiting.has(e.target.id)) e.stopImmediatePropagation();
  }
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("keydown", onKeydown, true);
    document.addEventListener("click", onClick, true);
  }

  window.DfirBusy = { hold };
})();
