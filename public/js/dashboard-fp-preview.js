// False-positive preview (#3233).
//
// Before any false-positive mark is saved, show what it will change: the key questions that reopen,
// the next steps that lose support, the hypotheses the save flags for review — and, under its own
// heading, the open hypotheses that cite a rejected finding but that the save does NOT change. The
// server works it out with the same rules the save runs (POST /cases/:id/false-positive/preview) and
// writes nothing. Apply resolves true; Cancel (or the backdrop) resolves false and nothing is saved.
//
// One confirm overlay, used by the mark modal, the anomaly-spike suppression and the recurring-pattern
// bulk mark. Each call resolves once; a call that is replaced or closed resolves false.
// NOT AN ES MODULE: the callers use fpPreviewConfirm / fpPreviewCancel by bare name.
(function () {
  "use strict";

  let pending = null; // { resolve, caseId } of the preview open now
  const caseOnScreen = () => document.getElementById("caseId").value.trim();

  const outcomeText = {
    reopens: "reopens — answer cleared, re-evaluate",
    "watson-disagreement": "your Watson answer is kept — the disagreement is recorded beside it",
    "status-unknown": "status set to unknown and flagged for review",
    flagged: "flagged for review",
  };
  const basisText = {
    "shared-event": "shares an event with",
    "shared-ioc": "shares an IOC with",
    "names-finding": "names",
  };

  function section(title, items, render) {
    if (!items.length) return "";
    return `<div data-safe-style="margin-top:8px"><b>${esc(title)} (${items.length})</b>` +
      `<ul data-safe-style="margin:2px 0 0 18px;padding:0">${items.map((x) => `<li>${render(x)}</li>`).join("")}</ul></div>`;
  }

  /** The preview's HTML. Every string is escaped: titles and actions can carry attacker text. */
  function renderPreview(a) {
    const q = a.questions || [], s = a.nextSteps || [], h = a.hypotheses || [], r = a.alsoReview || [];
    const changes =
      section("Key questions that reopen", q, (x) => `${esc(x.question)} <span data-safe-style="color:var(--text-muted)">— ${esc(outcomeText[x.outcome] || x.outcome)}</span>`) +
      section("Next steps that lose support (badged stale)", s, (x) => esc(x.action)) +
      section("Hypotheses that change", h, (x) => `${esc(x.title)} <span data-safe-style="color:var(--text-muted)">— ${esc(outcomeText[x.outcome] || x.outcome)}</span>`);
    const none = changes
      ? ""
      : `<div data-safe-style="margin-top:8px">No key question, next step or hypothesis changes.</div>`;
    const also = section("Also review — not changed automatically", r, (x) =>
      `${esc(x.title)} <span data-safe-style="color:var(--text-muted)">— ${esc(basisText[x.basis] || x.basis)} finding <code>${esc(x.findingId)}</code></span>`);
    return changes + none + also;
  }

  function finish(result) {
    const p = pending;
    pending = null;
    document.getElementById("fpPreviewOverlay").classList.remove("open");
    if (p) p.resolve(result);
  }

  /**
   * Fetch the preview for `body` (the /false-positive/batch body) and ask the analyst. Resolves true
   * only on Apply. A failed preview resolves false and says so: nothing is saved without a preview.
   */
  function confirmCascade(caseId, body, intro) {
    bindOnce();
    if (pending) finish(false); // a newer preview replaces an older one; the older one saves nothing
    return new Promise((resolve) => {
      pending = { resolve, caseId };
      const mine = pending;
      const apply = document.getElementById("fpPreviewApplyBtn");
      const out = document.getElementById("fpPreviewBody");
      document.getElementById("fpPreviewIntro").textContent = intro || "";
      out.innerHTML = `<div data-safe-style="color:var(--text-muted)">Working out what this changes…</div>`;
      apply.disabled = true;
      document.getElementById("fpPreviewOverlay").classList.add("open");
      fetch(`/cases/${encodeURIComponent(caseId)}/false-positive/preview`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      })
        .then((r) => {
          if (!r.ok) throw new Error("HTTP " + r.status);
          return r.json();
        })
        .then((res) => {
          if (pending !== mine) return; // closed or replaced while it was loading
          if (caseOnScreen() !== caseId) return finish(false); // another case opened meanwhile
          out.innerHTML = renderPreview(res.affected || {});
          apply.disabled = false;
        })
        .catch((err) => {
          if (pending !== mine) return;
          out.innerHTML = `<div data-safe-style="color:var(--sev-high)">Could not work out what this changes (${esc(err.message)}). Nothing was saved.</div>`;
        });
    });
  }

  // The overlay's own buttons, bound on first use: the page has no wiring line for this module.
  let bound = false;
  function bindOnce() {
    if (bound) return;
    bound = true;
    document.getElementById("fpPreviewApplyBtn").addEventListener("click", (e) => {
      if (!pending || e.currentTarget.disabled) return;
      e.currentTarget.disabled = true; // a double click applies once
      finish(pending.caseId === caseOnScreen()); // a preview for a case no longer open saves nothing
    });
    document.getElementById("fpPreviewCancelBtn").addEventListener("click", () => finish(false));
    const overlay = document.getElementById("fpPreviewOverlay");
    overlay.addEventListener("click", (e) => {
      if (e.target.id === "fpPreviewOverlay") finish(false);
    });
    // The page's shared modal handler closes an overlay on Escape by dropping its "open" class; treat
    // that as Cancel so the caller is answered and its Confirm button comes back.
    if (typeof MutationObserver === "function")
      new MutationObserver(() => {
        if (pending && !overlay.classList.contains("open")) finish(false);
      }).observe(overlay, { attributes: true, attributeFilter: ["class"] });
    // Another case opening (or a cancelled load) cancels a preview for the case left.
    if (typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function")
      DfirPanelDefer.onReset(() => {
        if (pending && pending.caseId !== caseOnScreen()) finish(false);
      });
  }

  window.fpPreviewConfirm = confirmCascade;
  window.fpPreviewRender = renderPreview;
  window.fpPreviewCancel = () => finish(false);
})();
