// The header "⚠ Presidio" badge (#3513). It used to show only the pending count, so a failed read of
// the approval queue left it hidden: an analyst who never opened Anonymization never learned that the
// queue could not be read, and values waiting for a decision could go unnoticed.
//
// paint() draws the badge from what dashboard-presidio.js knows: the rows on screen, the overflow
// count, and the newest queue read's failure ("" when the newest read succeeded). While a read is
// failing the badge is visible whatever the count, says "could not load" (or keeps the count and says
// "could not refresh"), and carries the reason in its tooltip and accessible description. The visible
// label stays the button's name. The reason is announced once through a text-only live region beside
// the badge. The markup's own tooltip is kept in data-tip-default and restored on recovery.
//
// NOT AN ES MODULE: published as window.DfirPresidioBadge. dashboard-presidio.js fails open without it.
(function () {
  "use strict";

  const LIVE_ID = "presidioPendingBadgeLive";

  function label(count, notShown, failure) {
    const n = count + (notShown ? "+" : "");
    if (!failure) return "⚠ Presidio: " + n;
    return count > 0 ? `⚠ Presidio: ${n} · could not refresh` : "⚠ Presidio: could not load";
  }

  /** The tooltip / description sentence for a failed queue read; `reason` is plain text. */
  function failureText(reason) {
    return (
      `Could not read the Presidio approval queue (${reason}). Values waiting for your decision may ` +
      "be missing. Click to open Anonymization and retry."
    );
  }

  function announce(failure) {
    const live = document.getElementById(LIVE_ID);
    if (live && live.textContent !== failure) live.textContent = failure;
  }

  /** state: { count, notShown, failure }. Writes text only (textContent / attributes), never markup. */
  function paint(badge, state) {
    if (!badge) return;
    const s = state || {};
    const count = s.count > 0 ? s.count : 0;
    const failure = typeof s.failure === "string" ? s.failure : "";
    const ds = badge.dataset;
    if (ds.tipDefault === undefined) ds.tipDefault = ds.tip || "";
    badge.style.display = count > 0 || failure ? "" : "none";
    badge.textContent = label(count, s.notShown, failure);
    ds.tip = failure || ds.tipDefault;
    if (failure) badge.setAttribute("aria-description", failure);
    else badge.removeAttribute("aria-description");
    announce(failure);
  }

  window.DfirPresidioBadge = { paint, failureText };
})();
