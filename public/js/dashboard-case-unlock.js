// Case unlock prompt — asking for the password that a protected case is guarded by (#415 tier 3).
//
// Its four controls were bound at module scope. What follows them in the inline block is the page's
// own startup sequence — loadCaseList(), the restore() IIFE and two guard stanzas from earlier
// extractions — and none of that came with it.
//
// It also owns the unlock bookkeeping (activeUnlockedCaseId / activeUnlockRemembered, declared in
// dashboard.html) and the case-switch generation (#2442), moved here from dashboard-case-connect.js.
(function () {
  // The newest case switch. Any answer for an older one — a lock probe, an unlock POST — is dropped,
  // so a slow reply can never connect a case the analyst has already moved away from (#2442).
  // Bumped in exactly two places: beginCaseSwitch() and cancelCaseUnlock().
  let switchGen = 0;
  // The case whose prompt the analyst cancelled. Background polls keep answering "locked" for it,
  // and reopening the prompt on each would make Cancel impossible (#3129). A new Connect clears it.
  let dismissedCaseId = null;

  // Tracks the currently-connected password-protected case's unlock, so a NOT-"remembered"
  // unlock can be explicitly forgotten (POST /cases/:id/lock) the moment we leave it. A
  // session cookie otherwise survives switching cases within the same tab — only an actual
  // browser close clears it — which is stricter persistence than "don't remember" should
  // give: without this, unchecking "remember" would only matter across browser restarts,
  // not across simply switching to another case and back.
  function forgetActiveCaseIfNotRemembered() {
    if (activeUnlockedCaseId && !activeUnlockRemembered) {
      fetch(`/cases/${activeUnlockedCaseId}/lock`, { method: "POST" }).catch(
        () => {},
      );
    }
    activeUnlockedCaseId = null;
    activeUnlockRemembered = true;
  }
  // The unlock follows the case that actually LOADS (#2442): the case being left is forgotten
  // only now, never when a switch merely starts, so a cancelled prompt leaves it usable.
  function adoptCaseUnlock(caseId, remembered) {
    if (activeUnlockedCaseId && activeUnlockedCaseId !== caseId) forgetActiveCaseIfNotRemembered();
    activeUnlockedCaseId = caseId;
    activeUnlockRemembered = remembered;
  }

  // A new Connect: retire every older switch and close a prompt still open for one of them. The
  // pick is NOT reset here — that would flash the old case's name in the box during the lock probe.
  function beginCaseSwitch() {
    closeCaseUnlock();
    dismissedCaseId = null;
    return ++switchGen;
  }
  function isCurrentCaseSwitch(gen) {
    return gen === switchGen;
  }

  // ── Case unlock prompt ──────────────────────────────────────────────────
  function promptCaseUnlock(caseId) {
    document.getElementById("cuPassword").value = "";
    document.getElementById("cuRemember").checked = false;
    document.getElementById("cuMsg").textContent = "";
    document.getElementById("cuCaseLabel").textContent =
      `Case "${caseId}" is password-protected.`;
    const overlay = document.getElementById("caseUnlockOverlay");
    overlay.dataset.caseId = caseId;
    overlay.dataset.switchGen = String(switchGen);
    overlay.classList.add("open");
    document.getElementById("cuPassword").focus();
  }
  function closeCaseUnlock() {
    const overlay = document.getElementById("caseUnlockOverlay");
    if (!overlay) return;
    overlay.classList.remove("open");
    overlay.dataset.caseId = "";
  }
  // The analyst said no (Cancel, or a click on the backdrop): the switch is over, so a late unlock
  // answer must not connect, and the box goes back to naming the case on screen.
  //
  // A prompt for the case ON SCREEN is different: its password was just set, or a panel fetch found
  // it locked. That case is already drawn, so closing the prompt alone left every panel readable.
  // There is no single "blank every panel" step, so the page reloads with no case in the URL;
  // restoreCaseFromUrl then only pre-fills the picker, and Connect asks for the password again.
  function cancelCaseUnlock() {
    const overlay = document.getElementById("caseUnlockOverlay");
    dismissedCaseId = (overlay && overlay.dataset.caseId) || null;
    closeCaseUnlock();
    switchGen++;
    if (dismissedCaseId && dismissedCaseId === caseOnScreen()) {
      location.replace(location.pathname);
      return;
    }
    if (typeof clearCasePick === "function") clearCasePick();
  }
  function caseOnScreen() {
    const input = document.getElementById("caseId");
    return input ? String(input.value || "").trim() : "";
  }
  async function doCaseUnlock() {
    const overlay = document.getElementById("caseUnlockOverlay");
    const caseId = overlay.dataset.caseId;
    const gen = Number(overlay.dataset.switchGen);
    // Still the prompt this answer is for: open, and no newer switch or cancel since (#2442).
    const current = () => gen === switchGen && overlay.classList.contains("open");
    if (!caseId || !current()) return;
    const msg = document.getElementById("cuMsg");
    const password = document.getElementById("cuPassword").value;
    const remember = document.getElementById("cuRemember").checked;
    if (!password) {
      msg.textContent = "enter the password";
      return;
    }
    try {
      const r = await fetch(`/cases/${caseId}/unlock`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ password, remember }),
      });
      if (!current()) return; // the analyst moved on; a double submit lands here too
      if (!r.ok) {
        const body = await r.json().catch(() => ({}));
        msg.textContent = body.error || "incorrect password";
        return;
      }
      closeCaseUnlock();
      proceedConnect(caseId, { remembered: remember });
    } catch (e) {
      if (current()) msg.textContent = "error: " + e.message;
    }
  }

  // ── Same-origin 401s, handed over by the head's fetch wrapper (#3129) ───
  // Two different 401s arrive. A case lock answers {error:"locked"}: that is a password prompt for
  // the case on screen, never a sign-in. Anything else is team auth's "authentication required",
  // and /login exists only when team auth is on — without it the route is not mounted, so a
  // redirect would land on "Cannot GET /login". The caller keeps the original response, so the
  // body is read from a clone.
  async function onUnauthorized(response, url, authReady) {
    try {
      let body = {};
      try {
        body = (await response.clone().json()) || {};
      } catch (e) {
        body = {};
      }
      if (body.error === "locked") {
        promptLockedCase(body.caseId || caseIdFromPath(url.pathname));
        return;
      }
      const state = await authReady;
      if (state && state.enabled) {
        location.assign("/login?returnTo=" + encodeURIComponent(location.pathname + location.search));
      }
    } catch (e) {
      // Never let the 401 handling cost the caller its response.
      console.warn("401 handling failed:", e);
    }
  }
  function caseIdFromPath(pathname) {
    const match = /^\/cases\/([^/]+)/.exec(pathname);
    if (!match) return "";
    try {
      return decodeURIComponent(match[1]);
    } catch (e) {
      return "";
    }
  }
  // Only for the case on screen, and only once: a burst of panel fetches all answer "locked", and
  // reopening the prompt for each would reset the switch generation and what the analyst typed.
  function promptLockedCase(caseId) {
    if (!caseId || caseId !== caseOnScreen() || caseId === dismissedCaseId) return;
    const overlay = document.getElementById("caseUnlockOverlay");
    if (!overlay || overlay.classList.contains("open")) return;
    promptCaseUnlock(caseId);
  }

  // The controls the inline block bound at module scope.
  function initCaseUnlock() {
    document.getElementById("cuUnlock").addEventListener("click", doCaseUnlock);
    document
      .getElementById("cuCancel")
      .addEventListener("click", cancelCaseUnlock);
    document.getElementById("cuPassword").addEventListener("keydown", (e) => {
      if (e.key === "Enter") doCaseUnlock();
    });
    document
      .getElementById("caseUnlockOverlay")
      .addEventListener("click", (e) => {
        if (e.target.id === "caseUnlockOverlay") cancelCaseUnlock();
      });
  }

  window.promptCaseUnlock = promptCaseUnlock;
  window.dfirOn401 = onUnauthorized;
  window.forgetActiveCaseIfNotRemembered = forgetActiveCaseIfNotRemembered;
  window.adoptCaseUnlock = adoptCaseUnlock;
  window.beginCaseSwitch = beginCaseSwitch;
  window.isCurrentCaseSwitch = isCurrentCaseSwitch;
  window.initCaseUnlock = initCaseUnlock;
})();
