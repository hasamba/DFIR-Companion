// Vim-style keyboard navigation for the Forensic Timeline (#415 tier 3) and the findings list
// (#3219).
//
// j/k to move, f to flag, i to add as IOC, p to pin, n to note, ? for help — plus the focus ring
// that tracks which row the keyboard is on. Once the analyst clicks into the Findings section the
// move keys walk the findings instead, with 1-4/0 for status, a to assign and u for the next
// finding with no status; a click anywhere else hands the keys back to the timeline.
//
// ITS BANNER COVERS A WIRING RUN THAT IS MOSTLY NOT ITS OWN. Fifteen statements run at load under
// that heading; four are the keyboard's. The severity legend, the timeline listeners, the
// confidence filter, the collection-plan click handler and five self-calling IIFEs all stay.
//
// The fourth one nearly did not come. `#miValue`'s Escape handler looks like part of the manual-IOC
// form until you read it: it clears `_kbdIocFormAutoOpened`, the one-shot that records whether the
// keyboard opened that form. Escape has to undo what `i` did, so the handler belongs here.
//
// IIFE-WRAPPED BECAUSE IT OWNS FOCUS STATE: which event row the keyboard is on, and that one-shot.
(function () {
  // --- Vim-style keyboard navigation (Forensic Timeline) ----------------------
  const KBD_SHORTCUTS_KEY = "dfir.kbdShortcuts.enabled";
  function kbdShortcutsEnabled() {
    const v = localStorage.getItem(KBD_SHORTCUTS_KEY);
    return v === null ? true : v === "1";
  }
  function setKbdShortcutsEnabled(on) {
    localStorage.setItem(KBD_SHORTCUTS_KEY, on ? "1" : "0");
  }

  let focusedEventId = null; // currently vim-focused timeline row (session-only, cleared on re-render)

  function kbdVisibleRows() {
    return [...document.querySelectorAll("#forensicTimeline .ev-row")];
  }

  function kbdSetFocus(id) {
    const prev = document.querySelector("#forensicTimeline .ev-row.ev-focused");
    if (prev) prev.classList.remove("ev-focused");
    focusedEventId = id;
    if (!id) return;
    const row = document.querySelector(
      `#forensicTimeline .ev-row[data-evid="${CSS.escape(id)}"]`,
    );
    if (row) {
      row.classList.add("ev-focused");
      row.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }
  function kbdClearFocus() {
    kbdSetFocus(null);
  }

  // Move focus to the next/previous row on the CURRENT page (clamps at either end rather than
  // auto-paging). Starts at the first/last row when nothing is focused yet, or when the previously
  // focused row scrolled out of the current page/filter (e.g. a re-render dropped it).
  function kbdMoveFocus(dir) {
    const rows = kbdVisibleRows();
    if (!rows.length) return;
    const ids = rows.map((r) => r.getAttribute("data-evid"));
    let idx = focusedEventId ? ids.indexOf(focusedEventId) : -1;
    idx =
      idx === -1
        ? dir > 0
          ? 0
          : ids.length - 1
        : Math.min(ids.length - 1, Math.max(0, idx + dir));
    kbdSetFocus(ids[idx]);
  }

  function kbdFocusedEvent() {
    if (!focusedEventId) return null;
    return (
      (DfirState.lastFt() || []).find((e) => String(e.id) === focusedEventId) ||
      null
    );
  }

  function kbdToggleFlag() {
    if (!focusedEventId) return;
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    const id = focusedEventId;
    toggleStar(caseId, id); // re-renders the timeline, which drops DOM-level focus state
    kbdSetFocus(id); // ...so restore the highlight on the same row
  }

  // No dedicated "add as IOC" hook exists on events, so prefill the manual IOC-add form (in the
  // IOCs section) from the focused event's most likely indicator and let the analyst confirm/edit
  // the type before submitting, rather than guessing and posting silently.
  let _kbdIocFormAutoOpened = false; // whether kbdAddFocusedAsIoc revealed the form itself — if
  // so, Esc collapses it back; if the analyst had it open
  // already (via the section's own + toggle), Esc leaves it.
  function kbdAddFocusedAsIoc() {
    const e = kbdFocusedEvent();
    if (!e) return;
    const isIp = !!(e.dstIp || e.srcIp);
    const candidate = e.dstIp || e.srcIp || e.asset || "";
    if (!candidate) return;
    const sec = document.getElementById("sec-iocs");
    if (!sec) return;
    sec.classList.remove("collapsed");
    const wrap = sec.querySelector(".manual-add");
    if (wrap) {
      _kbdIocFormAutoOpened = wrap.hasAttribute("hidden");
      wrap.removeAttribute("hidden");
    }
    const typeSel = document.getElementById("miType");
    const valInput = document.getElementById("miValue");
    if (typeSel) typeSel.value = isIp ? "ip" : "other";
    if (valInput) valInput.value = candidate;
    sec.scrollIntoView({ behavior: "smooth", block: "start" });
    if (valInput) {
      valInput.focus();
      valInput.select();
    }
  }

  // Escape while the value field has focus cancels the "i" flow: clear the (possibly hand-edited)
  // value, blur back out to the timeline, and re-collapse the form if this flow is what opened it.
  // Scoped to this one field, mirroring #globalSearch's own Escape handler — the GLOBAL keydown
  // handler below deliberately skips INPUT targets, so it can't reach this itself.

  // Pinning is a Findings-section concept, not a per-event one — a timeline event only cites
  // findings via relatedFindingIds. Only act when the focused event cites exactly one finding;
  // otherwise it's ambiguous which one the analyst means, so this is a no-op.
  function kbdTogglePin() {
    const e = kbdFocusedEvent();
    if (!e) return;
    const fids = e.relatedFindingIds || [];
    if (fids.length !== 1) return;
    togglePin(fids[0]);
  }

  function kbdAddNote() {
    if (!focusedEventId) return;
    openCommentModal("event", focusedEventId);
  }

  function kbdOpenHelp() {
    document.getElementById("kbdHelpOverlay").classList.add("open");
  }
  function kbdCloseHelp() {
    document.getElementById("kbdHelpOverlay").classList.remove("open");
  }

  // --- Findings triage keys (#3219) -------------------------------------------
  // Scope follows the analyst's last click or focus: inside #sec-findings → findings, anywhere
  // else → timeline (the default, so nothing changes until they click into the findings). The
  // assignee picker and the help overlay do not move it.
  let kbdScope = "timeline";
  let focusedFinding = null; // { id, caseId } — bound to the case whose cards it was focused on
  // The case that was on screen when #findings last rendered. A case switch changes #caseId before
  // the new cards arrive; until they do, the cards on screen belong to the case being left, and no
  // key may act on them (it would send that case's finding id to the new case).
  let findingsCase = null;
  const FINDING_CARDS = "#findings .finding[data-fid]";
  const FINDING_STATUS_KEYS = { 1: "new", 2: "in_progress", 3: "in_review", 4: "resolved", 0: "" };
  const kbdCaseId = () => {
    const el = document.getElementById("caseId");
    return el && typeof el.value === "string" ? el.value.trim() : "";
  };
  // A card filtered away, collapsed or off the page has no layout box.
  const kbdShown = (el) => typeof el.getClientRects !== "function" || el.getClientRects().length > 0;
  const kbdFindingCards = () => [...document.querySelectorAll(FINDING_CARDS)].filter(kbdShown);
  const kbdFindingCard = (id) => document.querySelector(`#findings .finding[data-fid="${CSS.escape(id)}"]`);
  const kbdFindingsLive = () => findingsCase !== null && findingsCase === kbdCaseId();
  function kbdFocusedFindingId() {
    return focusedFinding && kbdFindingsLive() && focusedFinding.caseId === findingsCase ? focusedFinding.id : null;
  }
  function kbdOnFindingsRendered() {
    findingsCase = kbdCaseId();
    kbdPaintFindingFocus(false);
  }
  // Re-paints the ring — also after a render replaced the cards (the observer in initKeyboardNav).
  function kbdPaintFindingFocus(scroll) {
    const prev = document.querySelector("#findings .finding.finding-kbd-focused");
    if (prev) prev.classList.remove("finding-kbd-focused");
    const id = kbdFocusedFindingId();
    const card = id ? kbdFindingCard(id) : null;
    if (!card) return;
    card.classList.add("finding-kbd-focused");
    if (scroll) card.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
  function kbdSetFindingFocus(id, scroll) {
    focusedFinding = id && kbdFindingsLive() ? { id, caseId: findingsCase } : null;
    kbdPaintFindingFocus(scroll);
  }
  function kbdMoveFindingFocus(dir) {
    if (!kbdFindingsLive()) return;
    const ids = kbdFindingCards().map((c) => c.getAttribute("data-fid"));
    if (!ids.length) return;
    const cur = kbdFocusedFindingId();
    const idx = cur ? ids.indexOf(cur) : -1;
    const next = idx === -1 ? (dir > 0 ? 0 : ids.length - 1) : Math.min(ids.length - 1, Math.max(0, idx + dir));
    kbdSetFindingFocus(ids[next], true);
  }
  // The card a status/assign key acts on: focused in THIS case, still rendered, still visible.
  function kbdTargetFinding() {
    const id = kbdFocusedFindingId();
    const card = id ? kbdFindingCard(id) : null;
    return card && kbdShown(card) ? card : null;
  }
  const kbdToast = (text, kind) => typeof showToast === "function" && showToast(text, kind);
  function kbdNextUntriaged() {
    if (typeof findingWorkflowLoaded !== "function" || !findingWorkflowLoaded()) {
      kbdToast("Finding statuses have not loaded for this case yet — u needs them. Try again in a moment.", "warn");
      return;
    }
    if (!kbdFindingsLive()) return;
    const ids = kbdFindingCards().map((c) => c.getAttribute("data-fid"));
    if (!ids.length) return;
    const start = ids.indexOf(kbdFocusedFindingId());
    for (let i = 1; i <= ids.length; i++) {
      const id = ids[(start + i + ids.length) % ids.length];
      if (!findingWorkflowStatus(id)) {
        kbdSetFindingFocus(id, true);
        return;
      }
    }
    kbdToast("Every finding on screen has a status.");
  }
  // Returns true when the key was the findings list's (handled, or deliberately ignored).
  function kbdHandleFindingKey(e) {
    const k = e.key;
    if (k === "j" || k === "k") {
      e.preventDefault();
      kbdMoveFindingFocus(k === "j" ? 1 : -1);
      return true;
    }
    if (k === "u") {
      e.preventDefault();
      kbdNextUntriaged();
      return true;
    }
    if (Object.prototype.hasOwnProperty.call(FINDING_STATUS_KEYS, k) || k === "a") {
      e.preventDefault();
      const card = kbdTargetFinding();
      if (!card) return true;
      const fid = card.getAttribute("data-fid");
      if (k === "a") assignFinding(fid, card.querySelector(".fwf-assignee") || card);
      else setFindingWorkflowStatus(fid, FINDING_STATUS_KEYS[k]);
      return true;
    }
    if (k === "Escape" && focusedFinding) {
      kbdSetFindingFocus(null);
      return true;
    }
    // Timeline-only keys: in the findings section there is no visible event for them to act on.
    return k === "f" || k === "i" || k === "p" || k === "n";
  }
  function kbdTrackScope(e) {
    const t = e.target;
    if (!t || typeof t.closest !== "function") return;
    if (t.closest("#fwfAssignPop, #kbdHelpOverlay")) return;
    // A click on a non-focusable spot moves focus to a CONTAINER (the page focuses <main>); that
    // focusin says nothing about where the analyst is working, so it must not undo the click.
    if (e.type === "focusin" && typeof t.contains === "function" && t.contains(document.getElementById("sec-findings")))
      return;
    const inFindings = !!t.closest("#sec-findings");
    kbdScope = inFindings ? "findings" : "timeline";
    // A card, or anything in the section that names a finding (a pinned item, a citation badge):
    // a click on a pinned finding jumps to it, so it becomes the keyboard target too.
    const named = inFindings ? t.closest("[data-fid]") : null;
    const fid = named ? named.getAttribute("data-fid") : null;
    if (fid && kbdFindingCard(fid)) kbdSetFindingFocus(fid, false);
  }

  // Global vim-style shortcuts. Ignored while typing/focused in any field or when a modifier key
  // is held, so text entry and browser/OS shortcuts (Ctrl+F, Cmd+…) are never intercepted — same
  // guard style as the existing "/" focus-search handler. "/" itself is deliberately NOT handled
  // here since that handler already owns it.

  // The four statements that are the keyboard's, in their original order.
  function initKeyboardNav() {
    document.getElementById("miValue").addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      e.preventDefault();
      e.target.value = "";
      e.target.blur();
      if (_kbdIocFormAutoOpened) {
        const wrap = document.querySelector("#sec-iocs .manual-add");
        if (wrap) wrap.setAttribute("hidden", "");
        _kbdIocFormAutoOpened = false;
      }
    });
    document.getElementById("kbdHelpOverlay").addEventListener("click", (e) => {
      if (e.target.id === "kbdHelpOverlay") kbdCloseHelp();
    });
    document
      .getElementById("kbdHelpClose")
      .addEventListener("click", kbdCloseHelp);
    document.addEventListener("pointerdown", kbdTrackScope, true);
    document.addEventListener("focusin", kbdTrackScope, true);
    const findingsHost = document.getElementById("findings");
    if (findingsHost && typeof MutationObserver === "function")
      new MutationObserver(kbdOnFindingsRendered).observe(findingsHost, { childList: true });
    document.addEventListener("keydown", (e) => {
      if (!kbdShortcutsEnabled()) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const tag = e.target && e.target.tagName;
      // #3219: a ticked checkbox (the finding select box) takes no letters, so it does not block
      // the keys — selecting a finding and then pressing j or 2 is the usual triage motion.
      const checkbox = tag === "INPUT" && e.target.type === "checkbox";
      if (
        (tag === "INPUT" && !checkbox) ||
        tag === "TEXTAREA" ||
        tag === "SELECT" ||
        (e.target && e.target.isContentEditable)
      )
        return;
      // #3219: the assignee picker owns the keyboard while open; the help overlay lets only Esc/?.
      if (typeof findingAssigneePickerOpen === "function" && findingAssigneePickerOpen()) return;
      const helpOpen = document.getElementById("kbdHelpOverlay").classList.contains("open");
      if (helpOpen && e.key !== "Escape" && e.key !== "?") return;
      if (kbdScope === "findings" && !helpOpen && kbdHandleFindingKey(e)) return;
      switch (e.key) {
        case "j":
          e.preventDefault();
          kbdMoveFocus(1);
          break;
        case "k":
          e.preventDefault();
          kbdMoveFocus(-1);
          break;
        case "f":
          e.preventDefault();
          kbdToggleFlag();
          break;
        case "i":
          e.preventDefault();
          kbdAddFocusedAsIoc();
          break;
        case "p":
          e.preventDefault();
          kbdTogglePin();
          break;
        case "n":
          e.preventDefault();
          kbdAddNote();
          break;
        case "?":
          e.preventDefault();
          kbdOpenHelp();
          break;
        case "Escape":
          if (
            document.getElementById("kbdHelpOverlay").classList.contains("open")
          )
            kbdCloseHelp();
          else if (focusedEventId) kbdClearFocus();
          break;
      }
    });
  }

  window.kbdShortcutsEnabled = kbdShortcutsEnabled;
  window.setKbdShortcutsEnabled = setKbdShortcutsEnabled;
  window.kbdOpenHelp = kbdOpenHelp;
  window.initKeyboardNav = initKeyboardNav;
})();
