// Pinned findings (#220) — the strip of findings an analyst has pinned, reorderable by drag
// (#415 tier 3).
//
// It sat under the "Finding assignment + workflow status (#87)" banner, which named only the
// feature above it. Nothing here references that one and nothing there references this.
//
// IIFE-WRAPPED BECAUSE IT OWNS STATE: whether a drag is in flight, the signature of the
// last-rendered strip, and the message timer.
//
// NO INITIALIZER: the drag handlers are attached by wirePinnedDrag() each time the strip is
// re-rendered, because the rows it binds are recreated every time.
(function () {
  // Moved here from dashboard.html (#415). The feature came out earlier but its state and its two
  // entry points stayed behind, so the module read three bindings it did not own and the page held
  // the writer. renderPinned() below is the only consumer of any of them.
  // A small ordered shortlist the analyst pins so the most important findings stay visible in a
  // sticky top strip while scrolling the timeline/graph. Server-backed (state/pinned-findings.json),
  // capped, drag-to-reorder, one-click jump. Each finding card gets a 📌 pin toggle.
  let pinnedList = []; // ordered [{ findingId, pinnedBy, pinnedAt }]
  let pinnedSet = new Set(); // findingIds, for O(1) button state
  let pinLimit = 5; // server-reported cap

  function pinBtn(fid) {
    const pinned = pinnedSet.has(String(fid));
    return (
      `<button class="pin-btn${pinned ? " pinned" : ""}" data-pin="${escAttr(String(fid))}" ` +
      `title="${pinned ? "Unpin — remove from the pinned strip" : "Pin — keep this finding in the top strip"}">${ICON_PIN}</button>`
    );
  }

  // #2900: is `caseId` still the case on screen? Fails open when there is no #caseId to read.
  function pinsOnScreen(caseId) {
    const el = document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  }
  // #2900: finding ids recur across cases ("f1"), so the previous case's pins must not stay to be
  // matched against this case's findings. A load for another case clears them at once (the strip
  // repaints from the cleared list; this case's state render redraws the buttons).
  let pinsCase = null;
  let pinsSeq = 0;
  // #2929: a pin change's answer paints only in the generation it was sent in. It moves when the owner
  // changes (a cancel included), never on a same-case reload.
  let pinsGen = 0;
  const pinsLive = (caseId, gen = pinsGen) => () => gen === pinsGen && pinsOnScreen(caseId);
  // #3642: a failed read is not "No findings pinned yet", and it must not turn every finding card's 📌
  // to unpinned. It says so in #pinnedLoadErr (the shared js/dashboard-load-error.js line, with
  // Retry) and keeps the pins this case already had (pinnedList AND pinnedSet). pinsListCase is the
  // case whose real list is held; pinsLoadFailed (no list for this case could be read) makes every
  // redraw — render() calls renderPinned() on each state push — say "Not loaded", past the
  // nothing-changed shortcut, the asset graph's pattern (#3634).
  let pinsListCase = null;
  let pinsLoadFailed = false;
  let pinsErrShown = false; // the error line lives in the strip, so the strip stays while it shows
  const PINS_NOT_LOADED = "Not loaded — the pinned findings could not be read.";
  const pinsLE = (fn, ...a) => typeof DfirLoadError !== "undefined" && DfirLoadError[fn]("pinnedLoadErr", ...a);
  const pinsRead = (u) => (typeof DfirLoadError !== "undefined" ? DfirLoadError.read(u)
    : fetch(u).then((r) => r.json().then((d) => ({ r, d }), () => ({ r, d: null })), () => ({ r: null, d: null })));
  function pinsFailed(caseId, res) {
    pinsLoadFailed = pinsListCase !== caseId;
    pinsErrShown = true;
    pinsLE("show", "the pinned findings", res, { hasList: pinsListCase === caseId, onRetry: () => loadPins(caseId) });
    renderPinned();
  }
  function pinsLoaded() {
    pinsListCase = pinsCase;
    pinsLoadFailed = false;
    pinsErrShown = false;
    pinsLE("clear");
  }
  function clearPins(caseId) {
    pinsGen++;
    pinsCase = caseId;
    pinsListCase = null;
    pinsLoadFailed = false;
    pinsErrShown = false;
    pinsLE("clear");
    pinnedList = [];
    pinnedSet = new Set();
    _pinnedSig = null;
    renderPinned();
  }
  // #2915: a cancelled or failed case load empties the strip too (the cards are not redrawn — the view
  // the cancel left stays as it is); the next open — the same case included — reads the pins again.
  // #2940: another case opening does the same at the switch (this loader may never run for it).
  function onPinsReset(caseId) {
    if (caseId !== null && caseId === pinsCase) return;
    pinsSeq++;
    clearPins(caseId);
  }
  function loadPins(caseId) {
    if (!pinsOnScreen(caseId)) return; // a late caller for a case the analyst has left
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onPinsReset);
    if (pinsCase !== caseId) clearPins(caseId);
    const seq = ++pinsSeq;
    pinsLE("busy");
    pinsRead(`/cases/${caseId}/pinned-findings`)
      .then((res) => {
        if (seq !== pinsSeq || !pinsOnScreen(caseId)) return;
        const data = res.d;
        if (!(res.r && res.r.ok && data && Array.isArray(data.pins))) return pinsFailed(caseId, res);
        pinsLoaded();
        pinnedList = data.pins;
        pinnedSet = new Set(pinnedList.map((p) => String(p.findingId)));
        if (typeof (data && data.limit) === "number") pinLimit = data.limit;
        renderPinned();
        if (DfirState.lastState()) typeof renderSoon === "function" ? renderSoon() : render(DfirState.lastState()); // refresh the 📌 button state on the finding cards
      })
      .catch(() => {});
  }

  // Resolve pins against the live findings, worst-severity label preserved. A pin whose finding
  // no longer exists (dropped by a later synthesis) is skipped — the raw pin stays on the server
  // so it reappears if the finding comes back, but it isn't rendered as a dangling row.
  let pinDragActive = false; // true while a drag is in flight — don't rebuild the DOM under it
  let _pinnedSig = null; // signature of the last-rendered strip, to skip no-op rebuilds
  // Nothing pinned: no strip. A load error or a refused pin is written inside the strip, so either one shows it.
  function showStrip(hasPins) {
    const strip = document.getElementById("pinnedStrip");
    if (strip) strip.hidden = !hasPins && !pinsErrShown && !pinMsgTimer;
  }
  function renderPinned() {
    const el = document.getElementById("pinnedList");
    const countEl = document.getElementById("pinnedCount");
    if (!el) return;
    // Never rebuild the strip DOM mid-drag: render() fires often (every state/tags/comments
    // refresh), and replacing innerHTML under an in-progress drag cancels the browser's drag
    // gesture — the #1 cause of "can't reorder". The dragend handler re-renders once settled.
    if (pinDragActive) return;
    showStrip(pinnedList.length > 0);
    if (pinsLoadFailed) {
      if (countEl) countEl.textContent = "";
      _pinnedSig = null; // the next real list always repaints
      el.innerHTML = `<div class="pinned-empty">${esc(PINS_NOT_LOADED)}</div>`;
      return;
    }
    // #3648: "No findings pinned yet" is an answer. Blank until this case's pins have been read, and
    // while pins wait for the case state they resolve against (a state push can come first or last).
    if (pinsListCase !== pinsCase || !pinsCase || (pinnedList.length && !DfirState.lastState())) {
      if (countEl) countEl.textContent = "";
      _pinnedSig = null; // the first real list always repaints
      el.innerHTML = "";
      return;
    }
    const byId = new Map(
      (DfirState.lastState() && DfirState.lastState().findings
        ? DfirState.lastState().findings
        : []
      ).map((f) => [String(f.id), f]),
    );
    const rows = pinnedList
      .map((p) => ({ pin: p, f: byId.get(String(p.findingId)) }))
      .filter((x) => x.f);
    if (countEl)
      countEl.textContent = rows.length
        ? ` (${rows.length} of ${pinLimit})`
        : "";
    // Skip the rebuild when nothing visible changed (same ids/order/severity/title) so frequent
    // render() calls don't needlessly thrash the DOM (and can't clobber a just-started drag).
    const sig = rows
      .map(({ f }) => `${f.id}|${f.severity}|${f.title}`)
      .join("~~");
    if (sig === _pinnedSig && el.querySelector(".pinned-item")) return;
    _pinnedSig = sig;
    showStrip(rows.length > 0);
    if (!rows.length) {
      el.innerHTML = `<div class="pinned-empty">No findings pinned yet — click 📌 on a finding to keep it here.</div>`;
      return;
    }
    el.innerHTML = rows
      .map(
        ({ pin, f }) =>
          `<div class="pinned-item" data-fid="${escAttr(String(f.id))}">` +
          `<span class="pinned-grip" title="Drag to reorder">⠿</span>` +
          `<span class="sev-${esc(f.severity)}">[${esc(f.severity)}]</span>` +
          `<span class="pinned-title" data-jump="${escAttr(String(f.id))}" title="Jump to this finding">` +
          `<span data-safe-style="color:var(--accent)">${esc(f.id)}</span> ${esc(f.title)}</span>` +
          `<button class="pinned-unpin" data-unpin="${escAttr(String(f.id))}" title="Unpin">✕</button></div>`,
      )
      .join("");
    wirePinnedDrag();
  }

  // A refused pin change (a closed case answers 423, #2437) shows the server's sentence and yields
  // null, so the caller never paints an error body as the pin list.
  async function pinRefusalOr(r, live) {
    if (r.ok) return r.json();
    const b = await r.json().catch(() => ({}));
    if (live()) flashPinMsg(b.error || "Pin change failed (HTTP " + r.status + ")");
    return null;
  }
  function togglePin(fid) {
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId || !fid) return;
    const id = String(fid);
    const live = pinsLive(caseId);
    if (pinnedSet.has(id)) {
      fetch(`/cases/${caseId}/pinned-findings/${encodeURIComponent(id)}`, {
        method: "DELETE",
      })
        .then((r) => pinRefusalOr(r, live))
        .then((d) => d && live() && applyPinResponse(d)) // #2900/#2929
        .catch(() => {});
    } else {
      fetch(`/cases/${caseId}/pinned-findings`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ findingId: id, pinnedBy: investigatorName() }),
      })
        .then(async (r) => {
          if (r.status === 409) {
            const b = await r.json().catch(() => ({}));
            if (live()) flashPinMsg(
              `Pin limit reached (max ${b.limit || pinLimit}) — unpin one first`,
            );
            return null;
          }
          return pinRefusalOr(r, live);
        })
        .then((d) => {
          if (d && live()) applyPinResponse(d); // #2900/#2929
        })
        .catch(() => {});
    }
  }
  // Briefly show a message in the strip header (e.g. the cap-reached notice), then restore the count.
  let pinMsgTimer = null;
  function flashPinMsg(text) {
    const sec = document.getElementById("sec-findings");
    if (sec) sec.classList.remove("collapsed"); // make sure the strip is visible to read it
    const countEl = document.getElementById("pinnedCount");
    if (!countEl) return;
    countEl.textContent = " — " + text;
    countEl.style.color = "var(--sev-medium)";
    if (pinMsgTimer) clearTimeout(pinMsgTimer);
    pinMsgTimer = setTimeout(() => {
      pinMsgTimer = null;
      countEl.style.color = "";
      renderPinned();
    }, 3500);
    showStrip(false);
  }
  // Apply a mutation response ({pins, limit}) locally so the UI updates instantly; the WS
  // pins_changed broadcast will also arrive and reconcile (idempotent).
  function applyPinResponse(data) {
    if (!data) return;
    if (Array.isArray(data.pins)) pinsLoaded(); // the server's full list for this case: a real list
    pinnedList = Array.isArray(data.pins) ? data.pins : pinnedList;
    pinnedSet = new Set(pinnedList.map((p) => String(p.findingId)));
    if (typeof data.limit === "number") pinLimit = data.limit;
    renderPinned();
    if (DfirState.lastState()) render(DfirState.lastState());
  }

  // Drag-to-reorder within the strip — POINTER-based, NOT native HTML5 drag-and-drop. Native DnD
  // proved unreliable to initiate here (the gesture never started for the analyst), so we drive it
  // with pointerdown/move/up which we fully control: press anywhere on a row (except the jump title
  // / unpin ✕, which stay clickable) and drag it up or down; rows shuffle live and the new order is
  // persisted on release. Testable with synthetic pointer events, unlike native DnD.
  function wirePinnedDrag() {
    const el = document.getElementById("pinnedList");
    if (!el) return;
    el.querySelectorAll(".pinned-item").forEach((item) => {
      item.addEventListener("pointerdown", (e) => {
        if (e.button !== 0 && e.pointerType === "mouse") return; // primary mouse button only
        if (
          e.target.closest(".pinned-title") ||
          e.target.closest(".pinned-unpin")
        )
          return; // let jump/unpin click
        e.preventDefault();
        startPinDrag(item, el, e);
      });
    });
  }
  // Live pointer-drag of one row. Moves the row in the DOM as the pointer passes each neighbour's
  // midpoint (so the layout previews the result), then persists the DOM order on release.
  // CRITICAL: the pointermove/up/cancel listeners live on DOCUMENT, not the row. setPointerCapture
  // isn't guaranteed to route moves to the row in every Chromium build (Comet included) — when it
  // doesn't, moves fire on whatever element is under the cursor, so a row-scoped listener never sees
  // them and the row highlights but won't budge. document always sees every pointer move. Capture is
  // kept only as a bonus (lets pointerup land even if the cursor leaves the window).
  function startPinDrag(item, el, downEvt) {
    pinDragActive = true; // freeze renderPinned() so a background refresh can't yank the row
    item.classList.add("dragging");
    const pid = downEvt.pointerId;
    let moved = false;
    try {
      item.setPointerCapture(pid);
    } catch {}
    const onMove = (e) => {
      if (e.pointerId !== pid) return;
      moved = true;
      const rows = [...el.querySelectorAll(".pinned-item")];
      const y = e.clientY;
      let placed = false;
      for (const other of rows) {
        if (other === item) continue;
        const r = other.getBoundingClientRect();
        if (y < r.top + r.height / 2) {
          el.insertBefore(item, other);
          placed = true;
          break;
        }
      }
      if (!placed) el.appendChild(item); // past the last midpoint → drop at the end
    };
    const finish = (commit) => {
      document.removeEventListener("pointermove", onMove, true);
      document.removeEventListener("pointerup", onUp, true);
      document.removeEventListener("pointercancel", onCancel, true);
      try {
        item.releasePointerCapture(pid);
      } catch {}
      item.classList.remove("dragging");
      pinDragActive = false;
      if (commit && moved) {
        const order = [...el.querySelectorAll(".pinned-item")].map((i) =>
          i.getAttribute("data-fid"),
        );
        persistPinOrder(order);
      } else {
        _pinnedSig = null;
        renderPinned(); // no move (or cancelled) → restore the clean layout
      }
    };
    const onUp = (e) => {
      if (e.pointerId === pid) finish(true);
    };
    const onCancel = (e) => {
      if (e.pointerId === pid) finish(false);
    };
    document.addEventListener("pointermove", onMove, true);
    document.addEventListener("pointerup", onUp, true);
    document.addEventListener("pointercancel", onCancel, true);
  }
  // Persist a new pinned order. Optimistic: reorder the local list + re-render instantly, then PUT;
  // applyPinResponse reconciles with the server and the pins_changed WS broadcast syncs other clients.
  function persistPinOrder(order) {
    const byId = new Map(pinnedList.map((p) => [String(p.findingId), p]));
    pinnedList = order.map((id) => byId.get(id)).filter(Boolean);
    pinnedSet = new Set(pinnedList.map((p) => String(p.findingId)));
    _pinnedSig = null;
    renderPinned(); // settle: rebuild once against the new order
    const caseId = document.getElementById("caseId").value.trim();
    if (!caseId) return;
    const live = pinsLive(caseId);
    fetch(`/cases/${caseId}/pinned-findings/order`, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ order }),
    })
      .then((r) => pinRefusalOr(r, live))
      .then((d) => {
        if (!live()) return; // #2900/#2929: the analyst switched case, or cancelled and reopened it
        if (d) applyPinResponse(d);
        else loadPins(caseId);
      })
      .catch(() => {});
  }

  window.renderPinned = renderPinned;
  window.loadPins = loadPins;
  window.pinBtn = pinBtn;
  window.togglePin = togglePin;
})();
