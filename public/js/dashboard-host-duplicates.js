// Near-duplicate host review — the merge gate's UI surface.
//
// AN IIFE: this feature owns state, and a top-level `let` in a classic script joins the global
// lexical environment. NOT AN ES MODULE — the inline script calls the published names by bare name.
//
// renderHostDuplicates is a PURE string function with no DOM access, so it is testable through
// loadDashboardModule, which runs this file in a Node vm context with no document.
(function () {
  "use strict";

  let pending = [];
  let dismissed = [];
  // #1284: true when the last load got a non-OK answer for either list. The lists are then empty,
  // not the previous load's rows, and paint() says so — a dismissed pair silently shown as still
  // pending (or the reverse) after a transient 5xx reads as fact.
  let loadFailed = false;
  // #3531: the pairs that hold analysis arrive first, from the cheap host-name read the "Analysis on
  // hold" notification uses; the full list (with the network-identity pairs) waits on a whole-case
  // load that can take tens of seconds during an import. `networkLoading` is true while the panel
  // shows only the first answer; `networkFailed` when the full list failed but the first answer stood.
  let networkLoading = false;
  let networkFailed = false;
  // #4168: pairs dismissed here since `dismissed` was read. A dismiss answer carries only the pending
  // list, and merge-all must still count the full name the analyst just ruled out.
  let dismissedSinceLoad = [];

  // refreshAiState is published on window by public/js/dashboard-ai-status.js. This is a classic
  // script, so a bare-name call would resolve through the global scope at call time and throw a
  // ReferenceError — swallowed by the caller's catch — if that file were renamed or tagged later.
  // Guarded, a missing publisher is a no-op by design (#1282).
  function kickAiState(caseId) {
    window.refreshAiState?.(caseId);
  }

  // Two actions, same buttons, same delegated handler, regardless of reason — merging an IP into
  // a host name is exactly the same "treat this spelling as that host" operation as a name-
  // spelling merge. Only the surrounding wording differs by reason, because the two are different
  // strengths of evidence: a name-spelling pair blocks analysis (hard gate, see
  // pendingNearDuplicates); a network-identity pair never does (see pendingNetworkIdentityDuplicates)
  // — the banner below must never claim analysis is held when only the latter is pending.
  function actionButtons(d) {
    return (
      `<button data-hd-merge="1" data-hd-canonical="${escAttr(d.canonical)}" data-hd-other="${escAttr(d.other)}" ` +
      `title="${d.reason === "network-identity" ? "Fold this address into the named host." : "Treat these as one host. Analysis re-runs once every pair is resolved."}">Same host — merge</button> ` +
      `<button data-hd-dismiss="1" data-hd-canonical="${escAttr(d.canonical)}" data-hd-other="${escAttr(d.other)}" ` +
      `title="${d.reason === "network-identity" ? "Not the same machine. You won't be asked again." : "Two different machines. You won't be asked about this pair again."}">Different hosts</button>`
    );
  }

  // #1170: every dismissal is listed, with a per-pair undo — the only prior workaround (deleting
  // the whole host-duplicate-dismissals.json file on disk) silently re-armed EVERY dismissal in
  // the case, not just the one the analyst wanted to reconsider. `dismissedList` is optional and
  // defaults to none, so this stays a pure, backward-compatible extension of the existing
  // rendering contract (every prior caller/test still passes one argument).
  function dismissedRows(dismissedList) {
    if (!dismissedList || !dismissedList.length) return "";
    const rows = dismissedList
      .map(
        (d) =>
          `<div class="hd-row hd-dismissed-row">` +
          `<code>${esc(d.other)}</code> and <code>${esc(d.canonical)}</code> — dismissed as different machines ` +
          `${d.dismissedAt ? `on ${esc(fmtDateTime(d.dismissedAt))}` : ""}${d.dismissedBy ? ` by ${esc(d.dismissedBy)}` : ""}. ` +
          `<button data-hd-undo="1" data-hd-canonical="${escAttr(d.canonical)}" data-hd-other="${escAttr(d.other)}" ` +
          `title="Reconsider — this pair becomes eligible to be suggested again.">Undo</button>` +
          `</div>`,
      )
      .join("");
    return `<details class="hd-dismissed"><summary>Previously dismissed (${dismissedList.length})</summary>${rows}</details>`;
  }

  const isAddressPair = (d) => d.reason === "network-identity";
  const nameKey = (name) => String(name || "").trim().toLowerCase();

  // #4168: the pairs merge-all may take — a short name with exactly ONE full name in the case. The
  // merge store is keyed by the merged-away name, so merging `web` into two full names keeps only the
  // last merge and folds one machine's evidence into the wrong host (#3141). A full name the analyst
  // already dismissed still counts: the short name was seen on two machines. An address suggestion is
  // a weaker guess, so it is never taken and never blocks a name pair. Dismissing has no such risk —
  // it changes no evidence and is undoable per pair.
  function mergeAllPairs(list, dismissedList) {
    const names = list.filter((d) => !isAddressPair(d));
    const fullNames = new Map();
    for (const d of [...names, ...(dismissedList || [])]) {
      const short = nameKey(d.other);
      fullNames.set(short, new Set([...(fullNames.get(short) || []), nameKey(d.canonical)]));
    }
    return names.filter((d) => fullNames.get(nameKey(d.other)).size === 1);
  }

  // Why merge-all leaves pairs behind, one sentence per reason, so an address suggestion is never
  // said to share a name it does not share.
  function bulkNotes(ambiguous, addresses) {
    const notes = [];
    if (ambiguous) {
      const one = ambiguous === 1;
      notes.push(
        `${ambiguous} pair${one ? " is" : "s are"} left for you: the short name has more than one full ` +
          `name in this case, so merge all skips ${one ? "it" : "them"}. Decide ${one ? "it" : "each one"} below.`,
      );
    }
    if (addresses) {
      const one = addresses === 1;
      notes.push(
        `${addresses} address suggestion${one ? " is" : "s are"} left for you: merge all never includes ` +
          `${one ? "it" : "them"}. Decide ${one ? "it" : "each one"} below.`,
      );
    }
    return notes.map((n) => `<div class="hd-bulk-note">${n}</div>`).join("");
  }

  // Same threshold as Second opinion's accept/reject all: two or more pairs.
  // #3531: none while the list is partial — dismiss-all promises every pending pair, and the address
  // suggestions are not in yet. `dismissedUnknown` (#4168): the dismissed list could not be read, so
  // a short name's second full name may be missing — no merge-all.
  function bulkButtons(list, dismissedList, opts) {
    if (opts.networkLoading || opts.networkFailed || list.length < 2) return "";
    const mergeable = mergeAllPairs(list, dismissedList).length;
    const addresses = list.filter(isAddressPair).length;
    const mergeBtn =
      mergeable >= 2 && !opts.dismissedUnknown
        ? `<button data-hd-all="merge" title="Treat each pair as one host. Only short names with exactly one full name are merged; address suggestions never are.">Same host — merge all (${mergeable})</button> `
        : "";
    const dismissBtn = `<button data-hd-all="dismiss" title="Every pending pair is two different machines. You can undo each one under Previously dismissed.">Different hosts — all (${list.length})</button>`;
    const notes = bulkNotes(list.length - addresses - mergeable, addresses);
    return `<div class="so-bulk hd-bulk">${mergeBtn}${dismissBtn}</div>${notes}`;
  }

  // `opts` (#3531) is optional: { networkLoading, networkFailed } while the list holds only the
  // blocking pairs; { dismissedUnknown, dismissedSinceLoad } (#4168) feed the merge-all rule only.
  function renderHostDuplicates(list, dismissedList, opts) {
    if ((!list || !list.length) && (!dismissedList || !dismissedList.length))
      return "";
    if (!list) list = [];
    const blocking = list.filter((d) => d.reason !== "network-identity");
    const networkIdentity = list.filter((d) => d.reason === "network-identity");

    const blockingRows = blocking
      .map(
        (d) =>
          `<div class="hd-row">` +
          `<code>${esc(d.other)}</code> and <code>${esc(d.canonical)}</code> may be the same machine. ` +
          `${actionButtons(d)}` +
          `</div>`,
      )
      .join("");
    const blockingBlock = blocking.length
      ? `<div class="hd-warn"><strong>Analysis is on hold.</strong> ` +
        `${blocking.length} host${blocking.length === 1 ? " appears" : "s appear"} under more than one name. ` +
        `Until you decide, the AI would treat one machine as two — splitting its evidence and its ` +
        `timeline. Resolve each pair and analysis restarts automatically.</div>${blockingRows}`
      : "";

    const networkIdentityRows = networkIdentity
      .map(
        (d) =>
          `<div class="hd-row">` +
          `<code>${esc(d.other)}</code> may belong to the same machine as <code>${esc(d.canonical)}</code> — ` +
          `last seen using this address ${esc(d.sampleTime ? fmtDateTime(d.sampleTime) : "recently")}. ` +
          `${actionButtons(d)}` +
          `</div>`,
      )
      .join("");
    const networkIdentityBlock = networkIdentity.length
      ? `<div class="hd-suggest"><strong>Possible network identity match${networkIdentity.length === 1 ? "" : "es"}.</strong> ` +
        `${networkIdentity.length} address${networkIdentity.length === 1 ? "" : "es"} may belong to a named host ` +
        `already in this case.</div>${networkIdentityRows}`
      : "";

    const networkLoadingLine =
      opts && opts.networkLoading
        ? `<div class="hd-row hd-network-loading" data-safe-style="color:var(--text-muted)">` +
          `Still checking for network-identity matches…</div>`
        : "";

    return (
      bulkButtons(list, [...(dismissedList || []), ...((opts && opts.dismissedSinceLoad) || [])], opts || {}) +
      blockingBlock +
      networkIdentityBlock +
      networkLoadingLine +
      dismissedRows(dismissedList)
    );
  }

  // #1284: the one line the analyst sees when a refresh failed. Every other panel that reports a
  // failed load does it inline in its own body, in the high-severity colour.
  function loadFailureNotice() {
    return (
      `<div class="hd-row hd-load-failed" data-safe-style="color:var(--sev-high)">` +
      `Couldn't refresh the duplicate-host lists — the server answered with an error. ` +
      `Reload the case to try again.</div>`
    );
  }

  // #3531: the pairs that hold analysis are listed; only the network-identity check failed.
  function networkFailureNotice() {
    return (
      `<div class="hd-row hd-network-failed" data-safe-style="color:var(--sev-high)">` +
      `Couldn't check for network-identity matches — the server answered with an error. ` +
      `Reload the case to try again.</div>`
    );
  }

  // The section is DATA-GATED: hidden while nothing is pending, shown the moment something is.
  //
  // Opening the gate alone is not enough. applyViewLayout writes `false` into SECTIONS_VIS_KEY for
  // every section a view omits, and the Now view omitted this one — so on any dashboard that had
  // ever shown the cockpit, the stored preference said "hidden", and applyViewLayout carries a
  // GATED section's stored choice through untouched. The gate would open onto a section the
  // preference still hid. Forcing the stored value on while a pair is pending is deliberate: this
  // is a stopped pipeline, not a layout taste, and the only control that can restart it lives here.
  // The gate closing is what hides it again, so the analyst's choice is never permanently rewritten
  // into "always show".
  function paintSectionGate() {
    const sec = document.getElementById("sec-host-duplicates");
    if (!sec) return;
    // Open for a pending pair OR a past dismissal (#1170) — an analyst reconsidering an old
    // "different machines" call must be able to reach it even when nothing else is outstanding.
    // Also open on a failed load (#1284): the notice is the only signal that the empty lists are
    // not an answer, and it is useless inside a hidden section.
    // And on a failed network-identity check (#3531), for the same reason. "Still checking" alone
    // never opens it: a data-gated section must not open on every case open just to say so.
    const hasContent = pending.length || dismissed.length || loadFailed || networkFailed;
    sec.dataset.gateOpen = hasContent ? "1" : "";
    if (hasContent) {
      try {
        const vis = JSON.parse(localStorage.getItem(SECTIONS_VIS_KEY) || "{}");
        if (vis["sec-host-duplicates"] !== true) {
          vis["sec-host-duplicates"] = true;
          localStorage.setItem(SECTIONS_VIS_KEY, JSON.stringify(vis));
        }
      } catch {
        // A wedged localStorage must not stop the gate itself from opening.
      }
    }
    applySectionsVis();
  }

  function paint() {
    const badge = document.getElementById("hostDuplicatesBadge");
    if (badge) {
      badge.style.display = pending.length ? "" : "none";
      badge.textContent = "⚠ Duplicate hosts: " + pending.length;
    }
    paintSectionGate();
    const el = document.getElementById("hostDuplicatesBody");
    if (!el) return;
    el.innerHTML =
      renderHostDuplicates(pending, dismissed, {
        networkLoading,
        networkFailed,
        dismissedUnknown: loadFailed,
        dismissedSinceLoad,
      }) +
      (loadFailed ? loadFailureNotice() : networkFailed ? networkFailureNotice() : "");
    // One delegated listener, bound once: innerHTML is replaced on every repaint, so per-button
    // listeners would be lost each time.
    if (!el.dataset.hdBound) {
      el.addEventListener("click", onPanelClick);
      el.dataset.hdBound = "1";
    }
  }

  // One policy for both lists (#1284): a non-OK answer is `null`, which the loader turns into an
  // empty list plus the notice. It used to keep whatever the previous load had put there.
  async function listOrNull(res, key) {
    if (!res.ok) return null;
    return (await res.json())[key] || [];
  }

  // A request that rejects, answers non-OK or sends a body that is not JSON is `null`, each on its own.
  function settledList(request, key) {
    return request.then((res) => listOrNull(res, key)).catch(() => null);
  }

  // #2900: whose lists the panel holds, and whether they came from an answer yet. A load for
  // another case clears the previous case's pairs and badge at once (the gate closes until this
  // case's answer reopens it); only the newest load, for the case still on screen, may paint. Every
  // call still fetches, so the next import-settle or AI-status push retries a failed load.
  let hdCase = null;
  let hdLoaded = false;
  let hdSeq = 0;
  // #2929: the merge / dismiss / undo generation. It moves only when the owner changes (a cancel
  // included), never on a same-case reload, so an answer sent before a cancel and a reopen paints nothing.
  let hdGen = 0;
  function hdOnScreen(caseId) {
    const el = document.getElementById("caseId");
    return !el || typeof el.value !== "string" || el.value.trim() === caseId;
  }

  // #2915: a cancelled or failed case load clears the pairs and badge too (and closes the gate); the
  // next open — the same case included — reads them again.
  // #2940: another case opening does the same at the switch (this loader may never run for it).
  function onHdReset(caseId) {
    if (caseId !== null && caseId === hdCase) return;
    hdSeq++;
    hdGen++;
    hdCase = caseId;
    hdLoaded = false;
    pending = [];
    dismissed = [];
    dismissedSinceLoad = [];
    loadFailed = false;
    networkLoading = false;
    networkFailed = false;
    try {
      paint();
    } catch {
      /* nothing more to show */
    }
  }
  // #3531: the full list's snapshot can predate a dismissal the dismissed list already holds (another
  // analyst decided while the whole-case load ran). A dismissed pair is never shown as pending.
  function pairKey(canonical, other) {
    return `${String(canonical || "").trim().toLowerCase()}|${String(other || "").trim().toLowerCase()}`;
  }
  function withoutDismissed(list, dismissedList) {
    if (!dismissedList || !dismissedList.length) return list;
    const gone = new Set(dismissedList.map((d) => pairKey(d.canonical, d.other)));
    return list.filter((d) => !gone.has(pairKey(d.canonical, d.other)));
  }

  // One paint of a load's answer. `nextDismissed` null means that read failed (#1284).
  function showLists(nextPending, nextDismissed, state) {
    dismissed = nextDismissed || [];
    dismissedSinceLoad = [];
    pending = withoutDismissed(nextPending, dismissed);
    networkLoading = !!state.networkLoading;
    networkFailed = !!state.networkFailed;
    loadFailed = nextDismissed === null || !!state.failed;
    hdLoaded = true;
    paint();
  }

  // One load per case on the wire at a time. During an import every "on hold" status and every
  // "pairs changed" push asked for a load, and each new load threw away the answer of the one still
  // running. On a busy server no answer ever came back before the next request, so nothing painted
  // and the panel stayed hidden while the analyst was being notified about it. A request that
  // arrives while a load for the same case is still current now earns ONE more load after it.
  // A load made stale (an action answer, a case switch or cancel) is not waited for.
  let hdFlight = null;
  function loadHostDuplicates(caseId) {
    const f = hdFlight;
    if (f && f.caseId === caseId && f.seq === hdSeq) {
      f.again = true;
      return f.done;
    }
    const flight = { caseId, seq: 0, again: false, done: null };
    hdFlight = flight;
    flight.done = (async () => {
      try {
        await loadHostDuplicatesOnce(caseId, (seq) => {
          flight.seq = seq;
        });
      } finally {
        if (hdFlight === flight) hdFlight = null;
      }
      if (flight.again) await loadHostDuplicates(caseId);
    })();
    return flight.done;
  }

  async function loadHostDuplicatesOnce(caseId, started) {
    if (!caseId || !hdOnScreen(caseId)) return; // #2900: never a late caller for a case left
    typeof DfirPanelDefer !== "undefined" && typeof DfirPanelDefer.onReset === "function" && DfirPanelDefer.onReset(onHdReset);
    const seq = ++hdSeq;
    started(seq);
    const current = () => seq === hdSeq && hdCase === caseId && hdOnScreen(caseId);
    try {
      // #3531: the two cheap reads go on the wire first, so a busy connection pool never queues
      // them behind the whole-case one.
      const base = `/cases/${encodeURIComponent(caseId)}/host-duplicates`;
      const blockingList = settledList(fetch(`${base}/blocking`), "pending");
      const dismissedList = settledList(fetch(`${base}/dismissed`), "dismissed");
      const fullList = settledList(fetch(base), "pending");
      if (hdCase !== caseId) {
        hdGen++;
        hdCase = caseId;
        hdLoaded = false;
        pending = [];
        dismissed = [];
        dismissedSinceLoad = [];
        loadFailed = false;
        networkLoading = false;
        networkFailed = false;
        try {
          paint();
        } catch {
          /* a paint failure must not stop this case's load */
        }
      }
      const nextDismissed = await dismissedList;
      if (!current()) return;
      // Whichever pending list lands first. A full list that is already in never waits on a
      // stalled blocking read; a blocking list paints at once with "still checking".
      const first = await Promise.race([
        blockingList.then((list) => ({ full: false, list })),
        fullList.then((list) => ({ full: true, list })),
      ]);
      if (!current()) return;
      if (!first.full && (first.list !== null || nextDismissed === null)) {
        showLists(first.list || [], nextDismissed, { networkLoading: first.list !== null });
      }
      const full = first.full ? first.list : await fullList;
      if (!current()) return;
      if (full !== null) {
        showLists(full, nextDismissed, {});
        return;
      }
      // The full list failed: the blocking pairs stand, and the panel says the network check failed.
      const blocking = first.full ? await blockingList : first.list;
      if (!current()) return;
      showLists(blocking || [], nextDismissed, {
        networkFailed: blocking !== null,
        failed: blocking === null,
      });
    } catch {
      // A panel that cannot load must not take the dashboard down with it. For a case whose lists
      // never arrived, an empty panel would read as "no pairs", so it says the load failed.
      if (current() && !hdLoaded) {
        loadFailed = true;
        try {
          paint();
        } catch {
          /* nothing more to show */
        }
      }
    }
  }

  // #3531: a merge / dismiss / undo answer carries the full list, so it ends a partial load, and a
  // load still in flight was read before the change: it must not paint over it.
  function acceptActionAnswer() {
    hdSeq++;
    networkLoading = false;
    networkFailed = false;
  }

  // #2900/#2929: an answer paints only for the case and generation the click was made in.
  function hdActionLive(caseId) {
    const gen = hdGen;
    return () => gen === hdGen && hdCase === caseId && hdOnScreen(caseId);
  }
  async function resolve(caseId, action, canonical, other) {
    const live = hdActionLive(caseId);
    try {
      const r = await fetch(
        `/cases/${encodeURIComponent(caseId)}/host-duplicates/${action}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ canonical: canonical, other: other }),
        },
      );
      if (!r.ok) return;
      const d = await r.json();
      if (!live()) return; // the analyst switched case, or cancelled and reopened it, meanwhile
      acceptActionAnswer();
      if (action === "dismiss") dismissedSinceLoad = [...dismissedSinceLoad, { canonical, other }];
      pending = d.pending || [];
      paint();
      // Resolving the last pair lifts the gate and the server kicks the held run — but that kick
      // emits nothing until it actually starts, so without this the pill sits on "on hold" over a
      // case that is no longer held. Re-derive now rather than wait for an event that may be
      // seconds away or, if the kick is a no-op, never come.
      kickAiState(caseId);
    } catch {
      /* leave the panel as it was */
    }
  }

  // #3341: one POST per pair, strictly in turn (the merge store mutates per call), through the
  // same routes as the per-pair buttons. The server kicks the held run once, on the answer that
  // clears the last blocking pair (#1599). Stops at the first failed answer; paints once at the end
  // from the last good answer, and kicks the AI state once if anything changed.
  async function resolveAll(caseId, action, pairs) {
    const live = hdActionLive(caseId);
    let last = null;
    let done = [];
    for (const p of pairs) {
      try {
        const r = await fetch(
          `/cases/${encodeURIComponent(caseId)}/host-duplicates/${action}`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ canonical: p.canonical, other: p.other }),
          },
        );
        if (!r.ok) break;
        last = await r.json();
        done = [...done, p];
      } catch {
        break;
      }
      if (!live()) return; // the analyst switched case, or cancelled and reopened it, meanwhile
    }
    if (!last || !live()) return;
    acceptActionAnswer();
    if (action === "dismiss") dismissedSinceLoad = [...dismissedSinceLoad, ...done];
    pending = last.pending || [];
    paint();
    kickAiState(caseId);
  }

  // #4168: the analyst sees what one press merges. Capped, or a long list pushes the dialog's own
  // buttons off the screen.
  const CONFIRM_MAX_PAIRS = 30;
  function mergeAllQuestion(pairs) {
    const more = pairs.length - CONFIRM_MAX_PAIRS;
    return [
      `Treat each of these ${pairs.length} pairs as one host?`,
      "",
      ...pairs.slice(0, CONFIRM_MAX_PAIRS).map((p) => `${p.other} -> ${p.canonical}`),
      ...(more > 0 ? [`and ${more} more, listed in the panel`] : []),
    ].join("\n");
  }

  function onBulkClick(caseId, which) {
    if (which === "merge") {
      if (loadFailed) return;
      const pairs = mergeAllPairs(pending, [...dismissed, ...dismissedSinceLoad]);
      if (pairs.length < 2) return;
      if (!confirm(mergeAllQuestion(pairs))) return;
      void resolveAll(caseId, "merge", pairs);
      return;
    }
    const pairs = pending.slice();
    if (pairs.length < 2) return;
    if (!confirm(`Mark all ${pairs.length} pairs as different hosts?`)) return;
    void resolveAll(caseId, "dismiss", pairs);
  }

  // #1170: undo never kicks a resynthesis — re-arming the gate (if it was a blocking pair) is the
  // correct, expected outcome of an explicit "reconsider this" action, not a resume.
  async function undoDismiss(caseId, canonical, other) {
    const live = hdActionLive(caseId);
    try {
      const r = await fetch(
        `/cases/${encodeURIComponent(caseId)}/host-duplicates/dismiss`,
        {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ canonical: canonical, other: other }),
        },
      );
      if (!r.ok) return;
      const d = await r.json();
      if (!live()) return;
      acceptActionAnswer();
      dismissed = d.dismissed || [];
      dismissedSinceLoad = [];
      pending = d.pending || [];
      paint();
      // /cases/:id/ai-state live-derives its "blocked" readout from loadPendingHostDuplicates on
      // every call, so undoing a blocking pair genuinely re-arms it immediately — without this the
      // pill keeps showing the last completed run's status until something else happens to poll it
      // (Ollama review finding on #1170, mirrors resolve()'s own identical call for the same reason).
      kickAiState(caseId);
    } catch {
      /* leave the panel as it was */
    }
  }

  function onPanelClick(evt) {
    const target = evt.target && evt.target.closest ? evt.target : null;
    if (!target) return;
    const button = target.closest(
      "[data-hd-merge], [data-hd-dismiss], [data-hd-undo], [data-hd-all]",
    );
    if (!button) return;
    const caseId = (document.getElementById("caseId") || {}).value;
    if (!caseId || !caseId.trim()) return;
    if (button.hasAttribute("data-hd-all")) {
      onBulkClick(caseId.trim(), button.getAttribute("data-hd-all"));
      return;
    }
    const canonical = button.getAttribute("data-hd-canonical");
    const other = button.getAttribute("data-hd-other");
    if (button.hasAttribute("data-hd-undo")) {
      // #1281: parity with merge. Undoing re-arms the synthesis gate for a blocking pair, so an
      // accidental click would silently put a case the analyst thought was clear back on hold.
      if (!confirm("Reconsider this pair? They will be suggested again.")) return;
      void undoDismiss(caseId.trim(), canonical, other);
      return;
    }
    const action = button.hasAttribute("data-hd-merge") ? "merge" : "dismiss";
    if (
      action === "merge" &&
      !confirm(`Treat ${other} and ${canonical} as one host?`)
    )
      return;
    void resolve(caseId.trim(), action, canonical, other);
  }

  // The badge lives in the page header, so this binds at load, not on module evaluation.
  function initHostDuplicates() {
    document
      .getElementById("hostDuplicatesBadge")
      ?.addEventListener("click", revealHostDuplicates);
  }

  // Re-open the gate before scrolling. paint() already opened it, but a dashboard-view switch
  // between then and now re-runs applySectionsVis from stored preferences, and scrolling to a
  // display:none section is a silent no-op — which is exactly how this chip came to look dead.
  function revealHostDuplicates() {
    paintSectionGate();
    const sec = document.getElementById("sec-host-duplicates");
    if (!sec) return;
    sec.classList.remove("collapsed");
    sec.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // #2828: the one check and the one sentence every AI button uses for the duplicate-host gate, the
  // same shape as presidioHold() / presidioHoldText() in dashboard-presidio.js. The gate answers
  // 409 `host_merge_decision_required`; that is a question for the analyst, not a failure, and the
  // code itself must never reach the screen.
  //
  // The panel is refreshed from the server for the case ON SCREEN, not painted from the 409's
  // pairs: the answer can arrive after the analyst has switched case.
  function hostMergeHold(status, body) {
    if (status !== 409 || !body || body.error !== "host_merge_decision_required") return false;
    loadHostDuplicates(document.getElementById("caseId")?.value.trim());
    return true;
  }

  // The status pill's own words ("on hold — N possible duplicate host(s) awaiting a merge
  // decision", analysis/hostDuplicateGate.ts) plus where to act. Only the COUNT of pairs is read:
  // the host names in them are the case's own text and are never put in this sentence.
  function hostMergeHoldText(what, body) {
    const n = body && Array.isArray(body.pairs) ? body.pairs.length : 0;
    const hosts = n > 0 ? `${n} possible duplicate host${n === 1 ? "" : "s"}` : "possible duplicate hosts";
    return `${what} on hold — ${hosts} awaiting a merge decision. Decide each pair in the Duplicate Hosts panel.`;
  }

  window.loadHostDuplicates = loadHostDuplicates;
  window.hostMergeHold = hostMergeHold;
  window.hostMergeHoldText = hostMergeHoldText;
  window.renderHostDuplicates = renderHostDuplicates;
  window.initHostDuplicates = initHostDuplicates;
  // Published for the cockpit's blocker card, which targets panel "host-duplicates".
  window.revealHostDuplicates = revealHostDuplicates;
})();
