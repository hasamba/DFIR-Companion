// The case's live-update WebSocket: open, reconnect, and catch up (#1675).
//
// It used to be opened inline in proceedConnect, and its onclose only wrote "disconnected". After a
// sleep or a network drop the page received no pushes at all until a reload — the AI pill, the jobs
// chip and every push-driven panel froze on whatever they last showed. The analyst in #1675 pressed
// Re-synthesize, the server ran it, and the pill kept reading "conclusions out of date".
//
// What this module guarantees:
//  - A socket that closes is reopened with capped backoff (1 s doubling to 30 s), but ONLY while the
//    same case is still connected and only if the socket that closed is still the current `ws`.
//    proceedConnect (a case switch) and dismissCaseLoading (a cancel) retire the old socket through
//    closeCaseSocket(), which detaches it first, so neither can ever reconnect.
//  - A REconnect catches up on what the gap missed: the pill, the jobs chip, the case state (handed
//    to the same message handler a `state` push uses, so the same panels refresh), the scope, and
//    one bare message per other push-driven panel (CATCH_UP_TYPES, #1681).
//  - That catch-up is ~30 requests, so it runs ONCE per outage, not once per open (#1709). It waits
//    until a reopened socket has stayed up, which collapses a flapping server into one run — but
//    never longer than CATCH_UP_MAX_DEFER_MS, so a flap cannot put it off forever. It is never
//    skipped: the server keeps no replay buffer, so any gap, however short, can lose a push.
//  - A tab that becomes visible re-derives the pill. A closed socket is reopened at once. After a
//    long hide (a sleep) even an OPEN socket is replaced, because a half-open socket reads OPEN and
//    never fires onclose; the server's 30 s ping reaper cleans up its end.
//
// `ws` and `activeCaseId` are page vocabulary (dashboard.html's inline script and
// js/dashboard-case-connect.js), read and written here by bare name like every other module does.
(function () {
  "use strict";

  const RECONNECT_BASE_MS = 1000;
  const RECONNECT_MAX_MS = 30000;
  // A socket must stay up this long before the backoff resets. Resetting on open let a server that
  // accepts and then drops at once be retried every second forever.
  const STABLE_OPEN_MS = 30000;
  // A handshake that has not finished by now is given up on. Across a sleep or a network change a
  // connection attempt can sit in CONNECTING indefinitely, and only onclose schedules a retry.
  const CONNECT_TIMEOUT_MS = 10000;
  // Hidden this long, the tab probably slept: replace the socket even if it still reads OPEN.
  const LONG_HIDE_MS = 60000;
  // A reopened socket must stay up this long before its catch-up runs (#1709) …
  const CATCH_UP_SETTLE_MS = 2000;
  // … unless a catch-up has been owed this long already: then the next open runs it at once.
  const CATCH_UP_MAX_DEFER_MS = 10000;
  // The catch-up's requests share the case load's cap: four of the browser's six HTTP/1.1 lanes,
  // leaving two for whatever the analyst clicks meanwhile (PANEL_LOAD_CONCURRENCY in
  // js/dashboard-case-connect.js explains the number).
  const CATCH_UP_CONCURRENCY = 4;

  let liveCaseId = null; // the case the live socket serves; null when none is wanted
  let liveOnMessage = null;
  let sockGen = 0; // bumped on every open/close of the SESSION, so a stale retry timer can tell
  let reconnectDelay = RECONNECT_BASE_MS;
  let reconnectTimer = null;
  let stableTimer = null;
  let connectTimer = null;
  let catchUpTimer = null;
  // Aborts the running catch-up's requests that are still queued for a lane.
  let catchUpAbort = null;
  // When the first reopened socket that owed a catch-up opened; 0 when none is owed.
  let catchUpOwedSince = 0;
  let hiddenAt = 0;
  let visibilityBound = false;
  // Wake detector. Timers do not run while the machine sleeps, so a tick that lands long after the
  // previous one means the page just woke — even in a tab that stayed visible the whole time, which
  // never fires visibilitychange.
  const WAKE_TICK_MS = 5000;
  let wakeTimer = null;
  let lastTick = 0;
  // Counts `state` pushes, so a catch-up snapshot that lands after a newer push is dropped instead
  // of painting older evidence over newer.
  let statePushes = 0;

  // State-changed notices (#2615). The server no longer pushes the whole case; it pushes a small
  // `{type:"state_changed", caseId, version}` and the page reads the paged GET /cases/:id/state it
  // already uses for a load. A burst of notices (an import settling) must not become a burst of
  // reads: they are debounced, one read is in flight at a time, and notices that arrive during it
  // are folded into ONE more read afterwards.
  const STATE_NOTICE_DEBOUNCE_MS = 250;
  // A failed read is retried with backoff (the notice stays owed until a read lands); after this
  // many failures in a row the analyst is told, and the next notice tries again.
  //
  // #3677: a slow read is NOT a failure. On a large case the server's heavy-read gate can hold the
  // state read for well over 20 s while it waits for memory, and aborting it gave up its place in
  // that queue — so every retry started over and five of them painted "unavailable" on a server that
  // would have answered. A read now stays open: past STATE_READ_SLOW_MS the line says the server is
  // busy, and only a read still unanswered at the STATE_READ_TIMEOUT_MS ceiling (a stalled
  // connection) is aborted and counted as a failure. A busy answer (503 + the server-busy marker) is
  // retried after the server's Retry-After, doubling with jitter up to RECONNECT_MAX_MS, and never
  // counts toward the give-up: the server said it is alive.
  const STATE_READ_SLOW_MS = 20000;
  const STATE_READ_TIMEOUT_MS = 300000;
  const STATE_READ_MAX_ATTEMPTS = 5;
  const SERVER_BUSY_HEADER = "X-DFIR-Server-Busy"; // companion/src/http/serverBusy.ts
  const BUSY_RETRY_JITTER = 0.5;
  const STATE_BUSY_STATUS = "server busy — waiting for the case state";
  const STATE_UNAVAILABLE_STATUS = "live updates unavailable — the case state could not be refreshed";
  let noticeTimer = null;
  // Refresh bookkeeping belongs to ONE socket session: closing or replacing the socket retires it
  // (retireRefresh), so a request left over from an old session can never block or alter the next.
  function newRefresh() {
    return {
      dead: false,
      inFlight: false,
      pending: false,
      attempts: 0, // real failures in a row
      busyAttempts: 0, // busy answers in a row (backoff only, never a give-up)
      busyBackoff: false, // the retry timer is waiting out a busy answer: notices wait for it
      abort: null,
      timeoutTimer: null,
      slowTimer: null,
      retryTimer: null,
    };
  }
  let refresh = newRefresh();
  let noticeSeen = 0; // highest notice version heard on this socket
  let noticeApplied = 0; // highest notice version a state read has already covered
  let stateStatusShowing = false; // the busy or unavailable line is showing until a read lands

  // #3226: a renderer that throws on a live update must not take the live loop down with it. The
  // notice path's throw used to land in the state read's catch — which skipped the rest of settle()
  // (the pending re-read) — and a legacy frame's throw was uncaught. Both now come here: logged once
  // per distinct message, plus a sticky note, because the panels stay stale until a reload.
  // Deliberately not inside render(): a case load relies on render's throw reaching abandonCaseLoad.
  const LIVE_ERROR_NOTE_ID = "liveErrorNote";
  const liveErrorsLogged = new Set();
  // `ctx` is only ever the reconnect catch-up's shared context (#1709, #3251); a real push passes
  // none, so it always reloads.
  //
  // #3620: a real push reloads ~15 panels straight from the handler, outside the page's four-lane
  // cap, so with the case load they filled all six connections and an analyst's click (the
  // false-positive preview) stalled for over a minute. A real push now runs as one panel reload:
  // every request the handler starts takes a lane, and render() inside it joins those lanes. A
  // catch-up's replay goes through the cap as well: it lands in a .then() after the catch-up runner's
  // synchronous body, and inside that body it simply joins the runner's lanes.
  function deliverLive(msg, ctx) {
    const handle = () => {
      try {
        liveOnMessage(msg, ctx);
      } catch (err) {
        reportLiveError(err, msg && msg.type);
      }
    };
    const api = window.DfirCaseLoadProgress;
    if (!liveCaseId || !api || typeof api.runPanelReload !== "function") return handle();
    api.runPanelReload("live:" + ((msg && msg.type) || "message"), liveCaseId, handle);
  }
  function reportLiveError(err, type) {
    const text = String((err && err.message) || err);
    if (!liveErrorsLogged.has(text)) {
      liveErrorsLogged.add(text);
      console.error("live update failed while rendering (" + type + ")", err);
    }
    showLiveErrorNote();
  }
  function showLiveErrorNote() {
    if (typeof document === "undefined" || !document.body || document.getElementById(LIVE_ERROR_NOTE_ID)) return;
    const el = document.createElement("div");
    el.id = LIVE_ERROR_NOTE_ID;
    el.className = "toast error show";
    el.setAttribute("role", "alert");
    el.textContent = "The live view hit an internal error — panels may be out of date.";
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Reload";
    button.addEventListener("click", () => location.reload());
    el.appendChild(document.createTextNode(" "));
    el.appendChild(button);
    document.body.appendChild(el);
  }

  // The connection line shares #status with synthesis results, report paths and import warnings. A
  // reconnect can happen at any moment, so it only replaces text that is itself about the
  // connection — never a message the analyst still needs to read.
  function setConnStatus(text, force) {
    const el = document.getElementById("status");
    if (!el) return;
    const conn =
      /^(connected \(live\)|disconnected.*|live updates unavailable.*|server busy — waiting for the case state)?$/;
    if (force || conn.test(el.textContent)) el.textContent = text;
  }

  function clearTimers() {
    clearTimeout(reconnectTimer);
    clearTimeout(stableTimer);
    clearTimeout(connectTimer);
    clearTimeout(catchUpTimer);
    reconnectTimer = stableTimer = connectTimer = catchUpTimer = null;
    clearTimeout(noticeTimer);
    noticeTimer = null;
    retireRefresh();
    // A drop, a wake, a case switch and a cancel all come through here. A catch-up already running
    // is abandoned too: its queued requests would otherwise reach the wire after a case switch and
    // paint the old case into panels that do not check which case is on screen, and the next
    // reconnect's catch-up would run beside it, two lane caps at once. The next open owes a fresh one.
    if (catchUpAbort) catchUpAbort.abort();
    catchUpAbort = null;
  }

  function detach(sock) {
    try {
      sock.onopen = null;
      sock.onclose = null;
      sock.onmessage = null;
      sock.close();
    } catch {}
  }

  function stillWanted(caseId) {
    return liveCaseId === caseId && activeCaseId === caseId;
  }

  // The push types whose panels the `state` replay does NOT reload (#1681). A push of any of these
  // during the gap was lost, so a reconnect sends each one through the handler once, bare. Every
  // branch in handleCaseMessage for these types reads nothing but msg.type — a test enforces it.
  // Left out on purpose: capture_ingest and import_ingest are one-off events, not state, and a
  // replay would raise a false case-mismatch banner; scope_changed needs msg.start/msg.end, so
  // catchUp fetches the window and sends it with them.
  const CATCH_UP_TYPES = [
    "comments_changed",
    "activity_changed",
    "tags_changed",
    "pins_changed",
    "finding_workflow_changed",
    "finding_outcome_changed",
    "notebook_changed",
    "dwell_window_changed",
    "super_timeline_changed",
    "asset_overrides_changed",
    "import_meta_changed",
    "drop_status_changed",
    "import_undo_changed",
    "velo_hunt_changed",
    "velo_monitor_changed",
    "push_token_changed",
    "importers_changed",
    "false_positive_changed",
    "learned_patterns_changed",
    "source_trust_changed",
    "clock_skew_changed",
    "confidence_control_changed",
    "report_template_changed",
    "case_lifecycle_changed",
    "watson_changed",
    "host_duplicates_changed",
  ];

  function stillCurrent(sock, caseId) {
    return sock === ws && stillWanted(caseId) && !!liveOnMessage;
  }

  // The one place the page reads the case state for the live socket: catch-up and every state-changed
  // notice go through it. The outcome is "ok" with the state, "busy" (the server answered 503 with
  // its busy marker), or "error" (any other answer, a body that is not a state, a network failure).
  // `busyRetry: false`: this loop owns its busy retries (#3677), so the page-wide wrapper
  // (js/dashboard-busy-retry.js) neither retries it nor raises its "Reload" note.
  const STATE_READ_ERROR = Object.freeze({ kind: "error" });
  function fetchCaseStateOutcome(caseId, signal) {
    const init = signal ? { signal, busyRetry: false } : { busyRetry: false };
    return fetch(`/cases/${encodeURIComponent(caseId)}/state`, init)
      .then((r) => {
        if (isServerBusy(r)) {
          if (r.body && typeof r.body.cancel === "function") r.body.cancel().catch(() => {});
          return { kind: "busy", retryAfterS: Number(r.headers.get("Retry-After")) };
        }
        if (!r.ok) return STATE_READ_ERROR;
        return r.json().then((state) => (state && typeof state === "object" ? { kind: "ok", state } : STATE_READ_ERROR));
      })
      .catch(() => STATE_READ_ERROR);
  }
  function isServerBusy(r) {
    return !!r && r.status === 503 && !!r.headers && typeof r.headers.get === "function" &&
      r.headers.get(SERVER_BUSY_HEADER) === "1";
  }

  function noticeVersionOf(msg) {
    return typeof msg.version === "number" && Number.isFinite(msg.version) ? msg.version : null;
  }

  // A notice for the case on screen. Duplicate or reordered notices (a version already covered by a
  // read) are ignored; the rest wait out the debounce and then share one read.
  function onStateNotice(sock, caseId, msg) {
    if (msg.caseId !== undefined && msg.caseId !== caseId) return;
    const r = refresh;
    const version = noticeVersionOf(msg);
    if (version !== null) {
      if (version <= noticeApplied) return;
      if (version > noticeSeen) noticeSeen = version;
    }
    if (noticeTimer) return;
    noticeTimer = setTimeout(() => {
      noticeTimer = null;
      readStateForNotice(sock, caseId, r);
    }, STATE_NOTICE_DEBOUNCE_MS);
  }

  function retireRefresh() {
    const r = refresh;
    r.dead = true;
    clearTimeout(r.timeoutTimer);
    clearTimeout(r.slowTimer);
    clearTimeout(r.retryTimer);
    if (r.abort) {
      try {
        r.abort.abort();
      } catch {}
    }
    refresh = newRefresh();
  }

  function readStateForNotice(sock, caseId, r) {
    if (r.dead || !stillCurrent(sock, caseId)) return;
    if (r.inFlight || r.busyBackoff) {
      // One more read once this one ends, however many notices arrive. A busy server asked for a
      // wait (#3677): a fresh notice waits it out too instead of knocking again at once.
      r.pending = true;
      return;
    }
    clearTimeout(r.retryTimer); // a fresh notice supersedes a waiting retry after a failure
    r.retryTimer = null;
    r.inFlight = true;
    const covers = noticeSeen;
    const pushesAtStart = statePushes;
    const ctl = typeof AbortController === "function" ? new AbortController() : null;
    r.abort = ctl;
    let settled = false;
    const settle = (outcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(r.timeoutTimer);
      clearTimeout(r.slowTimer);
      r.timeoutTimer = r.slowTimer = null;
      r.abort = null;
      if (r.dead) return; // the session this read belonged to is gone; it changes nothing now
      r.inFlight = false;
      if (outcome.kind === "busy") return onStateReadBusy(sock, caseId, r, outcome.retryAfterS);
      if (outcome.kind !== "ok") return onStateReadFailed(sock, caseId, r);
      r.attempts = 0;
      r.busyAttempts = 0;
      const state = outcome.state;
      const forThisCase = !(state.caseId !== undefined && state.caseId !== caseId);
      if (forThisCase && stillCurrent(sock, caseId) && pushesAtStart === statePushes) {
        if (covers > noticeApplied) noticeApplied = covers;
        statePushes++;
        deliverLive({ type: "state", state }); // #3226: a throw cannot skip the re-read below
      }
      if (forThisCase) recoverStateStatus(sock, caseId);
      if (r.pending) {
        r.pending = false;
        readStateForNotice(ws, liveCaseId, r);
      }
    };
    // Slow is not failed (#3677): the request stays open, the line just says why nothing has changed.
    r.slowTimer = setTimeout(() => {
      r.slowTimer = null;
      if (!settled && !r.dead) showStateBusy(sock, caseId);
    }, STATE_READ_SLOW_MS);
    r.timeoutTimer = setTimeout(() => {
      if (ctl) ctl.abort();
      settle(STATE_READ_ERROR);
    }, STATE_READ_TIMEOUT_MS);
    fetchCaseStateOutcome(caseId, ctl ? ctl.signal : undefined)
      .then(settle)
      .catch(() => settle(STATE_READ_ERROR));
  }

  // A read that lands after a busy wait or a give-up clears the line it left behind. The line is
  // repainted only while this socket is the open, current one, so a late read cannot overwrite
  // "disconnected".
  function recoverStateStatus(sock, caseId) {
    if (!stateStatusShowing || !stillCurrent(sock, caseId) || sock.readyState !== WebSocket.OPEN) return;
    stateStatusShowing = false;
    setConnStatus("connected (live)");
  }

  // Same guards as the recovery: only the open, current socket may say the server is busy.
  function showStateBusy(sock, caseId) {
    if (!stillCurrent(sock, caseId) || sock.readyState !== WebSocket.OPEN) return;
    stateStatusShowing = true;
    setConnStatus(STATE_BUSY_STATUS);
  }

  // The server is alive and asked for a wait (#3677). Retry after its Retry-After, doubling with
  // jitter up to RECONNECT_MAX_MS, for as long as this session lasts; never a give-up.
  function onStateReadBusy(sock, caseId, r, retryAfterS) {
    r.busyAttempts++;
    showStateBusy(sock, caseId);
    const floorMs = Number.isFinite(retryAfterS) && retryAfterS > 0 ? retryAfterS * 1000 : RECONNECT_BASE_MS;
    const grown = floorMs * 2 ** Math.min(r.busyAttempts - 1, 16) * (1 + Math.random() * BUSY_RETRY_JITTER);
    r.busyBackoff = true;
    r.retryTimer = setTimeout(() => {
      r.retryTimer = null;
      r.busyBackoff = false;
      r.pending = false;
      readStateForNotice(sock, caseId, r);
    }, Math.round(Math.min(grown, RECONNECT_MAX_MS)));
  }

  // A reconnect catch-up's state read that did not land joins this session's retry loop: busy waits
  // out the server, an error counts toward the give-up. A read already out (or a busy wait) covers it.
  function retryCatchUpState(sock, caseId, outcome) {
    const r = refresh;
    if (r.dead || !stillCurrent(sock, caseId)) return;
    if (r.inFlight || r.busyBackoff) {
      r.pending = true;
      return;
    }
    clearTimeout(r.retryTimer);
    r.retryTimer = null;
    if (outcome.kind === "busy") onStateReadBusy(sock, caseId, r, outcome.retryAfterS);
    else onStateReadFailed(sock, caseId, r);
  }

  // The notice stays owed until a read covers it: retry with backoff while this session lasts.
  function onStateReadFailed(sock, caseId, r) {
    r.attempts++;
    if (r.attempts >= STATE_READ_MAX_ATTEMPTS) {
      stateStatusShowing = true;
      setConnStatus(STATE_UNAVAILABLE_STATUS);
      r.pending = false;
      return; // the next notice (or a reconnect's catch-up) tries again
    }
    const delay = Math.min(RECONNECT_BASE_MS * 2 ** (r.attempts - 1), RECONNECT_MAX_MS);
    r.retryTimer = setTimeout(() => {
      r.retryTimer = null;
      r.pending = false;
      readStateForNotice(sock, caseId, r);
    }, delay);
  }

  // What the page missed while the socket was down. AI state and jobs are cheap reads; the case
  // state goes through the `state` handler so its panel fan-out runs exactly as a push would, and
  // every other push-driven panel is re-read the same way (#1681).
  //
  // Every message carries one shared catch-up context (#1709). Several types reload the same panel
  // — /cockpit alone was fetched five times — and the handler uses `ctx.ran` to run each of those
  // loaders once per catch-up. A real push carries no context, so it always reloads.
  function catchUp(sock, caseId) {
    const pushesAtStart = statePushes;
    const ctx = { source: "catch-up", ran: new Set() };
    const send = (msg) => {
      // #3251: the guarded delivery, so a panel that throws on the replay shows the note and the
      // state replay still goes on to recover the status line.
      if (stillCurrent(sock, caseId)) deliverLive(msg, ctx);
    };
    const entries = [
      ["jobs", () => typeof loadJobs === "function" && loadJobs(caseId)],
      [
        "state",
        () =>
          fetchCaseStateOutcome(caseId)
            .then((outcome) => {
              // #3677: a busy or failed read is handed to the notice loop, which retries it, instead
              // of the gap's state being dropped until the next notice.
              if (outcome.kind !== "ok") return retryCatchUpState(sock, caseId, outcome);
              if (pushesAtStart !== statePushes) return; // a newer state already arrived by push
              if (outcome.kind === "ok") {
                send({ type: "state", state: outcome.state });
                recoverStateStatus(sock, caseId);
              }
            })
            .catch(() => {}),
      ],
      // A read, not a push (#2915): loadScope is ordered against real pushes (a push that arrives
      // while it is on its way wins) and redraws when the window it reads differs.
      ["scope", () => typeof loadScope === "function" && loadScope(caseId)],
      ...CATCH_UP_TYPES.map((type) => [
        type,
        () => {
          try {
            send({ type });
          } catch (err) {
            console.warn(`live catch-up for ${type} failed:`, err);
          }
        },
      ]),
    ];
    // The signal is the case load's own contract: an abandoned request hands its loader a promise
    // that never settles, so it draws nothing. Every loader here already runs under it on a case
    // switch. Two of them — jobs, and tags via the tags_changed replay — do hold a lock until their
    // request settles; runPanelLoaders announces the abort and both drop it there (#2400).
    const runner =
      window.DfirCaseLoadProgress && window.DfirCaseLoadProgress.runPanelLoaders;
    if (typeof runner === "function" && typeof AbortController === "function") {
      catchUpAbort = new AbortController();
      runner(entries, null, {
        // The page-wide pool (#1713), shared with the case load and the debounced panel reloads.
        lanes: window.DfirCaseLoadProgress.panelLanes,
        concurrency: CATCH_UP_CONCURRENCY,
        signal: catchUpAbort.signal,
      });
    } else
      for (const [, run] of entries) {
        if (!stillCurrent(sock, caseId)) return;
        try {
          run();
        } catch {}
      }
  }

  // Run the catch-up once the reopened socket has stayed up — or at once, if one has been owed for
  // CATCH_UP_MAX_DEFER_MS. A close before then cancels it (clearTimers), and the next open owes it.
  function scheduleCatchUp(sock, caseId) {
    const now = Date.now();
    if (!catchUpOwedSince) catchUpOwedSince = now;
    const wait = Math.max(
      0,
      Math.min(CATCH_UP_SETTLE_MS, catchUpOwedSince + CATCH_UP_MAX_DEFER_MS - now),
    );
    catchUpTimer = setTimeout(() => {
      catchUpTimer = null;
      if (!stillCurrent(sock, caseId)) return;
      catchUpOwedSince = 0;
      catchUp(sock, caseId);
    }, wait);
  }

  function scheduleReconnect() {
    clearTimers();
    const gen = sockGen;
    const caseId = liveCaseId;
    const delay = reconnectDelay;
    reconnectDelay = Math.min(delay * 2, RECONNECT_MAX_MS);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (gen === sockGen && stillWanted(caseId)) openSocket(true);
    }, delay);
  }

  // The message a frame carries, or null when it is not one. The hub accepts any value, so the shape
  // is checked here: a string `type`, and for `state` an object to render.
  function parseLiveMessage(data) {
    let msg;
    try {
      msg = JSON.parse(data);
    } catch {
      return null;
    }
    if (!msg || typeof msg !== "object" || Array.isArray(msg)) return null;
    if (typeof msg.type !== "string") return null;
    const s = msg.state;
    if (msg.type === "state" && (!s || typeof s !== "object" || Array.isArray(s))) return null;
    return msg;
  }

  function openSocket(isReconnect) {
    const caseId = liveCaseId;
    liveErrorsLogged.clear(); // #3226: once per distinct message per socket
    let sock;
    try {
      sock = new WebSocket(
        `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/ws?caseId=${encodeURIComponent(caseId)}`,
      );
    } catch (wsErr) {
      ws = null;
      if (isReconnect) return scheduleReconnect();
      setConnStatus(
        "live updates unavailable (WebSocket blocked — HTTPS/ws mismatch?)",
        true,
      );
      console.warn("WebSocket connection failed:", wsErr);
      liveCaseId = null;
      return;
    }
    ws = sock;
    // Notice numbers count per server process, so a new socket (maybe a restarted server) starts over.
    noticeSeen = noticeApplied = 0;
    stateStatusShowing = false;
    retireRefresh();
    connectTimer = setTimeout(() => {
      if (sock !== ws || sock.readyState !== WebSocket.CONNECTING) return;
      detach(sock);
      scheduleReconnect();
    }, CONNECT_TIMEOUT_MS);
    sock.onopen = () => {
      if (sock !== ws) return;
      clearTimeout(connectTimer);
      stableTimer = setTimeout(() => {
        reconnectDelay = RECONNECT_BASE_MS;
      }, STABLE_OPEN_MS);
      setConnStatus("connected (live)", !isReconnect);
      // Anything that happened while the socket was down was never delivered, so the pill may be
      // holding a state the case left behind. Re-derive rather than assume the gap was quiet.
      refreshAiState(caseId);
      if (isReconnect) scheduleCatchUp(sock, caseId);
    };
    sock.onclose = () => {
      if (sock !== ws || !stillWanted(caseId)) return;
      setConnStatus("disconnected — reconnecting…");
      scheduleReconnect();
    };
    let warnedBadFrame = false;
    sock.onmessage = (ev) => {
      if (sock !== ws || !liveOnMessage) return;
      // A frame that is not a live message is skipped before it can count as a state push (#1707).
      // One fixed warning per socket, never echoing the frame: a broken producer must not flood
      // DevTools, and the frame's content is not ours to log.
      const msg = parseLiveMessage(ev.data);
      if (!msg) {
        if (!warnedBadFrame) console.warn("live update skipped: a frame was not a live message");
        warnedBadFrame = true;
        return;
      }
      if (msg.type === "state_changed") return onStateNotice(sock, caseId, msg);
      if (msg.type === "state") statePushes++; // a legacy full frame: still rendered as before
      deliverLive(msg);
    };
  }

  function onVisibilityChange() {
    if (document.visibilityState !== "visible") {
      hiddenAt = Date.now();
      return;
    }
    const slept = hiddenAt && Date.now() - hiddenAt >= LONG_HIDE_MS;
    hiddenAt = 0;
    recheck(slept);
  }

  // Re-derive the pill, and reopen the socket if it is closed — or, after a sleep, even if it reads
  // OPEN. Shared by the tab-visible and the wake paths.
  function recheck(slept) {
    const caseId = liveCaseId;
    if (!caseId || !stillWanted(caseId)) return;
    refreshAiState(caseId);
    const state = ws ? ws.readyState : WebSocket.CLOSED;
    const alive =
      state === WebSocket.CONNECTING || (state === WebSocket.OPEN && !slept);
    if (alive) return;
    if (ws) detach(ws);
    clearTimers();
    reconnectDelay = RECONNECT_BASE_MS;
    openSocket(true);
  }

  function onWakeTick() {
    const now = Date.now();
    const slept = now - lastTick >= LONG_HIDE_MS;
    lastTick = now;
    if (slept) recheck(true);
  }

  /** Retire the case socket: no reconnect, no pending retry, no late event. */
  function closeCaseSocket() {
    sockGen++;
    liveCaseId = null;
    catchUpOwedSince = 0;
    liveOnMessage = null;
    clearTimers();
    clearInterval(wakeTimer);
    wakeTimer = null;
    if (ws) detach(ws);
    ws = null;
  }

  /** Open the live socket for `caseId`; every push is parsed and handed to `onMessage`. */
  function openCaseSocket(caseId, onMessage) {
    closeCaseSocket();
    liveCaseId = caseId;
    liveOnMessage = onMessage;
    reconnectDelay = RECONNECT_BASE_MS;
    if (!visibilityBound) {
      visibilityBound = true;
      document.addEventListener("visibilitychange", onVisibilityChange);
    }
    lastTick = Date.now();
    wakeTimer = setInterval(onWakeTick, WAKE_TICK_MS);
    openSocket(false);
  }

  window.openCaseSocket = openCaseSocket;
  window.closeCaseSocket = closeCaseSocket;
})();
