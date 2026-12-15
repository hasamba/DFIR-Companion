// One background lane, held by one panel request across a server-busy retry (#3623).
//
// js/dashboard-busy-retry.js puts `withLaneHooks` on the fetch it wraps. runPanelLoaders
// (js/case-load-progress.js) calls that instead of the plain fetch, handing it these hooks: the
// retry calls `release` once the busy 503's body is disposed of, sleeps outside the pool, and calls
// `reacquire` before its next attempt. A busy server used to let four sleeping retries hold every
// background lane, so the other panels stopped loading until the retries ended.
//
// One holder per request: its lane is freed exactly once however many attempts it makes, and never
// while it holds none (asleep, or a waiter its abort released).

// One signal that aborts when either of two does, for a busy retry's sleep and its wait for the next
// lane: the run's (the case was retired) and the request's own (its caller cancelled). `done()` drops
// the listeners, because the panel reloader's run signal lives for the whole session.
function eitherSignal(a, b) {
  const none = { signal: a || b || null, done() {} };
  if (!a || !b || a === b || typeof AbortController !== "function") return none;
  if (typeof a.addEventListener !== "function" || typeof b.addEventListener !== "function") return none;
  const both = new AbortController();
  const fire = (src) => () => both.abort(src.reason);
  const onA = fire(a);
  const onB = fire(b);
  const done = () => {
    a.removeEventListener("abort", onA);
    b.removeEventListener("abort", onB);
  };
  if (a.aborted || b.aborted) both.abort(a.aborted ? a.reason : b.reason);
  else {
    a.addEventListener("abort", onA, { once: true });
    b.addEventListener("abort", onB, { once: true });
  }
  return { signal: both.signal, done };
}

/**
 * `lanes` is the run's pool (createLanePool), `runSignal` the run's abort signal (or null) and
 * `ownSignal` the request's. Starts out HOLDING the lane the request was granted. `settle(keep)` ends
 * it: on a failure it frees a held lane; on an answer (`keep`) it reports whether a lane is held, for
 * the caller to keep until the body has been read.
 */
function createLaneHolder(lanes, runSignal, ownSignal) {
  let holding = true;
  const either = eitherSignal(runSignal, ownSignal);
  const hooks = {
    signal: either.signal,
    release() {
      if (!holding) return;
      holding = false;
      lanes.free();
    },
    async reacquire() {
      const queued = lanes.take(either.signal);
      const granted = queued === null ? true : await queued;
      if (!granted) return false; // a waiter its abort released holds nothing
      if (either.signal && either.signal.aborted) {
        lanes.free(); // granted just as it was cancelled: give that one lane straight back
        return false;
      }
      holding = true;
      return true;
    },
  };
  const settle = (keep = false) => {
    either.done();
    const held = holding;
    holding = false;
    if (held && !keep) lanes.free();
    return held;
  };
  return { hooks, settle };
}

/**
 * Put one panel request on the wire under the lane it was granted, and keep that lane until the
 * answer's body is read (`keepUntilRead(res)` frees it) or the request fails. A fetch carrying
 * `withLaneHooks` (the busy retry) gets the hooks; any other fetch is called as is.
 */
export function sendHoldingLane({ lanes, runSignal, fetch, self, args }, keepUntilRead) {
  const lane = createLaneHolder(lanes, runSignal, args[1] && args[1].signal);
  const viaHooks = typeof fetch.withLaneHooks === "function";
  let out;
  try {
    out = viaHooks ? fetch.withLaneHooks.call(self, args[0], args[1], lane.hooks) : fetch.apply(self, args);
  } catch (err) {
    lane.settle();
    throw err;
  }
  if (!out || typeof out.then !== "function") {
    lane.settle();
    return out;
  }
  return out.then(
    (res) => (lane.settle(true) ? keepUntilRead(res) : res),
    (err) => {
      lane.settle();
      throw err;
    },
  );
}
