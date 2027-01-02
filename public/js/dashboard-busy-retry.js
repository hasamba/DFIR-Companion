// "Server busy" retry for the dashboard's reads (#1915).
//
// Under a burst of heavy whole-case reads the server admits a few at a time and answers the overflow
// with 503 + Retry-After + an X-DFIR-Server-Busy marker (companion/src/composition/heavyReadGate.ts).
// That is not a broken feature, so a panel must not show it as one: this wraps window.fetch once,
// at load, and retries a busy GET/HEAD after the server's Retry-After (longer each time, with
// jitter), a few times, while a small note says "Server busy — retrying…". If the server stays busy, the note says so and offers a
// reload, and the caller gets the 503 to handle as it already does. One dashboard on its own never
// reaches the cap, so in normal use this does nothing at all.
//
// Only a 503 carrying the marker is retried: any other 503 (a feature that is not configured, a
// provider that is down) is a real answer, and retrying it would only delay the error. A caller
// that passes `busyRetry: false` gets the first answer as is (browsers ignore the unknown option).
(function () {
  const BUSY_HEADER = "X-DFIR-Server-Busy";
  const MAX_RETRIES = 4;
  const DEFAULT_WAIT_S = 2;
  const MAX_WAIT_S = 30;
  const JITTER = 0.5;
  const NOTE_ID = "serverBusyNote";
  const baseFetch = window.fetch;
  let retrying = 0;
  let gaveUp = false;

  function isServerBusy(response) {
    return !!response && response.status === 503 && response.headers.get(BUSY_HEADER) === "1";
  }

  // Doubles per attempt and adds 0-50% at random (#2123): with a fixed wait every refused dashboard
  // came back in the same wave and refilled the queue. Jitter only adds, because Retry-After is the
  // least the server asked for; MAX_WAIT_S stays the ceiling, jitter included.
  function retryAfterMs(response, attempt) {
    const seconds = Number(response.headers.get("Retry-After"));
    const floor = Number.isFinite(seconds) && seconds > 0 ? Math.min(seconds, MAX_WAIT_S) : DEFAULT_WAIT_S;
    const grown = floor * 2 ** attempt * (1 + Math.random() * JITTER);
    return Math.round(Math.min(grown, MAX_WAIT_S) * 1000);
  }

  function abortReason(signal) {
    if (signal.reason) return signal.reason;
    const err = new Error("The request was aborted.");
    err.name = "AbortError";
    return err;
  }

  function wait(ms, signal) {
    return new Promise((resolve, reject) => {
      if (signal && signal.aborted) return reject(abortReason(signal));
      const timer = setTimeout(resolve, ms);
      if (signal)
        signal.addEventListener(
          "abort",
          () => {
            clearTimeout(timer);
            reject(abortReason(signal));
          },
          { once: true },
        );
    });
  }

  function note() {
    let el = document.getElementById(NOTE_ID);
    if (el) return el;
    el = document.createElement("div");
    el.id = NOTE_ID;
    el.className = "toast warn show";
    el.setAttribute("role", "status");
    el.setAttribute("aria-live", "polite");
    el.hidden = true;
    document.body.appendChild(el);
    return el;
  }

  function showNote(text, offerReload) {
    if (!document.body) return;
    const el = note();
    if (gaveUp && !offerReload) return; // a retry elsewhere must not replace the reload offer
    el.textContent = text;
    if (offerReload) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = "Reload";
      button.addEventListener("click", () => location.reload());
      el.appendChild(document.createTextNode(" "));
      el.appendChild(button);
    }
    el.hidden = false;
  }

  function hideNote() {
    const el = document.getElementById(NOTE_ID);
    if (el) el.hidden = true;
  }

  function methodOf(input, init) {
    const method = (init && init.method) || (input && typeof input === "object" && input.method) || "GET";
    return String(method).toUpperCase();
  }

  // Throws the busy 503 away before the sleep (#3623): its connection must be free, not just its lane.
  // Never fails: a body that is already gone or will not cancel is no reason to stop retrying.
  async function discard(response) {
    try {
      if (response.body) await response.body.cancel();
    } catch {
      /* nothing left to dispose of */
    }
  }

  function throwIfAborted(signal) {
    if (signal && signal.aborted) throw abortReason(signal);
  }

  // `lanes` (#3623) is set when a background lane wraps this read (js/case-load-progress.js): the
  // lane is handed back while the read sleeps and taken again for each attempt. `lanes.signal`, when
  // there is one, also ends the sleep and the wait for a lane (it covers the case being retired).
  async function runWithBusyRetry(input, init, lanes) {
    let response = await baseFetch(input, init);
    if (!isServerBusy(response)) return response;
    // An analyst-started export says "busy" on its own status line (#3646): no retry, no note.
    if (init && init.busyRetry === false) return response;
    const method = methodOf(input, init);
    if (method !== "GET" && method !== "HEAD") return response;
    const signal = (lanes && lanes.signal) || (init && init.signal);
    retrying++;
    let cancelled = true;
    try {
      for (let attempt = 0; attempt < MAX_RETRIES && isServerBusy(response); attempt++) {
        showNote("Server busy — retrying…", false);
        const ms = retryAfterMs(response, attempt);
        if (lanes) {
          await discard(response);
          lanes.release();
        }
        await wait(ms, signal);
        if (lanes && !(await lanes.reacquire())) throw abortReason(signal || {});
        throwIfAborted(signal);
        response = await baseFetch(input, init);
      }
      cancelled = false;
    } finally {
      retrying--;
      // A retry that ended in an abort (or a failed fetch) must not leave "retrying…" up (#3623).
      if (cancelled && retrying === 0 && !gaveUp) hideNote();
    }
    if (isServerBusy(response)) {
      gaveUp = true; // stays up until the reload: a panel on screen is missing its data
      showNote("Server busy — some panels could not load.", true);
    } else if (retrying === 0 && !gaveUp) {
      hideNote();
    }
    return response;
  }

  // A web page where data was asked for (a proxy's error or sign-in page) becomes a failed answer
  // with a sentence, which every caller's failure path already shows. The report, the slides and
  // downloads are pages on purpose and pass as they are.
  const PAGES = /(\/report\/[^/]+|\/present(\/export)?|\.html)$/;
  function asData(input, response) {
    const header = (name) => response?.headers?.get?.(name) || "";
    if (!header("content-type").startsWith("text/html") || header("content-disposition")) return response;
    if (PAGES.test(String(input?.url ?? input).split(/[?#]/)[0])) return response;
    void discard(response);
    const error = `The server sent a web page instead of data (HTTP ${response.status}). A proxy or sign-in page may be in the way; reload the page.`;
    return new Response(JSON.stringify({ error }), {
      status: response.ok ? 502 : response.status,
      headers: { "content-type": "application/json" },
    });
  }

  const dataFetch = (input, init, lanes) => runWithBusyRetry(input, init, lanes).then((r) => asData(input, r));
  function fetchWithBusyRetry(input, init) {
    return dataFetch(input, init, null);
  }
  // The lane wrapper's way in (#3623): `lanes` = { release(), reacquire() -> Promise<boolean>, signal }.
  fetchWithBusyRetry.withLaneHooks = dataFetch;

  // Wraps the page's fetch (already team-auth wrapped in dashboard.html's head); never adds one.
  if (typeof baseFetch === "function") window.fetch = fetchWithBusyRetry;
  window.dfirServerBusy = isServerBusy;
})();
