import type { Server } from "node:http";
import type { Server as HttpsServer } from "node:https";
import { WebSocketServer } from "ws";
import type { CaseStore } from "../storage/caseStore.js";
import { parseCookieHeader, unlockCookieName, verifyUnlockToken } from "../analysis/casePassword.js";
import { isRequestAllowed, type GuardConfig } from "../http/originGuard.js";
import { jobsChangedMessage, type LiveHub, type SocketLike } from "./hub.js";
import type { TeamAuth } from "../auth/teamAuth.js";
import type { OperationalMetricsStore } from "../analysis/operationalMetrics.js";

/**
 * Authorization for a `/ws` upgrade (issue #212).
 *
 * The live hub broadcasts the COMPLETE investigation state to every socket subscribed to a case, and
 * the upgrade handler used to take `?caseId=` on faith: no origin check, no case-existence check,
 * and — because Express middleware does not run during a WebSocket upgrade — no case-password check
 * either. Anyone who knew a locked case's id received its full contents on the next broadcast.
 *
 * Two things make this different from an HTTP route, and both argue for checking here rather than
 * relying on anything upstream:
 *   - A WebSocket handshake is not subject to the same-origin policy. Any page can open a socket to
 *     any origin, so the browser headers must be validated explicitly — via the same two-gate
 *     {@link isRequestAllowed} the HTTP middleware uses, `Host` included. An upgrade is the richest
 *     prize a rebound page can win here: one socket, then every future broadcast of the case.
 *   - The case-password middleware is mounted on `/cases/:id` and never sees `/ws`.
 */

export type WsUpgradeDecision = { ok: true; caseId: string } | { ok: false; reason: string };

export interface WsUpgradeRequest {
  url: string | undefined;
  headers: { host?: string; origin?: string; cookie?: string };
}

export interface WsUpgradeDeps extends GuardConfig {
  store: CaseStore;
  secret: Buffer;
  teamAuth?: TeamAuth;
  operationalMetrics?: OperationalMetricsStore;
  /**
   * The case's current job list, sent as a `job_changed` push right after subscribe (#1453). A
   * dashboard that connects — or reconnects — during an import draws the jobs chip from it at
   * once, instead of waiting on an HTTP read it may not get a lane for. Absent in the minimal
   * wirings and tests; a reader that throws sends nothing.
   */
  jobsFor?: (caseId: string) => Promise<readonly unknown[]> | readonly unknown[];
}

// Mirrors the id shape CaseStore is willing to create, so a traversal-flavoured id is refused
// before it is used to look anything up.
const SAFE_CASE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** Decide whether this upgrade may subscribe, and to which case. Never throws. */
export async function authorizeWsUpgrade(
  req: WsUpgradeRequest,
  deps: WsUpgradeDeps,
): Promise<WsUpgradeDecision> {
  const { headers } = req;

  const decision = isRequestAllowed({ origin: headers.origin, host: headers.host }, deps);
  if (!decision.ok) return { ok: false, reason: decision.reason };

  let caseId: string;
  try {
    caseId = new URL(req.url ?? "", "http://localhost").searchParams.get("caseId")?.trim() ?? "";
  } catch {
    return { ok: false, reason: "malformed upgrade url" };
  }
  if (!caseId) return { ok: false, reason: "caseId is required" };
  if (!SAFE_CASE_ID.test(caseId)) return { ok: false, reason: `invalid caseId "${caseId}"` };
  if (deps.teamAuth && !deps.teamAuth.authorizeWebSocket(headers.cookie, caseId)) {
    return { ok: false, reason: "authentication or case access denied" };
  }

  let meta;
  try {
    meta = await deps.store.getCaseMeta(caseId);
  } catch {
    // Fail CLOSED, exactly as the HTTP case-lock gate does: an unexpected read failure must not
    // default to handing out state.
    return { ok: false, reason: `case "${caseId}" could not be read` };
  }
  if (!meta) return { ok: false, reason: `case "${caseId}" not found` };
  if (!meta.password) return { ok: true, caseId };

  const token = parseCookieHeader(headers.cookie)[unlockCookieName(caseId)];
  if (token && verifyUnlockToken(token, caseId, meta.password.salt, deps.secret)) {
    return { ok: true, caseId };
  }
  return { ok: false, reason: `case "${caseId}" is locked` };
}

/**
 * Mount the live-state WebSocket on `server`, admitting only upgrades that pass
 * {@link authorizeWsUpgrade}.
 *
 * Authorization runs during the UPGRADE, not after `connection` — `noServer: true` plus an explicit
 * `handleUpgrade` is what makes that possible. Deciding after the handshake would be wrong twice
 * over: a rejected client would still have completed a connection, and an accepted one would be
 * subscribed only after an async case lookup, leaving a window in which it silently misses the
 * broadcasts it just connected for. Here the handshake completes only for a socket that is already
 * authorized, and the subscribe happens before the socket is handed out.
 */
// The subscribe-time jobs snapshot (#1453). Contained like a broadcast: the socket may already be
// gone by the time the reader answers, and a failed read means nothing to send, not a dead socket.
function sendJobsSnapshot(sock: SocketLike, caseId: string, jobsFor: WsUpgradeDeps["jobsFor"]): void {
  if (!jobsFor) return;
  void Promise.resolve()
    .then(() => jobsFor(caseId))
    .then((jobs) => {
      if (sock.readyState !== sock.OPEN) return;
      sock.send(JSON.stringify(jobsChangedMessage(jobs, new Date().toISOString())));
    })
    .catch(() => {
      /* the next job_changed broadcast carries the list */
    });
}

// The `caseId` an upgrade asks for, read the way authorizeWsUpgrade reads it. Only keys the epoch
// snapshot: a malformed or missing id is refused by the authorization itself.
function requestedCaseId(url: string | undefined): string {
  try {
    return new URL(url ?? "", "http://localhost").searchParams.get("caseId")?.trim() ?? "";
  } catch {
    return "";
  }
}

export function attachLiveSocket(
  server: Server | HttpsServer,
  hub: LiveHub,
  deps: WsUpgradeDeps,
): WebSocketServer {
  const wss = new WebSocketServer({ noServer: true });
  let lastDisconnectAt = 0;

  // Ping/reaper: every 30s, mark each socket dead (isAlive=false), ping it, and let the pong
  // handler flip it back alive. On the NEXT sweep, anything still dead is terminated and dropped
  // from the hub. Without this a client that vanishes without a close frame (laptop sleep, NAT
  // timeout, Wi-Fi loss — common for a localhost dashboard left open) lingers in `hub.subs`
  // forever (memory leak) and the next broadcast's `send()` to the half-open socket throws an
  // unhandled 'error' on the WebSocket (no error listener was attached) → process crash.
  const REAPER_INTERVAL_MS = 30_000;
  // #2449: each tick also re-runs every team-mode socket's upgrade check. This is the backstop for
  // what sends no signal — a session that simply expires, a case-access sweep — and for any future
  // auth writer that forgets to call notifyAccessChanged.
  const reaper = setInterval(() => {
    hub.revalidate();
    const reaped = hub.sweepReaper();
    for (let count = 0; count < reaped; count++)
      void deps.operationalMetrics?.record({ type: "websocket", event: "reap", durationMs: 0 });
  }, REAPER_INTERVAL_MS);
  // Don't keep the process alive just for the reaper (tests rely on the event loop emptying).
  if (typeof reaper.unref === "function") reaper.unref();
  // Stop sweeping once this server is closed, so a test (or a /settings/reload) that attaches a
  // second WebSocketServer doesn't leave the first one's timer pinging a hub nobody serves.
  // #2449: an access-ending auth action (sign-out, disable, demotion, removed case role) re-checks
  // every open socket at once instead of waiting for the next tick.
  const stopWatchingAccess = deps.teamAuth?.onAccessChanged(() => {
    hub.revalidate();
  });
  wss.on("close", () => {
    clearInterval(reaper);
    stopWatchingAccess?.();
  });

  server.on("upgrade", (req, socket, head) => {
    // Only claim our own path; anything else is left for another handler to answer (or to time out).
    const path = new URL(req.url ?? "", "http://localhost").pathname;
    if (path !== "/ws") return;

    // #2441: captured BEFORE authorizing. A drop (password change) that lands while the case
    // metadata is being read would otherwise be missed by a socket subscribed on the old salt.
    const epochAtStart = hub.authEpoch(requestedCaseId(req.url));
    void authorizeWsUpgrade({ url: req.url, headers: req.headers }, deps)
      .then((authorized) => {
        const decision: WsUpgradeDecision =
          authorized.ok && hub.authEpoch(authorized.caseId) !== epochAtStart
            ? { ok: false, reason: "case access changed while the socket was being authorized" }
            : authorized;
        if (!decision.ok) {
          void deps.operationalMetrics?.record({ type: "websocket", event: "reject", durationMs: 0 });
          // Refuse before the handshake: the client gets an HTTP error and never has a socket.
          socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
          socket.destroy();
          return;
        }
        const { caseId } = decision;
        wss.handleUpgrade(req, socket, head, (ws) => {
          // The same check at subscribe time, in case the handshake yielded in between.
          if (hub.authEpoch(caseId) !== epochAtStart) {
            ws.terminate();
            return;
          }
          const connectedAt = Date.now();
          void deps.operationalMetrics?.record({ type: "websocket", event: "connect", durationMs: 0 });
          if (connectedAt - lastDisconnectAt <= REAPER_INTERVAL_MS)
            void deps.operationalMetrics?.record({ type: "websocket", event: "reconnect", durationMs: 0 });
          const sock = ws as unknown as SocketLike;
          // Track liveness for the ping/reaper: pong flips isAlive back to true.
          sock.isAlive = true;
          // ws attaches no default 'error' handler; an unhandled 'error' event (a send to a
          // half-open peer, a protocol/RST error) would throw "Unhandled 'error' event" and
          // kill the process. Contain it: log + drop from the hub so we stop broadcasting to it.
          ws.on("error", () => {
            void deps.operationalMetrics?.record({
              type: "websocket",
              event: "error",
              durationMs: Date.now() - connectedAt,
            });
            try {
              ws.terminate();
            } catch {
              /* already gone */
            }
            hub.unsubscribe(caseId, sock);
          });
          // pong handler: mark alive so the next reaper sweep doesn't terminate us.
          ws.on("pong", () => {
            sock.isAlive = true;
          });
          // #2449: in team mode, hand the hub the upgrade's own access check so it can close this
          // socket once the session or case role behind it is gone. The cookie header it keeps is
          // the one ws's request object already holds for the socket's life — no new exposure.
          // Single-user mode passes no guard, so a re-check never closes its sockets.
          const teamAuth = deps.teamAuth;
          const cookie = req.headers.cookie;
          const subscribed = hub.subscribe(
            caseId,
            sock,
            teamAuth ? () => teamAuth.authorizeWebSocket(cookie, caseId) : undefined,
            // #3193: the same check for ANY case id, so a cross-case ingest ping naming a case
            // reaches this socket only when its user holds a role on that case.
            teamAuth ? (otherCaseId) => teamAuth.authorizeWebSocket(cookie, otherCaseId) : undefined,
          );
          // Revoked between the upgrade check and now: the hub already closed it (#2449).
          if (!subscribed) return;
          sendJobsSnapshot(sock, caseId, deps.jobsFor);
          ws.on("close", () => {
            hub.unsubscribe(caseId, sock);
            lastDisconnectAt = Date.now();
            void deps.operationalMetrics?.record({
              type: "websocket",
              event: "disconnect",
              durationMs: Date.now() - connectedAt,
            });
          });
          wss.emit("connection", ws, req);
        });
      })
      .catch(() => {
        void deps.operationalMetrics?.record({ type: "websocket", event: "error", durationMs: 0 });
        socket.destroy();
      });
  });

  return wss;
}
