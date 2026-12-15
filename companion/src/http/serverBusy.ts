// The "server busy, retry shortly" answer (#1915): 503 + Retry-After + the SERVER_BUSY_HEADER marker,
// which the dashboard's fetch wrapper (public/js/dashboard-busy-retry.js) retries on its own. Here, in
// the http layer, so a route can answer busy as the heavy-read gate (composition/heavyReadGate.ts)
// does: #3660's IOC-provenance read when the case kept changing under its pages.
import type { Response } from "express";

/** Marks a 503 as "busy, retry" (not a broken feature), so the dashboard knows to retry it. */
export const SERVER_BUSY_HEADER = "X-DFIR-Server-Busy";
export const SERVER_BUSY_ERROR = "server busy — retry shortly";
/** What a refused client is told to wait, in seconds. */
export const SERVER_BUSY_RETRY_AFTER_SECONDS = 2;

export function answerServerBusy(res: Response, seconds = SERVER_BUSY_RETRY_AFTER_SECONDS): void {
  res.setHeader("Retry-After", String(seconds));
  res.setHeader(SERVER_BUSY_HEADER, "1");
  res.status(503).json({ error: SERVER_BUSY_ERROR, retryAfterMs: seconds * 1000 });
}
