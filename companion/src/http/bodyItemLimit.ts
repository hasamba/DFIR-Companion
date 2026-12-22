import type { NextFunction, Request, Response } from "express";

/**
 * The most list items plus object fields one request body may hold, at every depth together.
 *
 * DFIR_MAX_BODY_MB limits bytes, and that is not enough. The validation library keeps one error
 * object per bad item, so a few MB of `[0,0,0,…]` costs hundreds of MB of memory (GHSA-mrhx-c7xc-m3w5).
 * A `.max()` on the schema does not help: it reports the excess and still checks every item. So the
 * count has to happen before any route validates the body.
 *
 * Far above real use: the dashboard's bulk actions send the ticked rows of the rendered pages.
 */
export const MAX_BODY_ITEMS = 250_000;

/**
 * Evidence routes, which legitimately carry millions of records: POST /cases/:id/push and the
 * /cases/:id/import… family. They hand the body to an importer as text and never validate it as one
 * list. Matched the way Express routes: case-insensitive, trailing slash optional.
 */
const EVIDENCE_PATH = /^\/cases\/[^/]+\/(push|import|import-[a-z0-9-]+)\/?$/i;

/** True when `body` holds more than `limit` items and fields. Stops counting as soon as it does. */
export function exceedsItemLimit(body: unknown, limit: number): boolean {
  let count = 0;
  // An explicit stack: a deeply nested body must not exhaust the call stack.
  const pending: unknown[] = [body];
  while (pending.length > 0) {
    const value = pending.pop();
    if (typeof value !== "object" || value === null) continue;
    const children: unknown[] = Array.isArray(value) ? value : Object.values(value);
    count += children.length;
    if (count > limit) return true;
    for (const child of children) {
      if (typeof child === "object" && child !== null) pending.push(child);
    }
  }
  return false;
}

/** Answers 413 for a request body with too many items. Mounted right after the body parsers. */
export function bodyItemLimit(req: Request, res: Response, next: NextFunction): void {
  const isEvidence = req.method === "POST" && EVIDENCE_PATH.test(req.path);
  if (isEvidence || !exceedsItemLimit(req.body as unknown, MAX_BODY_ITEMS)) return next();
  res.status(413).json({
    error: `request holds more than ${MAX_BODY_ITEMS.toLocaleString("en-US")} items — send it in smaller parts, or use an import route for evidence`,
  });
}
