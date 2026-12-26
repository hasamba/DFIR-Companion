// A search or a filter of the raw record can leave the BEGIN row of a key out while its body rows are
// sent (#4277). This reads the raw rows of the minute before those body rows, for the masker ONLY: they
// enter no prompt, count, citation or log. The caller owns the store and passes the read in.

import { toAnonPolicy, type AnonControlStore } from "./anonControl.js";
import { KEY_WINDOW_MS, keyShapedLines, rowsWithoutKeyStart, spanOf, type Span } from "./keyRows.js";
import type { ForensicEvent } from "./stateTypes.js";
import type { SuperQuery } from "./superTimeline.js";

/** At most this many time windows are read for one send, and this many rows for each. */
const MAX_WINDOWS = 20;
const MAX_ROWS = 5_000;
/** A window after every dated row: the store then returns the undated rows alone. */
const UNDATED_ONLY = "9999-12-31T23:59:59.999Z";

export type ReadRawRows = (
  q: Pick<SuperQuery, "from" | "to" | "offset" | "limit">,
) => Promise<{ events: ForensicEvent[]; total: number }>;

/** `rows` are for the masker to read; `lines` are hidden outright, as their rows could not be read. */
export interface KeyRowContext {
  readonly rows: ForensicEvent[];
  readonly lines: string[];
}

interface Window extends Span {
  readonly sent: ForensicEvent[];
}

/** The minute before each row, overlapping ones joined. Undated rows share one window of their own. */
function windowsBefore(rows: readonly ForensicEvent[]): Window[] {
  const dated = rows
    .map((e) => ({ from: spanOf(e).from - KEY_WINDOW_MS, to: spanOf(e).to, sent: [e] }))
    .filter((w) => Number.isFinite(w.from))
    .sort((a, b) => a.from - b.from);
  const joined: Window[] = [];
  for (const w of dated) {
    const last = joined.at(-1);
    if (!last || w.from > last.to) joined.push(w);
    else
      joined[joined.length - 1] = {
        from: last.from,
        to: Math.max(last.to, w.to),
        sent: [...last.sent, ...w.sent],
      };
  }
  const undated = rows.filter((e) => !Number.isFinite(spanOf(e).from));
  return undated.length ? [{ from: NaN, to: NaN, sent: undated }, ...joined] : joined;
}

/** null when the window could not be read whole. */
async function readWindow(read: ReadRawRows, w: Window): Promise<ForensicEvent[] | null> {
  const undated = !Number.isFinite(w.from);
  const range = undated
    ? { from: UNDATED_ONLY }
    : { from: new Date(w.from).toISOString(), to: new Date(w.to).toISOString() };
  try {
    const { events, total } = await read({ ...range, offset: 0, limit: MAX_ROWS });
    // The store returns the dated rows first, so a page that ends on an undated row holds them all.
    const cut =
      total > events.length && (undated || Number.isFinite(Date.parse(events.at(-1)?.timestamp ?? "")));
    return cut ? null : events;
  } catch {
    return null; // not swallowed: the caller hides the lines of these rows
  }
}

/** Whether this case's sends hide key lines. A control that cannot be read hides them. */
export async function keyRowsHidden(anonStore: AnonControlStore, caseId: string): Promise<boolean> {
  return anonStore.load(caseId).then(
    (control) => toAnonPolicy(control).enabled && toAnonPolicy(control).redactSecrets,
    () => true,
  );
}

/**
 * `sent` are the raw rows about to be sent and `known` those the masker already reads. With masking or
 * secret redaction off, or no key-shaped row without its BEGIN row, nothing is read.
 */
export async function keyRowContext(
  anonStore: AnonControlStore | undefined,
  caseId: string,
  sent: readonly ForensicEvent[],
  known: readonly ForensicEvent[],
  read: ReadRawRows,
): Promise<KeyRowContext> {
  const none = { rows: [], lines: [] };
  if (!anonStore) return none; // no store: the gate does not anonymize either
  const open = (await keyRowsHidden(anonStore, caseId)) ? rowsWithoutKeyStart(sent, known) : [];
  const rows: ForensicEvent[] = [];
  const lines: string[] = [];
  for (const [i, w] of windowsBefore(open).entries()) {
    const found = i < MAX_WINDOWS ? await readWindow(read, w) : null;
    if (found) for (const e of found) rows.push(e);
    else lines.push(...keyShapedLines(w.sent));
  }
  return { rows, lines };
}
