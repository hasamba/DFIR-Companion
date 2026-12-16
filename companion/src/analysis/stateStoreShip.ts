import type { ForensicEvent, InvestigationState } from "./stateTypes.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";
import { compactEventProvenance } from "./canonicalProvenanceCompact.js";
import { createSliceClock, yieldToEventLoop } from "./yieldToEventLoop.js";

// What save() writes for a forensic row, so a targeted write stores exactly what a full save would.
export const storedForm = (e: ForensicEvent): ForensicEvent =>
  compactEventProvenance(upgradeForensicEvent(e));

/**
 * A full save's forensic timeline as the sqlite worker receives it from the importer merge (#3676),
 * read by caseSqliteWorkerSaveState.ts.
 *
 * Cloning every row object to the worker was most of a large case's save: about 3 s of a 4 s save
 * at 50,000 events, and the full-state importer merge saves the whole case once per file. Text
 * clones as a flat copy, so each row goes as its id and its JSON payload instead.
 *
 * A row whose JSON reading could differ from the object — an undefined field, NaN, -0, a Date, a
 * class instance, a sparse array — also goes as itself, in `objects`, so the worker builds its
 * value and term index from exactly the object it always did. Every other row parses back to the
 * same plain object structured clone would have delivered.
 */
export interface ShippedForensicRows {
  /** Each row's entity id as the worker's entityIdOf reads it (a non-empty string, else null). */
  ids: (string | null)[];
  /** Each row's JSON text: JSON.stringify of the stored form. */
  payloads: string[];
  /** The positions of the rows also sent as objects, and those objects. */
  objectAt: number[];
  objects: ForensicEvent[];
}

/**
 * What StateStore.saveFullForMerge returns: the merge generation, and each row's payload text. The
 * payloads are the caller's to consume: the merge's index pass empties each entry as it reads it.
 */
export interface SavedFull {
  generation: number;
  payloads?: string[];
}

/** A full save's saveState body: the state, the timeline shipped as text or not, and its row count. */
export interface FullSave {
  state: InvestigationState;
  forensicRows?: ShippedForensicRows;
  count: number;
}

/** The object form every save() sends, built in one synchronous pass as it always was. */
export function objectSave(state: InvestigationState): FullSave {
  // #1874: a verbose (pre-1.1.0) envelope is written back compact — lossless, and only once.
  const forensicTimeline = state.forensicTimeline.length ? state.forensicTimeline.map(storedForm) : null;
  const sent = forensicTimeline ? { ...state, forensicTimeline } : state;
  return { state: sent, count: sent.forensicTimeline.length };
}

/**
 * The importer merge's form (#3676): the timeline shipped as text, built in slices that yield to the
 * event loop (#2716), so a large case does not hold the server for the whole pass. It runs inside
 * the merge's state lock, as the merge's load and chain already do between their own slices.
 */
export async function shippedSave(state: InvestigationState): Promise<FullSave> {
  const forensicRows: ShippedForensicRows = { ids: [], payloads: [], objectAt: [], objects: [] };
  const clock = createSliceClock();
  const rows = state.forensicTimeline;
  for (let i = 0; i < rows.length; i++) {
    shipRow(forensicRows, i, storedForm(rows[i]));
    if (clock.due()) await yieldToEventLoop();
  }
  return { state: { ...state, forensicTimeline: [] }, forensicRows, count: rows.length };
}

/** Ship `rows`, already in their stored form, in one pass. */
export function shipForensicRows(rows: readonly ForensicEvent[]): ShippedForensicRows {
  const shipped: ShippedForensicRows = { ids: [], payloads: [], objectAt: [], objects: [] };
  rows.forEach((row, i) => shipRow(shipped, i, row));
  return shipped;
}

function shipRow(shipped: ShippedForensicRows, i: number, row: ForensicEvent): void {
  let payload: string | undefined;
  try {
    payload = JSON.stringify(row);
  } catch {
    payload = undefined; // a cycle or a BigInt: the worker fails it exactly as it always did
  }
  const id = (row as { id?: unknown } | null | undefined)?.id;
  shipped.ids.push(typeof id === "string" && id.length ? id : null);
  shipped.payloads.push(payload ?? "");
  if (payload === undefined || !jsonExact(row)) {
    shipped.objectAt.push(i);
    shipped.objects.push(row);
  }
}

/**
 * True when JSON.parse(JSON.stringify(value)) gives back a value equal to a structured clone of it:
 * plain objects and dense arrays of strings, finite numbers (not -0), booleans and null.
 */
export function jsonExact(value: unknown): boolean {
  switch (typeof value) {
    case "string":
    case "boolean":
      return true;
    case "number":
      return Number.isFinite(value) && !Object.is(value, -0);
    case "object":
      return value === null || (Array.isArray(value) ? arrayExact(value) : objectExact(value));
    default:
      return false;
  }
}

function arrayExact(list: unknown[]): boolean {
  if (Object.getPrototypeOf(list) !== Array.prototype) return false;
  if (Object.keys(list).length !== list.length) return false; // a hole, or a named property
  for (const item of list) if (!jsonExact(item)) return false;
  return true;
}

function objectExact(record: object): boolean {
  const proto: unknown = Object.getPrototypeOf(record);
  if (proto !== Object.prototype && proto !== null) return false; // Date, Map, Buffer, a class
  for (const key of Object.keys(record)) {
    if (key === "__proto__" || key === "toJSON") return false;
    if (!jsonExact((record as Record<string, unknown>)[key])) return false;
  }
  return true;
}
