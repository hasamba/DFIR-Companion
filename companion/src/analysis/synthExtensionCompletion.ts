import { SEVERITY_RANK, type ForensicEvent } from "./stateTypes.js";
import { byEventTime } from "./forensicSort.js";
import { AZURE_VM_EXTENSION_WRITE_RE, COMPLETION_WINDOW_MS } from "./azureVmExtension.js";
import type { SelectionClass } from "./ai/synthSelectClass.js";

/**
 * Send an extension write's START row, not its completion row (#4009).
 *
 * The Activity Log writes one VM extension write twice: a start record with the caller's address,
 * and a completion record later with none. They aggregate apart (the address is in the key), so the
 * selection could seat the completion (inside the busiest period) and not the start: the model read a
 * row with no address and never named the push. A completion that wins a seat hands it to its start,
 * which then states the completion's time and outcome.
 *
 * Prompt-only and derived on read: the case, its timeline and every event id are untouched.
 *
 * CONSERVATIVE, like synthExportCopies.ts: the canonical envelope carries no correlation id, so a
 * pair needs the same operation, full resource id and caller, an address on the start only, the
 * start address the completion names (#4014) when it names one, times that fit (isStartOf), one
 * candidate on each side, and a start graded at least as high. A FAILED completion is never paired:
 * nothing here proves the start row is its own call, and it must stay on its own row.
 */

const lower = (s: string | undefined): string => (s ?? "").trim().toLowerCase();
const sevRank = (e: ForensicEvent): number => (SEVERITY_RANK as Record<string, number>)[e.severity] ?? 9;

/** Operation, target and caller of a dated Azure Activity extension write, else null. */
function writeKey(e: ForensicEvent): string | null {
  const c = e.canonical;
  if (!c || c.evidence?.rawRecords?.[0]?.source !== "azure-activity") return null;
  const action = lower(c.event?.action);
  const resource = lower(c.cloud?.resource);
  const caller = lower(c.actor?.name);
  if (!AZURE_VM_EXTENSION_WRITE_RE.test(action) || !resource || !caller) return null;
  return Number.isNaN(Date.parse(e.timestamp)) ? null : [action, resource, caller].join("|");
}

/** May the start row take this completion's place: it did not fail and is not graded above the start. */
const mayStandFor = (start: ForensicEvent, done: ForensicEvent): boolean =>
  done.canonical?.event?.outcome !== "failure" && sevRank(start) <= sevRank(done);

const hasAddress = (e: ForensicEvent): boolean => !!e.canonical?.network?.source?.address;

const endOf = (e: ForensicEvent): string => e.endTimestamp || e.timestamp;

/**
 * Both rows can stand for repeated calls (#4014), so the times are compared end to end. The
 * completion row never begins before the start row or ends more than the window after its last
 * start; and it begins within the window of the first start (a later completion may be missing or
 * on its own row) or ends at or after the last one (an earlier one may be).
 */
function isStartOf(start: ForensicEvent, done: ForensicEvent): boolean {
  const lead = Date.parse(done.timestamp) - Date.parse(start.timestamp);
  const trail = Date.parse(endOf(done)) - Date.parse(endOf(start));
  return lead >= 0 && trail <= COMPLETION_WINDOW_MS && (lead <= COMPLETION_WINDOW_MS || trail >= 0);
}

const STARTED_FROM_RE = /— call started from ([^\s,]+)/g;

/** The start row's address is the one the completion's own words name, when they name one. */
function fromNamedAddress(start: ForensicEvent, done: ForensicEvent): boolean {
  const named = [...done.description.matchAll(STARTED_FROM_RE)].at(-1)?.[1];
  return !named || named === start.canonical?.network?.source?.address;
}

/** Completion row id -> its start row, for every unambiguous pair in `events`. */
export function pairExtensionCompletions(events: readonly ForensicEvent[]): Map<string, ForensicEvent> {
  const byKey = new Map<string, ForensicEvent[]>();
  for (const e of events) {
    const key = writeKey(e);
    if (key === null) continue;
    const list = byKey.get(key);
    if (list) list.push(e);
    else byKey.set(key, [e]);
  }
  const pairs = new Map<string, ForensicEvent>();
  for (const rows of byKey.values()) {
    const starts = rows.filter(hasAddress);
    const found = rows
      .filter((e) => !hasAddress(e))
      .map((done) => ({ done, from: starts.filter((s) => isStartOf(s, done) && fromNamedAddress(s, done)) }));
    for (const { done, from } of found) {
      const [start] = from;
      if (from.length !== 1 || !mayStandFor(start, done)) continue;
      // Only a completion this start could stand for competes for it: a failed one keeps its own
      // row and leaves the successful ones paired.
      const rivals = found.filter((f) => f.from.includes(start) && mayStandFor(start, f.done));
      if (rivals.length === 1) pairs.set(done.id, start);
    }
  }
  return pairs;
}

interface Selected {
  events: ForensicEvent[];
  classOf: Map<string, SelectionClass>;
  counts: Record<SelectionClass, number>;
  omitted: number;
}

/**
 * `selection` with every seated completion row replaced by its start row, which takes the
 * completion's seat class. When the start is already seated the completion's seat is left unused.
 * Returns the input itself when no completion is seated.
 */
export function seatStartRows<T extends Selected>(
  selection: T,
  pairs: ReadonlyMap<string, ForensicEvent>,
): T {
  const seated = new Set(selection.events.map((e) => e.id));
  const swaps = selection.events.filter((e) => pairs.has(e.id));
  if (!swaps.length) return selection;
  const classOf = new Map(selection.classOf);
  const counts = { ...selection.counts };
  const events = selection.events.filter((e) => !pairs.has(e.id));
  let dropped = 0;
  for (const done of swaps) {
    const start = pairs.get(done.id) as ForensicEvent;
    const cls = classOf.get(done.id);
    classOf.delete(done.id);
    if (seated.has(start.id)) {
      dropped++;
      if (cls) counts[cls]--;
      continue;
    }
    events.push(start);
    if (cls) classOf.set(start.id, cls);
  }
  return {
    ...selection,
    events: events.sort(byEventTime),
    classOf,
    counts,
    omitted: selection.omitted + dropped,
  };
}

/** The prompt tag of a start row whose completion row it stands for, else "". */
export function completionTag(done: ForensicEvent | undefined): string {
  if (!done) return "";
  const outcome = done.canonical?.event?.outcome;
  return `completion recorded ${endOf(done)}${outcome ? `: ${outcome}` : ""}`;
}
