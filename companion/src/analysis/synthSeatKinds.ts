import { SEVERITY_RANK, type ForensicEvent } from "./stateTypes.js";
import { byEventTime } from "./forensicSort.js";
import { LEGACY_UPGRADE_IMPORTER } from "./canonicalEvent.js";
import { shownRuleNames } from "./matchedRuleNote.js";
import type { SelectionClass } from "./ai/synthSelectClass.js";
import { anchorRank } from "./synthSelectOperation.js";
import {
  earliestAllowance,
  evidenceKeys,
  pinnedKeys,
  type PinnedEvidence,
  type PriorityWindow,
} from "./synthPeriodMedium.js";
import type { HourSpread } from "./synthHourSpread.js";

/**
 * A line for each piece of evidence no other prompt row shows (#4294).
 *
 * On a long case thousands of rows of a few kinds took every seat, and the one port scan summary or
 * the one mailbox read never reached the model. A row's EVIDENCE UNITS are the rule it names, else one
 * per ATT&CK technique of its event type, else the event type, action and outcome its importer set.
 * The free description is never read. When a Medium-or-higher row has a unit no seated or pinned row
 * shows, it takes the seat of a row from the most seated KIND, one for one, so the row count does not
 * change. With no unit missing nothing moves.
 *
 * Kinds are walked rarest first, so the ceiling cuts the common ones. Reads only the rows it is
 * given, the scoped forensic timeline (CLAUDE.md §7).
 */

/** Most of the prompt rows these seats may take. A ceiling: used only when units are missing. */
export const KIND_SEAT_SHARE = 0.2;

export interface KindReader {
  /** The rule, or the severity, type, action, outcome and techniques. Groups rows. */
  kindOf: (e: ForensicEvent) => string;
  /** What the row is evidence of. Empty: the row earns no seat. Rows of one kind show the same. */
  unitsOf: (e: ForensicEvent) => readonly string[];
  /** The row's cloud operation, outcome and sign-in pair keys. */
  evidenceOf: (e: ForensicEvent) => readonly string[];
}

export interface KindSeats extends KindReader {
  /** How many events a pool row stands for. */
  membersOf: (id: string) => number;
  /** Rows the prompt shows outside this selection (pinned). */
  shown: readonly ForensicEvent[];
  /** Completion row id -> the start row that is sent in its place (#4009). */
  completions: ReadonlyMap<string, ForensicEvent>;
}

const lower = (s: string | undefined): string => (s ?? "").toLowerCase();

function readRow(e: ForensicEvent): { kind: string; units: string[] } {
  const c = e.canonical;
  const rule = shownRuleNames(e)[0] ?? c?.producer?.sigmaMatches?.find((m) => m.graded)?.title;
  if (rule) return { kind: `${e.severity}|rule:${lower(rule)}`, units: [`rule:${lower(rule)}`] };
  // A type the read boundary derived from legacy fields is not the importer's.
  const event = c && c.producer?.importer !== LEGACY_UPGRADE_IMPORTER ? c.event : undefined;
  const type = lower(event?.type);
  const action = lower(event?.action);
  const outcome = lower(event?.outcome);
  const techniques = [...new Set((e.mitreTechniques ?? []).map(lower))].sort();
  const kind = `${e.severity}|${type}|${action}|${outcome}|${techniques.join(",")}`;
  if (techniques.length) return { kind, units: techniques.map((t) => `${type}|${t}`) };
  return { kind, units: type ? [`${type}|${action}|${outcome}`] : [] };
}

/** One answer per row id: the selection runs again each time the prompt is cut to size. */
export function kindReader(): KindReader {
  const cache = new Map<string, { kind: string; units: string[] }>();
  const read = (e: ForensicEvent): { kind: string; units: string[] } => {
    let row = cache.get(e.id);
    if (!row) cache.set(e.id, (row = readRow(e)));
    return row;
  };
  // Asked of every row that may be tried, and again each time the prompt is cut to size.
  const evidence = new Map<string, readonly string[]>();
  const evidenceOf = (e: ForensicEvent): readonly string[] => {
    let keys = evidence.get(e.id);
    if (!keys) evidence.set(e.id, (keys = evidenceKeys(e)));
    return keys;
  };
  return { kindOf: (e) => read(e).kind, unitsOf: (e) => read(e).units, evidenceOf };
}

const sevRank = (e: ForensicEvent): number => (SEVERITY_RANK as Record<string, number>)[e.severity] ?? 9;
const isGraded = (e: ForensicEvent): boolean => sevRank(e) <= SEVERITY_RANK.Medium;

const byRepresentative = (a: ForensicEvent, b: ForensicEvent): number =>
  sevRank(a) - sevRank(b) || byEventTime(a, b) || a.id.localeCompare(b.id);

/** How many seated or pinned rows show each key. */
type Tally = Map<string, number>;
const count = (tally: Tally, keys: Iterable<string>, step: 1 | -1): void => {
  for (const k of keys) tally.set(k, (tally.get(k) ?? 0) + step);
};

interface MissingKind {
  best: ForensicEvent;
  rows: ForensicEvent[];
}

/** The graded rows with a unit nothing shows, per kind: rarest kind first. */
function missingKinds(
  events: readonly ForensicEvent[],
  covered: ReadonlySet<string>,
  kinds: KindSeats,
): MissingKind[] {
  const size: Tally = new Map();
  const byKind = new Map<string, MissingKind>();
  for (const e of events) {
    if (!isGraded(e)) continue;
    const kind = kinds.kindOf(e);
    size.set(kind, (size.get(kind) ?? 0) + kinds.membersOf(e.id));
    // A completion's start row is sent in its place, so it is never seated itself.
    if (kinds.completions.has(e.id) || !kinds.unitsOf(e).some((u) => !covered.has(u))) continue;
    const found = byKind.get(kind);
    if (!found) byKind.set(kind, { best: e, rows: [e] });
    else {
      found.rows.push(e);
      if (byRepresentative(e, found.best) < 0) found.best = e;
    }
  }
  return [...byKind]
    .sort(
      ([a, x], [b, y]) =>
        (size.get(a) ?? 0) - (size.get(b) ?? 0) || byRepresentative(x.best, y.best) || a.localeCompare(b),
    )
    .map(([, found]) => found);
}

/** Classes held for one thing each: never given up. */
const HELD: ReadonlySet<SelectionClass> = new Set(["earliest", "command", "operation", "signin", "kind"]);

interface SeatKeys {
  kind: string;
  /** The units and hour lines this row shows: each must stay shown when the row leaves. */
  guard: string[];
  /** Its cloud operation, outcome and sign-in pair. */
  evidence: string[];
}

function seatKeys(e: ForensicEvent, kinds: KindSeats, spread?: HourSpread): SeatKeys {
  const hours = (spread?.momentsOf(e) ?? []).flatMap((m) => {
    const hour = Math.floor(m.ms / 3_600_000);
    return [`hour|${hour}`, `host|${hour}|${m.host}`];
  });
  const units = isGraded(e) ? kinds.unitsOf(e).map((u) => `unit|${u}`) : [];
  return {
    kind: kinds.kindOf(e),
    guard: [...new Set([...units, ...hours])],
    evidence: [...kinds.evidenceOf(e)],
  };
}

/** Swaps rows with missing evidence units into the seats of the most seated kinds. Mutates `classOf`. */
export function seatKinds(
  events: readonly ForensicEvent[],
  classOf: Map<string, SelectionClass>,
  max: number,
  options: PinnedEvidence & {
    kinds?: KindSeats;
    spread?: HourSpread;
    priorityWindow?: PriorityWindow | null;
  },
  rarityOf?: (e: ForensicEvent) => number,
): void {
  const { kinds, spread } = options;
  if (!kinds) return;
  // A seated completion shows its start row.
  const starts = new Map([...kinds.completions].map(([done, start]) => [done, start.id]));
  const seatedIds = new Set([...classOf.keys()].flatMap((id) => [id, starts.get(id) ?? id]));
  const seated = events.filter((e) => classOf.has(e.id));
  const shown = [...events.filter((e) => seatedIds.has(e.id)), ...kinds.shown];
  const covered = new Set(shown.filter(isGraded).flatMap((e) => kinds.unitsOf(e)));
  const missing = missingKinds(events, covered, kinds);
  if (!missing.length) return;

  const perKind: Tally = new Map();
  const perKey: Tally = new Map();
  const perEvidence: Tally = new Map();
  // Read once per row: every move looks at every row that may give its seat.
  const cache = new Map<string, SeatKeys>();
  const keysOf = (e: ForensicEvent): SeatKeys => {
    let k = cache.get(e.id);
    if (!k) cache.set(e.id, (k = seatKeys(e, kinds, spread)));
    return k;
  };
  const tally = (e: ForensicEvent, step: 1 | -1): void => {
    const k = keysOf(e);
    count(perKind, [k.kind], step);
    count(perKey, k.guard, step);
    count(perEvidence, k.evidence, step);
  };
  for (const e of [...seated, ...kinds.shown]) tally(e, 1);
  const pinned = pinnedKeys(options);
  // A completion or its start would change how many rows are sent, so neither gives its seat.
  const paired = new Set([...starts.keys(), ...starts.values()]);
  // Rarity reads the description, so it is asked once per row, not once per comparison.
  const rarity = new Map(rarityOf ? seated.map((e) => [e.id, rarityOf(e)] as const) : []);
  const rank = anchorRank(rarityOf && ((e) => rarity.get(e.id) ?? 0));
  // #4052: the earliest rows above Info keep their seats, whatever class holds them.
  const early = options.priorityWindow
    ? earliestAllowance(events, classOf, (e) => starts.get(e.id) ?? e.id).held
    : new Set<string>();
  const stays = (e: ForensicEvent): boolean =>
    e.severity === "Critical" || paired.has(e.id) || early.has(e.id) || HELD.has(classOf.get(e.id)!);
  const givers = seated.filter((e) => !stays(e)).sort((a, b) => rank(b, a) || b.id.localeCompare(a.id));

  // Whether a row finds a seat depends only on which sole evidence it also shows.
  const soleShown = (e: ForensicEvent): string[] =>
    kinds
      .evidenceOf(e)
      .filter((k) => perEvidence.get(k) === 1 && !pinned.has(k))
      .sort();
  // Keys carry names from the evidence, so the memo key is encoded, never split back.
  const askedBy = (e: ForensicEvent): string => JSON.stringify(soleShown(e));
  const refused = new Set<string>(); // answers that found no seat since the last swap
  const seat = (e: ForensicEvent): boolean => {
    const sole = soleShown(e);
    const asked = JSON.stringify(sole);
    if (refused.has(asked)) return false;
    const added = new Set(sole);
    let out: ForensicEvent | undefined;
    let most = 1; // a kind's last seated row stays
    for (const g of givers) {
      if (classOf.get(g.id) === undefined || classOf.get(g.id) === "kind") continue;
      const { kind, guard, evidence } = keysOf(g);
      const rows = perKind.get(kind) ?? 0;
      if (rows <= most || guard.some((k) => (perKey.get(k) ?? 0) < 2)) continue;
      if (evidence.some((k) => perEvidence.get(k) === 1 && !pinned.has(k) && !added.has(k))) continue;
      out = g;
      most = rows;
    }
    if (!out) {
      refused.add(asked);
      return false;
    }
    classOf.delete(out.id);
    tally(out, -1);
    classOf.set(e.id, "kind");
    tally(e, 1);
    refused.clear();
    return true;
  };
  // The best row of a kind, else the best row for each other answer: linear in the kind's rows.
  const seatOne = ({ best, rows }: MissingKind): boolean => {
    if (seat(best)) return true;
    if (rows.length === 1) return false;
    const others = new Map<string, ForensicEvent>();
    for (const e of rows) {
      const asked = askedBy(e);
      if (refused.has(asked)) continue;
      const prev = others.get(asked);
      if (!prev || byRepresentative(e, prev) < 0) others.set(asked, e);
    }
    return [...others.values()].sort(byRepresentative).some(seat);
  };

  // A unit is covered, and a seat counted against the share, only when a row is seated (#4321).
  let left = Math.max(1, Math.floor(max * KIND_SEAT_SHARE));
  for (const found of missing) {
    if (left <= 0) break;
    // Every row of a kind shows the same units.
    const units = kinds.unitsOf(found.best);
    if (!units.some((u) => !covered.has(u)) || !seatOne(found)) continue;
    for (const u of units) covered.add(u);
    left--;
  }
}
