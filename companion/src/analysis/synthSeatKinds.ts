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
 * Two finer walks use the seats left: first what was done, whether it worked and what a detection rule
 * raised the row for, then which cloud or Kubernetes account did it. Without them a refused key vault listing stood
 * for a successful secret read, and an administrator's key listing for an attacker's. Rows of the
 * busiest suspicious period go first there. A walk protects its own units and the coarser ones only, so
 * one deed repeated by many accounts still gives its seats to a deed nothing shows.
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
  /** Finer units: the action and outcome, and what a rule raised the row for. */
  deedsOf: (e: ForensicEvent) => readonly string[];
  /** Finest: the deed by one cloud or Kubernetes account. */
  actorsOf: (e: ForensicEvent) => readonly string[];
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

interface RowUnits {
  kind: string;
  units: string[];
  deeds: string[];
  actors: string[];
}

/** The file a flagged request was answered with, without its query. "" when the server refused it. */
function servedTarget(e: ForensicEvent): string {
  const web = e.canonical?.web;
  const served = web?.statusCode !== undefined && web.statusCode >= 200 && web.statusCode < 300;
  return served ? lower(web.target).split("?")[0] : "";
}

function readRow(e: ForensicEvent): RowUnits {
  const c = e.canonical;
  const rule = shownRuleNames(e)[0] ?? c?.producer?.sigmaMatches?.find((m) => m.graded)?.title;
  if (rule) {
    const unit = `rule:${lower(rule)}`;
    return { kind: `${e.severity}|${unit}`, units: [unit], deeds: [], actors: [] };
  }
  // A type the read boundary derived from legacy fields is not the importer's.
  const event = c && c.producer?.importer !== LEGACY_UPGRADE_IMPORTER ? c.event : undefined;
  const type = lower(event?.type);
  const action = lower(event?.action);
  const outcome = lower(event?.outcome);
  const techniques = [...new Set((e.mitreTechniques ?? []).map(lower))].sort();
  const kind = `${e.severity}|${type}|${action}|${outcome}|${techniques.join(",")}`;
  const deed = `${type}|${action}|${outcome}`;
  // Kubernetes audit rows are `other` (k8sRowCanonical.ts), and the account is what tells them apart (#4418).
  const byAccount = event?.category === "cloud" || c?.producer?.importer === "k8s-audit";
  const actor = byAccount ? lower(c?.actor?.name) : "";
  const deeds = [
    ...(action || outcome ? [`deed|${deed}`] : []),
    ...(e.taggerRaisedFrom && techniques.length
      ? [`raised|${type}|${techniques.join(",")}|${servedTarget(e)}`]
      : []),
  ];
  const actors = action && actor ? [`actor|${deed}|${actor}`] : [];
  const units = techniques.length ? techniques.map((t) => `${type}|${t}`) : type ? [deed] : [];
  return { kind, units, deeds, actors };
}

/** One answer per row id: the selection runs again each time the prompt is cut to size. */
export function kindReader(): KindReader {
  const cache = new Map<string, RowUnits>();
  const read = (e: ForensicEvent): RowUnits => {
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
  return {
    kindOf: (e) => read(e).kind,
    unitsOf: (e) => read(e).units,
    deedsOf: (e) => read(e).deeds,
    actorsOf: (e) => read(e).actors,
    evidenceOf,
  };
}

const sevRank = (e: ForensicEvent): number => (SEVERITY_RANK as Record<string, number>)[e.severity] ?? 9;
const isGraded = (e: ForensicEvent): boolean => sevRank(e) <= SEVERITY_RANK.Medium;

type RowOrder = (a: ForensicEvent, b: ForensicEvent) => number;

/** The row that stands for its kind. Of equal grades, one from the busiest suspicious period. */
const representativeOrder =
  (inWindow: (e: ForensicEvent) => boolean = () => false): RowOrder =>
  (a, b) =>
    sevRank(a) - sevRank(b) ||
    Number(inWindow(b)) - Number(inWindow(a)) ||
    byEventTime(a, b) ||
    a.id.localeCompare(b.id);

/** How many seated or pinned rows show each key. */
type Tally = Map<string, number>;
const count = (tally: Tally, keys: Iterable<string>, step: 1 | -1): void => {
  for (const k of keys) tally.set(k, (tally.get(k) ?? 0) + step);
};

interface MissingKind {
  best: ForensicEvent;
  rows: ForensicEvent[];
}

/** One walk over the missing rows: which units it asks for, how rows group, and what goes first. */
interface Walk {
  /** 0 is the coarsest. A row leaves when its units up to this level stay shown. */
  level: number;
  unitsOf: (e: ForensicEvent) => readonly string[];
  /** Rows of one group show the same units. */
  groupOf: (e: ForensicEvent) => string;
  first?: (e: ForensicEvent) => boolean;
}

/** The graded rows with a unit nothing shows, per kind: rarest kind first. */
function missingKinds(
  events: readonly ForensicEvent[],
  covered: ReadonlySet<string>,
  kinds: KindSeats,
  walk: Walk,
  byRepresentative: RowOrder,
): MissingKind[] {
  const size: Tally = new Map();
  const byKind = new Map<string, MissingKind>();
  for (const e of events) {
    if (!isGraded(e)) continue;
    const kind = walk.groupOf(e);
    size.set(kind, (size.get(kind) ?? 0) + kinds.membersOf(e.id));
    // A completion's start row is sent in its place, so it is never seated itself.
    if (kinds.completions.has(e.id) || !walk.unitsOf(e).some((u) => !covered.has(u))) continue;
    const found = byKind.get(kind);
    if (!found) byKind.set(kind, { best: e, rows: [e] });
    else {
      found.rows.push(e);
      if (byRepresentative(e, found.best) < 0) found.best = e;
    }
  }
  const late = (k: MissingKind): number => Number(walk.first ? !k.rows.some(walk.first) : false);
  return [...byKind]
    .sort(
      ([a, x], [b, y]) =>
        late(x) - late(y) ||
        (size.get(a) ?? 0) - (size.get(b) ?? 0) ||
        byRepresentative(x.best, y.best) ||
        a.localeCompare(b),
    )
    .map(([, found]) => found);
}

/** Classes held for one thing each: never given up. */
const HELD: ReadonlySet<SelectionClass> = new Set(["earliest", "command", "operation", "signin", "kind"]);

interface SeatKeys {
  kind: string;
  /** Per walk level, the units and hour lines this row shows: each must stay shown when it leaves. */
  guards: string[][];
  /** Every key above, once. */
  shows: string[];
  /** Its cloud operation, outcome and sign-in pair. */
  evidence: string[];
}

function seatKeys(e: ForensicEvent, kinds: KindSeats, spread?: HourSpread): SeatKeys {
  const hours = (spread?.momentsOf(e) ?? []).flatMap((m) => {
    const hour = Math.floor(m.ms / 3_600_000);
    return [`hour|${hour}`, `host|${hour}|${m.host}`];
  });
  const graded = (read: KindReader["unitsOf"]): string[] =>
    isGraded(e) ? read(e).map((u) => `unit|${u}`) : [];
  const coarse = [...new Set([...graded(kinds.unitsOf), ...hours])];
  const deeds = [...coarse, ...graded(kinds.deedsOf)];
  const shows = [...deeds, ...graded(kinds.actorsOf)];
  return {
    kind: kinds.kindOf(e),
    guards: [coarse, deeds, shows],
    shows,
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
  const inWindow = options.priorityWindow?.inWindow;
  const byRepresentative = representativeOrder(inWindow);
  const finer = (level: number, unitsOf: KindReader["unitsOf"]): Walk => ({
    level,
    unitsOf,
    groupOf: (e) => JSON.stringify([kinds.kindOf(e), ...unitsOf(e)]),
    ...(inWindow ? { first: inWindow } : {}),
  });
  const walks: Walk[] = [
    { level: 0, unitsOf: kinds.unitsOf, groupOf: kinds.kindOf },
    finer(1, kinds.deedsOf),
    finer(2, kinds.actorsOf),
  ];
  const coveredBy = (walk: Walk, rows: readonly ForensicEvent[]): Set<string> =>
    new Set(rows.filter(isGraded).flatMap((e) => walk.unitsOf(e)));
  if (!walks.some((w) => missingKinds(events, coveredBy(w, shown), kinds, w, byRepresentative).length))
    return;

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
    count(perKey, k.shows, step);
    count(perEvidence, k.evidence, step);
  };
  for (const e of [...seated, ...kinds.shown]) tally(e, 1);
  const pinned = pinnedKeys(options);
  // A completion or its start would change how many rows are sent, so neither gives its seat.
  const paired = new Set([...starts.keys(), ...starts.values()]);
  const shownStarts = new Set([...starts].filter(([done]) => classOf.has(done)).map(([, start]) => start));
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
  const seat = (e: ForensicEvent, level: number): boolean => {
    const sole = soleShown(e);
    const asked = JSON.stringify(sole);
    if (refused.has(asked)) return false;
    const added = new Set(sole);
    let out: ForensicEvent | undefined;
    let most = 1; // a kind's last seated row stays
    for (const g of givers) {
      if (classOf.get(g.id) === undefined || classOf.get(g.id) === "kind") continue;
      const { kind, guards, evidence } = keysOf(g);
      const rows = perKind.get(kind) ?? 0;
      if (rows <= most || guards[level].some((k) => (perKey.get(k) ?? 0) < 2)) continue;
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
  const seatOne = ({ best, rows }: MissingKind, level: number): boolean => {
    if (seat(best, level)) return true;
    if (rows.length === 1) return false;
    const others = new Map<string, ForensicEvent>();
    for (const e of rows) {
      const asked = askedBy(e);
      if (refused.has(asked)) continue;
      const prev = others.get(asked);
      if (!prev || byRepresentative(e, prev) < 0) others.set(asked, e);
    }
    return [...others.values()].sort(byRepresentative).some((e) => seat(e, level));
  };

  // A unit is covered, and a seat counted against the share, only when a row is seated (#4321).
  let left = Math.max(1, Math.floor(max * KIND_SEAT_SHARE));
  for (const walk of walks) {
    refused.clear(); // a finer walk guards more, and its rows ask for other seats
    // Read again: the first walk's swaps show finer units too, and a guarded one never leaves.
    const now = events.filter((e) => classOf.has(e.id) || shownStarts.has(e.id));
    const covered = coveredBy(walk, [...now, ...kinds.shown]);
    for (const found of missingKinds(events, covered, kinds, walk, byRepresentative)) {
      if (left <= 0) return;
      // Every row of a group shows the same units.
      const units = walk.unitsOf(found.best);
      if (!units.some((u) => !covered.has(u)) || !seatOne(found, walk.level)) continue;
      for (const u of units) covered.add(u);
      left--;
    }
  }
}
