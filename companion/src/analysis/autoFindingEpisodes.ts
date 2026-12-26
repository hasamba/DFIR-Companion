import { AUTO_FINDING_ID_PREFIX } from "./responseSchema.js";
import { autoRow, dominantTechnique, type AutoRow } from "./autoFindingRows.js";
import type { AccountNames } from "./recordedAccountNames.js";
import type { Finding, ForensicEvent } from "./stateTypes.js";

/**
 * Which uncovered High/Critical rows share one automatic finding (#4169).
 *
 * One attacker action leaves several differently worded rows, so grouping by wording alone made one
 * finding per wording. It also joined one wording across actors, hosts and days. Rows now share a
 * finding when they have the same host and actor, no quiet stretch longer than EPISODE_GAP_MS between
 * them, and the same wording or the same specific technique. A row with neither host nor actor has
 * nothing to key on and still groups by wording alone.
 *
 * Findings a case already has stay as they are. A finding id is derived from a row, and pins, tasks
 * and dismissals hang on it, so a row that an earlier run put in an automatic finding stays there.
 * The one exception: an open finding that mixes named actors gives the other actors' rows back.
 *
 * Pure. Returns each row in exactly one group.
 */

/** The longest quiet stretch inside one episode. */
export const EPISODE_GAP_MS = 30 * 60 * 1000;

export interface AutoGroup {
  findingId: string;
  /** In timeline order. */
  rows: AutoRow[];
  /** The technique that joined differently worded rows, if any. */
  technique?: string;
}

interface Episode {
  host: string;
  actor: string;
  technique?: string;
  rows: AutoRow[];
  /** NaN on both when the rows have no readable time. */
  start: number;
  end: number;
}

interface PriorEpisode extends Episode {
  prior: Finding;
  standing: Finding["status"];
}

/** The automatic findings of the last run, and which of them the analyst marked false positive. */
export interface PriorAutoFindings {
  findings: ReadonlyMap<string, Finding>;
  markedIds: ReadonlySet<string>;
}

/**
 * Whether new rows may continue a prior finding. One marked false positive keeps the status "open" in
 * the case and is only filtered from view, so it must read as dismissed: a new act joined to it would
 * never be seen.
 */
function standingOf(id: string, priors: PriorAutoFindings): Finding["status"] {
  return priors.markedIds.has(id) ? "dismissed" : priors.findings.get(id)!.status;
}

const keyOf = (...parts: string[]): string => parts.join("\u0000");

function pushTo<T>(map: Map<string, T[]>, key: string, value: T): void {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}

// Not push(...rows): a group can hold more rows than one call may take arguments.
function append<T>(list: T[], more: readonly T[]): void {
  for (const m of more) list.push(m);
}

const byTime = (a: AutoRow, b: AutoRow): number => a.time - b.time || a.index - b.index;
const isAnonymous = (r: { host: string; actor: string }): boolean => !r.host && !r.actor;

function episode(rows: AutoRow[], technique = dominantTechnique(rows)): Episode {
  const { host, actor, time } = rows[0];
  const base = { host, actor, rows, start: time, end: rows[rows.length - 1].time };
  // A row with no host and no actor, or with no readable time, joins on its wording only.
  return isAnonymous(base) || Number.isNaN(time) || !technique ? base : { ...base, technique };
}

/** Same host, actor and wording, cut where the quiet stretch is too long. */
function unitsOf(rows: readonly AutoRow[]): Episode[] {
  const lanes = new Map<string, AutoRow[]>();
  for (const r of rows) {
    const timed = isAnonymous(r) ? "" : String(!Number.isNaN(r.time));
    pushTo(lanes, keyOf(r.host, r.actor, r.title, timed), r);
  }
  const units: Episode[] = [];
  for (const lane of lanes.values()) {
    if (isAnonymous(lane[0]) || Number.isNaN(lane[0].time)) {
      units.push(episode(lane));
      continue;
    }
    lane.sort(byTime);
    let from = 0;
    for (let i = 1; i <= lane.length; i++) {
      if (i < lane.length && lane[i].time - lane[i - 1].time <= EPISODE_GAP_MS) continue;
      units.push(episode(lane.slice(from, i)));
      from = i;
    }
  }
  return units;
}

/** Units of one host and actor that share a specific technique within the gap become one episode. */
function joinByTechnique(units: readonly Episode[]): Episode[] {
  const lanes = new Map<string, Episode[]>();
  const out: Episode[] = [];
  for (const u of units) {
    if (u.technique) pushTo(lanes, keyOf(u.host, u.actor, u.technique), u);
    else out.push(u);
  }
  for (const lane of lanes.values()) {
    lane.sort((a, b) => a.start - b.start);
    let open: Episode | undefined;
    for (const u of lane) {
      if (open && u.start - open.end <= EPISODE_GAP_MS) {
        append(open.rows, u.rows);
        open.end = Math.max(open.end, u.end);
        continue;
      }
      open = { ...u, rows: [...u.rows] };
      out.push(open);
    }
  }
  return out;
}

/** Quiet time between two episodes: 0 when they overlap, undefined when they are too far apart. */
function quietBetween(a: Episode, b: Episode): number | undefined {
  if (isAnonymous(a) && isAnonymous(b)) return 0;
  if (Number.isNaN(a.start) || Number.isNaN(b.start))
    return Number.isNaN(a.start) && Number.isNaN(b.start) ? 0 : undefined;
  const quiet = Math.max(0, a.start - b.end, b.start - a.end);
  return quiet <= EPISODE_GAP_MS ? quiet : undefined;
}

/** The prior finding nearest in time among `held`, ties to the lower id. */
function nearestPrior(e: Episode, held: readonly PriorEpisode[]): Finding | undefined {
  let best: { prior: Finding; quiet: number } | undefined;
  for (const h of held) {
    const quiet = quietBetween(e, h);
    if (quiet === undefined) continue;
    const closer =
      !best || quiet < best.quiet || (quiet === best.quiet && h.prior.id.localeCompare(best.prior.id) < 0);
    if (closer) best = { prior: h.prior, quiet };
  }
  return best?.prior;
}

const ownRowId = (findingId: string): string => findingId.slice(AUTO_FINDING_ID_PREFIX.length);

/** Event id -> the prior automatic finding that holds it. The event in a finding's id is always its own. */
function ownersOf(priors: ReadonlyMap<string, Finding>): Map<string, string> {
  const owner = new Map<string, string>();
  const ids = [...priors.keys()].sort((a, b) => a.localeCompare(b));
  for (const id of ids)
    for (const eid of priors.get(id)!.relatedEventIds ?? []) if (!owner.has(eid)) owner.set(eid, id);
  for (const id of ids) owner.set(ownRowId(id), id);
  return owner;
}

const byEventId = (a: AutoRow, b: AutoRow): number => a.event.id.localeCompare(b.event.id);

/**
 * The actor an open finding keeps when its rows name several: the one its id's own row names (that
 * row may itself be covered by now), else the first named by event id. "" when nothing is mixed.
 */
function keptActor(
  rows: readonly AutoRow[],
  ownRow: ForensicEvent | undefined,
  names: AccountNames | undefined,
): string {
  const named = rows.filter((r) => r.actor);
  if (new Set(named.map((r) => r.actor)).size < 2) return "";
  const own = ownRow ? autoRow(ownRow, 0, names).actor : "";
  return named.some((r) => r.actor === own) ? own : [...named].sort(byEventId)[0].actor;
}

interface Settled {
  held: Map<string, AutoRow[]>;
  loose: AutoRow[];
}

function settle(
  rows: readonly AutoRow[],
  priors: PriorAutoFindings,
  eventById: (id: string) => ForensicEvent | undefined,
  names: AccountNames | undefined,
): Settled {
  const owner = ownersOf(priors.findings);
  const held = new Map<string, AutoRow[]>();
  const loose: AutoRow[] = [];
  for (const r of rows) {
    const id = owner.get(r.event.id);
    if (id) pushTo(held, id, r);
    else loose.push(r);
  }
  for (const [id, own] of held) {
    if (standingOf(id, priors) !== "open" || priors.findings.get(id)!.watsonReview) continue;
    const kept = keptActor(own, eventById(ownRowId(id)), names);
    if (!kept) continue;
    const stays = (r: AutoRow): boolean => !r.actor || r.actor === kept;
    append(
      loose,
      own.filter((r) => !stays(r)),
    );
    held.set(id, own.filter(stays));
  }
  return { held, loose };
}

/** A held row with no actor counts as the one actor its finding names on that host. */
function withSoleActor(rows: readonly AutoRow[]): AutoRow[] {
  const actors = new Map<string, Set<string>>();
  for (const r of rows) if (r.actor) actors.set(r.host, (actors.get(r.host) ?? new Set()).add(r.actor));
  return rows.map((r) => {
    const named = actors.get(r.host);
    return !r.actor && r.host && named?.size === 1 ? { ...r, actor: [...named][0] } : r;
  });
}

/** The held rows by what a new row can match on: host + actor + wording, and host + actor + technique. */
function indexHeld(held: ReadonlyMap<string, AutoRow[]>, priors: PriorAutoFindings) {
  const byTitle = new Map<string, PriorEpisode[]>();
  const byTechnique = new Map<string, PriorEpisode[]>();
  for (const [id, rows] of held) {
    for (const unit of unitsOf(withSoleActor(rows))) {
      const entry: PriorEpisode = {
        ...unit,
        prior: priors.findings.get(id)!,
        standing: standingOf(id, priors),
      };
      pushTo(byTitle, keyOf(unit.host, unit.actor, unit.rows[0].title), entry);
      if (unit.technique) pushTo(byTechnique, keyOf(unit.host, unit.actor, unit.technique), entry);
    }
  }
  return { byTitle, byTechnique };
}

type PriorIndex = ReturnType<typeof indexHeld>;
type AddTo = (findingId: string, rows: readonly AutoRow[]) => void;
/** Where a named actor's episode went: the prior finding's id, or the new episode itself. */
type Target = string | Episode;

const isOpen = (h: PriorEpisode): boolean => h.standing === "open";
const isDismissed = (h: PriorEpisode): boolean => h.standing === "dismissed";
const isCritical = (r: AutoRow): boolean => r.event.severity === "Critical";

/**
 * A repeat of a dismissed wording in the same episode stays with the dismissal. A Critical row never
 * does, nor a unit an open finding of the same wording can take. Returns the units left over.
 */
function foldOntoDismissed(units: readonly Episode[], index: PriorIndex, addTo: AddTo): Episode[] {
  return units.flatMap((unit) => {
    const same = index.byTitle.get(keyOf(unit.host, unit.actor, unit.rows[0].title)) ?? [];
    const dismissed = nearestPrior(unit, same.filter(isDismissed));
    if (!dismissed || nearestPrior(unit, same.filter(isOpen))) return [unit];
    addTo(
      dismissed.id,
      unit.rows.filter((r) => !isCritical(r)),
    );
    return unitsOf(unit.rows.filter(isCritical));
  });
}

/** The open prior finding an episode continues: same host and actor, and its wording or technique. */
function openPriorFor(e: Episode, index: PriorIndex): Finding | undefined {
  const near = [...new Set(e.rows.map((r) => r.title))].flatMap(
    (title) => index.byTitle.get(keyOf(e.host, e.actor, title)) ?? [],
  );
  const sameTechnique = e.technique ? index.byTechnique.get(keyOf(e.host, e.actor, e.technique)) : undefined;
  return nearestPrior(e, [...near, ...(sameTechnique ?? [])].filter(isOpen));
}

/**
 * An episode with no recorded actor joins a named actor's group only when exactly one group is doing
 * the same thing on that host at that time. Returns the episodes that stay on their own.
 */
function attachUnnamed(
  fresh: readonly Episode[],
  named: ReadonlyMap<string, { target: Target; at: Episode }[]>,
  priors: PriorAutoFindings,
  addTo: AddTo,
): Episode[] {
  return fresh.filter((e) => {
    if (e.actor || !e.host || !e.technique) return true;
    const near = (named.get(keyOf(e.host, e.technique)) ?? []).filter(
      (n) => quietBetween(e, n.at) !== undefined,
    );
    const targets = [...new Set(near.map((n) => n.target))];
    if (targets.length !== 1) return true;
    const [target] = targets;
    if (typeof target !== "string") append(target.rows, e.rows);
    else if (standingOf(target, priors) === "open") addTo(target, e.rows);
    else return true;
    return false;
  });
}

function toGroup(rows: readonly AutoRow[], findingId?: string): AutoGroup {
  const technique = dominantTechnique(rows);
  const lowest = rows.reduce((a, b) => (byEventId(b, a) < 0 ? b : a));
  return {
    findingId: findingId ?? `${AUTO_FINDING_ID_PREFIX}${lowest.event.id}`,
    rows: [...rows].sort((a, b) => a.index - b.index),
    ...(technique ? { technique } : {}),
  };
}

export function groupIntoEpisodes(
  events: readonly ForensicEvent[],
  priors: PriorAutoFindings,
  eventById: (id: string) => ForensicEvent | undefined,
  names?: AccountNames,
): AutoGroup[] {
  const rows = events.map((e, i) => autoRow(e, i, names));
  const { held, loose } = settle(rows, priors, eventById, names);
  const index = indexHeld(held, priors);
  const settled = new Map<string, AutoRow[]>([...held].map(([id, rows]) => [id, [...rows]]));
  const addTo: AddTo = (id, rows) => append(settled.get(id)!, rows);

  const units = foldOntoDismissed(unitsOf(loose), index, addTo);
  const named = new Map<string, { target: Target; at: Episode }[]>();
  const note = (at: Episode, target: Target): void => {
    if (at.actor && at.host && at.technique) pushTo(named, keyOf(at.host, at.technique), { target, at });
  };
  for (const entries of index.byTechnique.values()) for (const h of entries) note(h, h.prior.id);

  const fresh: Episode[] = [];
  for (const e of joinByTechnique(units)) {
    const prior = openPriorFor(e, index);
    if (prior) addTo(prior.id, e.rows);
    else fresh.push(e);
    note(e, prior?.id ?? e);
  }
  const alone = attachUnnamed(fresh, named, priors, addTo);

  return [...[...settled].map(([id, rows]) => toGroup(rows, id)), ...alone.map((e) => toGroup(e.rows))].sort(
    (a, b) => a.rows[0].index - b.rows[0].index,
  );
}
