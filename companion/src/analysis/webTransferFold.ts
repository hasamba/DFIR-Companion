// One request through a web shell page, logged by the gateway and by the web server behind it, is one row
// (#4172). Runs right after correlation, the one step where a row can go: whatever cited the folded row
// then follows it to the gateway row. The gateway row is the one that stays, because it names the real
// client; the web server only sees the gateway's own address.
//
// Two requests are one when the request ID, the method and the server that answered are all the same. Time
// and status are not compared: the two clocks differ, and a gateway can change a status. A web server row is
// folded only when EVERY request in it has its pair. With fewer, it stays whole and says how many.
//
// It reads the blocks the importers stamped (canonicalWebTransferJoin.ts), never a row's text, and only the
// rows it is given: the forensic timeline. The notes are written from the blocks on every merge, so a
// repeated import changes nothing. A fold is final: a later gateway file never moves a row again.

import { cleanDescription, correlateEventsTracked, type CorrelateOptions } from "./correlate.js";
import {
  sameRecordPointer,
  unionWebTransferJoin,
  WEB_JOIN_IDS_MAX,
  WEB_JOIN_SERVERS_MAX,
  webJoinIdCount,
  webJoinSeenBy,
  webJoinSeenMap,
  type WebTransferJoinBlock,
} from "./canonicalWebTransferJoin.js";
import { appendDerivedNote } from "./derivedNote.js";
import { gradeMarkUnion, promotionMarks } from "./promotionMerge.js";
import { SEVERITY_RANK, worstSeverity, type ForensicEvent } from "./stateTypes.js";
import { combineMarkings } from "./tlp.js";

/** The registered note names (derivedNoteNames.ts). */
export const WEB_LOG_MARKER = "[also in the web server log:";
export const GATEWAY_LOG_MARKER = "[also in the gateway log:";
const WEB_LOG_NOTE = /\s*\[also in the web server log: [^\]]*\]/g;
const GATEWAY_LOG_NOTE = /\s*\[also in the gateway log: [^\]]*\]/g;
const COMPUTERS_NAMED = 3;
const COMPUTER_SHOWN_MAX = 60;

type Absorbed = Map<string, string>;
interface Folded {
  events: ForensicEvent[];
  absorbedInto: Absorbed;
}

const joinOf = (e: ForensicEvent): WebTransferJoinBlock | undefined => e.canonical?.webTransferJoin;
const isSide = (e: ForensicEvent, side: WebTransferJoinBlock["side"]): boolean => joinOf(e)?.side === side;
const timeOf = (e: ForensicEvent): number => {
  const t = Date.parse(e.timestamp);
  return Number.isNaN(t) ? Infinity : t;
};
const byTimeThenId = (a: ForensicEvent, b: ForensicEvent): number => {
  const [x, y] = [timeOf(a), timeOf(b)];
  return x !== y ? (x < y ? -1 : 1) : a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
};
const uniq = <T>(xs: readonly T[]): T[] => [...new Set(xs)];
const plural = (n: number): string => `${n} request${n === 1 ? "" : "s"}`;

/** What must be equal for two requests to be one, for every request a block lists. */
const pairKeys = (b: WebTransferJoinBlock): { key: string; id: string }[] =>
  Object.entries(b.keys).flatMap(([server, ids]) =>
    ids.map((id) => ({ key: `${b.method}|${server}|${id}`, id })),
  );

/** The description with its one such note as `body` says it, or without it. */
function withNote(description: string, marker: string, note: RegExp, body: string | undefined): string {
  if (!description.includes(marker)) return body ? appendDerivedNote(description, marker, body) : description;
  const held = description.match(note) ?? [];
  if (body && held.length === 1 && held[0].trim() === `${marker} ${body}]`) return description;
  const bare = description.replace(note, "");
  return body ? appendDerivedNote(bare, marker, body) : bare;
}

function webLogNote({ seenBy }: WebTransferJoinBlock): string | undefined {
  if (!seenBy) return undefined;
  const requests = new Set(Object.values(seenBy).flat()).size;
  const names = Object.keys(seenBy)
    .map((n) => n.replace(/[[\]]/g, "").trim().slice(0, COMPUTER_SHOWN_MAX))
    .filter(Boolean)
    .sort();
  const more = names.length - COMPUTERS_NAMED;
  const shown = `${names.slice(0, COMPUTERS_NAMED).join(", ")}${more > 0 ? ` and ${more} more` : ""}`;
  return `${plural(requests)}${shown ? ` on ${shown}` : ""}`;
}

/** The gateway row with its block and the note the block calls for; the same object when it reads so. */
function withSeen(row: ForensicEvent, seenBy: WebTransferJoinBlock["seenBy"]): ForensicEvent {
  const { seenBy: _old, ...rest } = joinOf(row)!;
  const block: WebTransferJoinBlock = { ...rest, ...(seenBy ? { seenBy } : {}) };
  const description = withNote(row.description, WEB_LOG_MARKER, WEB_LOG_NOTE, webLogNote(block));
  const same = JSON.stringify(block.seenBy) === JSON.stringify(joinOf(row)!.seenBy);
  if (same && description === row.description) return row;
  return { ...row, description, canonical: { ...row.canonical!, webTransferJoin: block } };
}

/** The marks a fold must not lose, over the row that stays and the rows it takes in. */
function unionMarks(row: ForensicEvent, taken: readonly ForensicEvent[]): Partial<ForensicEvent> {
  const all = [row, ...taken];
  const marking = all.reduce<ForensicEvent["sharingMarking"]>(
    (acc, e) => combineMarkings(acc, e.sharingMarking),
    undefined,
  );
  return {
    sources: uniq(all.flatMap((e) => e.sources ?? [])),
    sourceScreenshots: uniq(all.flatMap((e) => e.sourceScreenshots)),
    relatedFindingIds: uniq(all.flatMap((e) => e.relatedFindingIds)),
    mitreTechniques: uniq(all.flatMap((e) => e.mitreTechniques)),
    ...promotionMarks(all),
    ...gradeMarkUnion(all),
    ...(marking ? { sharingMarking: marking } : {}),
  };
}

/** A row's record pointers; a web server row of ONE address names it on them. A row of two cannot say which. */
function pointersOf(e: ForensicEvent): NonNullable<ForensicEvent["canonical"]>["evidence"]["rawRecords"] {
  const { side, keys } = joinOf(e)!;
  const records = e.canonical!.evidence.rawRecords;
  const servers = side === "server" ? Object.keys(keys) : [];
  if (servers.length !== 1) return records;
  return records.map((p) => (p.server ? p : { ...p, server: servers[0] }));
}

/** The gateway row with the rows folded into it, all but its block's `seenBy` and the note. */
function absorb(row: ForensicEvent, taken: readonly ForensicEvent[]): ForensicEvent {
  const severity = taken.reduce((acc, e) => worstSeverity(acc, e.severity), row.severity);
  const raised = SEVERITY_RANK[severity] < SEVERITY_RANK[row.severity];
  const asset = row.asset || uniq(taken.flatMap((e) => e.asset || [])).sort()[0];
  const own = row.canonical!.evidence.rawRecords;
  // Grouped by source and locator: a row can take in thousands of pointers.
  const held = new Map<string, (typeof own)[number][]>();
  const isNew = (p: (typeof own)[number]): boolean => {
    const at = JSON.stringify([p.source, p.locator]);
    const there = held.get(at);
    if (!there) held.set(at, [p]);
    else if (there.some((q) => sameRecordPointer(q, p))) return false;
    else there.push(p);
    return true;
  };
  own.forEach(isNew);
  const more = taken.flatMap(pointersOf).filter(isNew);
  return {
    ...row,
    ...unionMarks(row, taken),
    severity,
    // The grade the row had of its own: a repeated import states that one again and must not lower it.
    ...(raised ? { taggerRaisedFrom: row.taggerRaisedFrom ?? row.severity } : {}),
    ...(asset ? { asset } : {}),
    canonical: {
      ...row.canonical!,
      evidence: { ...row.canonical!.evidence, rawRecords: [...own, ...more] },
    },
  };
}

/**
 * A gateway log imported again, beside its own row that took the web server's computer name in a fold. The
 * name keeps them apart in correlation, which joins equal rows of one host only. They are one row.
 */
function foldTwins(events: readonly ForensicEvent[]): Folded {
  const absorbedInto: Absorbed = new Map();
  const reading = (e: ForensicEvent): string =>
    JSON.stringify([e.timestamp, cleanDescription(e.description), joinOf(e)!.method]);
  const named = new Map<string, ForensicEvent>();
  for (const e of events)
    if (isSide(e, "gateway") && e.asset && Object.hasOwn(joinOf(e)!.seenBy ?? {}, e.asset))
      named.set(reading(e), e);
  if (!named.size) return { events: [...events], absorbedInto };
  const taken = new Map<ForensicEvent, ForensicEvent[]>();
  for (const e of events) {
    const twin = isSide(e, "gateway") && !e.asset ? named.get(reading(e)) : undefined;
    if (!twin) continue;
    const ids = new Set(pairKeys(joinOf(twin)!).map((p) => p.key));
    if (!pairKeys(joinOf(e)!).some((p) => ids.has(p.key))) continue;
    taken.set(twin, [...(taken.get(twin) ?? []), e]);
    absorbedInto.set(e.id, twin.id);
  }
  const out = events
    .filter((e) => !absorbedInto.has(e.id))
    .map((e) => {
      const twins = taken.get(e);
      if (!twins) return e;
      const row = absorb(e, twins);
      const block = twins.map((t) => joinOf(t)!).reduce(unionWebTransferJoin, joinOf(e)!);
      return { ...row, canonical: { ...row.canonical!, webTransferJoin: block } };
    });
  return { events: out, absorbedInto };
}

/** A row past a limit lists only some of its requests: a count of pairs would mislead. */
const pastLimit = (b: WebTransferJoinBlock): boolean =>
  !b.complete &&
  (webJoinIdCount(b.keys) >= WEB_JOIN_IDS_MAX || Object.keys(b.keys).length >= WEB_JOIN_SERVERS_MAX);

interface GatewayRow {
  row: ForensicEvent;
  seen: Map<string, Set<string>>;
  /** Folded rows with a request of this row, and those of them that fold INTO it. */
  confirmedBy: ForensicEvent[];
  taken: ForensicEvent[];
}

/** The gateway rows by request; the earlier row has an ID that two of them list. */
function requestOwners(gateways: readonly GatewayRow[]): Map<string, GatewayRow> {
  const owners = new Map<string, GatewayRow>();
  for (const g of gateways)
    for (const { key } of pairKeys(joinOf(g.row)!)) if (!owners.has(key)) owners.set(key, g);
  return owners;
}

/** Fold one web server row, or say why it stays: the note's text, or undefined for no note. */
function foldOne(
  e: ForensicEvent,
  owners: ReadonlyMap<string, GatewayRow>,
): { into: GatewayRow } | { note?: string } {
  const block = joinOf(e)!;
  if (pastLimit(block)) return {};
  const idsOf = new Map<GatewayRow, string[]>();
  let paired = 0;
  for (const { key, id } of pairKeys(block)) {
    const owner = owners.get(key);
    if (!owner) continue;
    paired += 1;
    const ids = idsOf.get(owner);
    if (ids) ids.push(id);
    else idsOf.set(owner, [id]);
  }
  // All it lists is paired, yet it is not complete: how many requests it has is not known.
  if (!paired || (!block.complete && paired >= block.total)) return {};
  const computer = e.asset ?? "";
  const fits = [...idsOf.keys()].every((g) => g.seen.has(computer) || g.seen.size < WEB_JOIN_SERVERS_MAX);
  if (!block.complete || paired < block.total || !fits)
    return { note: `${paired} of ${plural(block.total)}, matched by request ID` };
  for (const [g, ids] of idsOf) {
    g.seen.set(computer, new Set([...(g.seen.get(computer) ?? []), ...ids]));
    g.confirmedBy.push(e);
  }
  // Most requests, then the earliest row, then the lowest ID.
  const [into] = [...idsOf].sort(([a, x], [b, y]) => y.length - x.length || byTimeThenId(a.row, b.row))[0];
  into.taken.push(e);
  return { into };
}

/** The gateway row as it reads after the fold; the same object when nothing changed. */
function finished({ row, seen, confirmedBy, taken }: GatewayRow): ForensicEvent {
  const seenBy = webJoinSeenBy(joinOf(row)!.keys, seen);
  if (!confirmedBy.length) return withSeen(row, seenBy);
  const folded = taken.length ? absorb(row, taken) : row;
  // A computer name the fold gave the row follows the logs, not their import order (#4300).
  const first = Object.keys(seenBy ?? {})
    .filter(Boolean)
    .sort()[0];
  const fromFold = !!folded.asset && Object.hasOwn(seenBy ?? {}, folded.asset);
  const base = fromFold && first !== folded.asset ? { ...folded, asset: first } : folded;
  // Every row the note is written on names the log it speaks of, also when the folded row went elsewhere.
  const all = [base, ...confirmedBy];
  return withSeen(
    {
      ...base,
      sources: uniq(all.flatMap((e) => e.sources ?? [])),
      sourceScreenshots: uniq(all.flatMap((e) => e.sourceScreenshots)),
    },
    seenBy,
  );
}

/** Fold the web server's file-transfer rows into the gateway's. Pure; rows it leaves are the same objects. */
export function foldWebTransfers(input: readonly ForensicEvent[]): Folded {
  if (!input.some(joinOf)) return { events: input as ForensicEvent[], absorbedInto: new Map() };
  const { events, absorbedInto } = foldTwins(input);
  const gateways = events
    .filter((e) => isSide(e, "gateway"))
    .sort(byTimeThenId)
    .map((row): GatewayRow => ({ row, seen: webJoinSeenMap(joinOf(row)!), confirmedBy: [], taken: [] }));
  const servers = events.filter((e) => isSide(e, "server")).sort(byTimeThenId);
  // Most merges have none left to pair: the gateway's requests are then not looked at.
  const owners = servers.length ? requestOwners(gateways) : new Map<string, GatewayRow>();
  const restated = new Map<ForensicEvent, ForensicEvent>();
  for (const e of servers) {
    const result = foldOne(e, owners);
    if ("into" in result) {
      absorbedInto.set(e.id, result.into.row.id);
      continue;
    }
    const description = withNote(e.description, GATEWAY_LOG_MARKER, GATEWAY_LOG_NOTE, result.note);
    if (description !== e.description) restated.set(e, { ...e, description });
  }
  for (const g of gateways) restated.set(g.row, finished(g));
  return {
    events: events.filter((e) => !absorbedInto.has(e.id)).map((e) => restated.get(e) ?? e),
    absorbedInto,
  };
}

/** `first` then `then`: where each absorbed row ends. */
function composed(first: ReadonlyMap<string, string>, then: ReadonlyMap<string, string>): Absorbed {
  if (!then.size) return new Map(first);
  const end = (id: string): string => {
    let at = id;
    for (let next = then.get(at); next !== undefined && next !== at; next = then.get(at)) at = next;
    return at;
  };
  const out: Absorbed = new Map([...first].map(([from, to]) => [from, end(to)]));
  for (const from of then.keys()) out.set(from, end(from));
  return out;
}

/**
 * Correlation, then the fold above. `absorbedInto` is both together; `correlated` is correlation's own part,
 * for a caller that places a merged row at its earliest member (the incremental merge).
 */
export function correlateWithTransfers(
  events: readonly ForensicEvent[],
  opts: CorrelateOptions = {},
): Folded & { correlated: ReadonlyMap<string, string> } {
  const first = correlateEventsTracked(events, opts);
  const then = foldWebTransfers(first.events);
  return {
    events: then.events,
    absorbedInto: composed(first.absorbedInto, then.absorbedInto),
    correlated: first.absorbedInto,
  };
}
