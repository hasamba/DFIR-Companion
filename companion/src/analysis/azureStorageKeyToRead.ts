// The key→read correlation half of #931 item 4: a storage-account shared-key listing
// (`storageAccounts/listKeys/action`, control-plane, from cloudActivityImport.ts) joined to a
// LATER account-key-authenticated operations on the same account (data-plane, from
// azureStorageLogImport.ts). Lives here — not in either importer — because the two records come
// from two separate uploads (an Activity Log export and a Storage diagnostic-log export): only a
// post-merge pass ever sees both.
//
// What one joined row establishes, and what it never claims:
//   - "a storage key was listed for this account at T; N account-key-authenticated read(s),
//     N write(s) and N delete(s) happened on the same account within the window after T" — temporal coexistence only;
//   - NEVER "the same actor did both" — SAS tokens are client-constructed with no audit trail,
//     and a listing's returned key may sit unused for the rest of the export while a DIFFERENT,
//     already-held key drives the reads. The row says so.
//   - only a SUCCESSFUL listing counts (a denied/failed attempt never retrieved a key);
//   - an operation joins the nearest PRECEDING successful listing only, never more than one — avoids
//     inflating a finding when two listings' windows overlap one operation;
//   - a row that folds several listings (#4175) opens a window after EACH of them and gives one joined
//     row; an operation, or a time bucket, that touches several of its windows is counted once;
//   - a row of an earlier merge whose operations are now counted on another row is removed (#4224, #4240).
//
// The numbers come from the "Storage account-key use" rows (azureStorageKeyUse.ts, #4155), which count
// every record of an import before any row cap. A case imported before those rows existed has only its
// operation rows; they are the fallback, and the row says so.

import { createHash } from "node:crypto";
import type { ForensicEvent } from "./stateTypes.js";
import { STORAGE_LOG_TALLIED_VERSION, type StorageKeyUseBlock } from "./canonicalStorageKeyUse.js";

// A local, small bound — aggKey.ts's boundedAggKey/boundedTextTo live in analysis/ingest, and this
// module is analysis/timeline (the layer stateMerge.ts's cross-import correlators live in);
// importing an ingest-layer helper from timeline is an upward import the architecture forbids.
// Same idea, inlined: a value under the cap passes through untouched, an over-long one keeps a
// digest of the full value in its tail.
function boundedText(text: string, max: number): string {
  if (text.length <= max) return text;
  const digest = createHash("sha256").update(text).digest("hex").slice(0, 16);
  return `${text.slice(0, max - 17)}#${digest}`;
}

export const STORAGE_KEY_USE_WINDOW_HOURS_DEFAULT = 24;
export const STORAGE_KEY_JOINS_MAX = 128;
const DESCRIPTION_MAX = 1_000; // the longest text with every note fits

function envInt(name: string, fallback: number): number {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

export function storageKeyUseWindowHours(): number {
  return envInt("DFIR_STORAGE_KEY_USE_WINDOW_HOURS", STORAGE_KEY_USE_WINDOW_HOURS_DEFAULT);
}

/** The bare storage-account name from either an ARM resourceId or the importer's own "acct/container/object" shape. */
function accountNameOf(resource: string): string {
  const arm = /storageaccounts\/([^/]+)/i.exec(resource ?? "");
  if (arm) return arm[1].toLowerCase();
  return (resource ?? "").split("/")[0]?.toLowerCase() ?? "";
}

function isSuccessfulKeyListing(e: ForensicEvent): boolean {
  return (
    e.canonical?.event.type === "storage-key-list" &&
    e.canonical.event.outcome === "success" &&
    !!e.canonical.cloud?.resource
  );
}

type OpCounts = [reads: number, writes: number, deletes: number];

/** A use row's block: every account-key operation of one import, by class and time (#4155). */
const keyUseOf = (e: ForensicEvent): StorageKeyUseBlock | undefined => e.canonical?.storageKeyUse;

/** An operation row of an import from before the use rows: the only count such a case has. */
function untalliedOp(e: ForensicEvent): 0 | 1 | 2 | null {
  const c = e.canonical;
  if (c?.event.type !== "storage-object-op" || c.event.outcome !== "success") return null;
  if (c.authentication?.mechanism !== "account-key" || !c.cloud?.resource) return null;
  if (c.producer?.mappingVersion === STORAGE_LOG_TALLIED_VERSION) return null;
  const category = /\(Storage(Read|Write|Delete)\)/i.exec(e.description)?.[1]?.toLowerCase();
  return category === "write" ? 1 : category === "delete" ? 2 : 0;
}

function ms(timestamp: string): number | null {
  const t = Date.parse(timestamp ?? "");
  return Number.isFinite(t) ? t : null;
}

/**
 * A row the join reads, or could once its outcome or resource is judged: every storage key listing,
 * every account-key use row and every account-key object op (#2539). A superset of the two predicates above; the incremental
 * merge reads every such row (mergeIndex.ts mergeLoadAlways).
 */
export function isStorageKeyJoinInput(e: ForensicEvent): boolean {
  const t = e.canonical?.event.type;
  return (
    t === "storage-key-list" ||
    t === "storage-key-use" ||
    (t === "storage-object-op" && e.canonical?.authentication?.mechanism === "account-key")
  );
}

/** The time after `from`, up to and including `to` (ms). */
interface Span {
  from: number;
  to: number;
}

/** One key-listing row and what its listings cover: spans in time order that do not touch. */
interface ListingRow {
  event: ForensicEvent;
  times: number[];
  spans: Span[];
  /** Another row's listing ends one of the spans: later operations are counted there. */
  cut: boolean;
  /** The time of that listing when it ends the last span. */
  next?: number;
}

interface StorageKeyJoin {
  account: string;
  listing: ListingRow;
  /** Operations surely inside the window, and with the buckets that straddle its edges. */
  atLeast: OpCounts;
  atMost: OpCounts;
  notes: string[];
}

interface AccountUse {
  blocks: StorageKeyUseBlock[];
  rows: { time: number; cls: 0 | 1 | 2; n: number }[];
}

const sum = (c: OpCounts): number => c[0] + c[1] + c[2];
const iso = (time: number): string => new Date(time).toISOString();

/** Listings this close are the records of one call, or one visit: the row names one time. */
const ONE_LISTING_MS = 60_000;
const severalListings = ({ times }: ListingRow): boolean =>
  times[times.length - 1] - times[0] > ONE_LISTING_MS;

/** When a row's listings were: the stored times, and the row's own first and last time. */
function listingTimes(e: ForensicEvent): number[] {
  const own = [ms(e.timestamp), ms(e.endTimestamp ?? "")].filter((t): t is number => t !== null);
  return [...new Set([...own, ...(e.canonical?.storageKeyListings?.times ?? [])])].sort((a, b) => a - b);
}

/** Gives the time after each listing of an account to that listing's row, up to the next one or the window. */
function assignSpans(rows: readonly ListingRow[], windowMs: number): void {
  const listings = rows
    .flatMap((row) => row.times.map((time) => ({ time, row })))
    .sort((a, b) => a.time - b.time);
  listings.forEach(({ time, row }, i) => {
    const next = listings[i + 1];
    const to = next ? Math.min(next.time, time + windowMs) : time + windowMs;
    const byOther = !!next && next.row !== row && next.time < time + windowMs;
    row.cut ||= byOther;
    row.next = byOther ? next.time : undefined;
    const last = row.spans[row.spans.length - 1];
    if (last?.to === time) last.to = to;
    else if (to > time) row.spans.push({ from: time, to });
  });
}

/** How the time from `start` to `end` lies to the spans. Two spans never touch, so inside means in one. */
function overlapOf(spans: readonly Span[], start: number, end: number): "none" | "part" | "inside" {
  let lo = 0;
  let hi = spans.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (spans[mid].to < start) lo = mid + 1;
    else hi = mid;
  }
  const span = spans[lo];
  if (!span || span.from >= end) return "none";
  return span.from < start && end <= span.to ? "inside" : "part";
}

/** The account's operations inside the spans, from its use rows and older rows. */
function countWithin(use: AccountUse, spans: readonly Span[]): { atLeast: OpCounts; atMost: OpCounts } {
  const atLeast: OpCounts = [0, 0, 0];
  const atMost: OpCounts = [0, 0, 0];
  for (const { width, buckets } of use.blocks)
    for (const [index, ...counts] of buckets) {
      const start = index * width;
      const overlap = overlapOf(spans, start, start + width - 1);
      if (overlap === "none") continue;
      counts.forEach((n, i) => {
        atMost[i] += n;
        if (overlap === "inside") atLeast[i] += n;
      });
    }
  for (const r of use.rows)
    if (overlapOf(spans, r.time, r.time) !== "none") {
      atLeast[r.cls] += r.n;
      atMost[r.cls] += r.n;
    }
  return { atLeast, atMost };
}

/** What makes the counts incomplete: older rows, a log that covers part of the window, undated records. */
function gapNotes(use: AccountUse, listing: ListingRow): string[] {
  const notes: string[] = [];
  const { event, spans } = listing;
  const after = spans[0].from;
  const until = spans[spans.length - 1].to;
  // A row folded before the times were stored (#4175).
  if (severalListings(listing) && (event.count ?? 1) > 2 && !event.canonical?.storageKeyListings)
    notes.push("only the first and the last listing time are known, so the numbers can be too low");
  if (use.rows.some((r) => overlapOf(spans, r.time, r.time) !== "none"))
    notes.push("counted from the kept rows of an earlier import, so the numbers can be incomplete");
  // Said of these imports only: one with no account-key operation has no use row to give its dates.
  const logged = use.blocks.flatMap((b) =>
    b.from === undefined || b.to === undefined ? [] : [b.from, b.to],
  );
  const dated = logged.length ? [...logged, ...use.rows.map((r) => r.time)] : [];
  const from = dated.reduce((a, t) => Math.min(a, t), Infinity);
  const to = dated.reduce((a, t) => Math.max(a, t), -Infinity);
  if (dated.length && (from > after || to < until))
    notes.push(
      `the imports that hold these operations cover this account only from ${iso(from)} to ${iso(to)}`,
    );
  const undated = use.blocks.reduce((n, b) => n + b.undated, 0);
  if (undated) notes.push(`${undated} operation(s) with no readable time are not counted`);
  return notes;
}

/** Whether these rows form any key → use join: exactly when correlateStorageKeyToRead adds a row (#2539). */
export function storageKeyJoinsForm(events: readonly ForensicEvent[]): boolean {
  return storageKeyJoins(events).length > 0;
}

function storageKeyJoins(events: readonly ForensicEvent[]): StorageKeyJoin[] {
  const windowMs = storageKeyUseWindowHours() * 3_600_000;
  const listingsByAccount = new Map<string, ListingRow[]>();
  const useByAccount = new Map<string, AccountUse>();
  const useOf = (account: string): AccountUse => {
    const use = useByAccount.get(account) ?? { blocks: [], rows: [] };
    useByAccount.set(account, use);
    return use;
  };
  for (const e of events) {
    const block = keyUseOf(e);
    if (block) {
      useOf(block.account).blocks.push(block);
      continue;
    }
    const time = ms(e.timestamp ?? "");
    if (time === null) continue;
    const cls = untalliedOp(e);
    const account = accountNameOf(e.canonical?.cloud?.resource ?? "");
    if (!account) continue;
    if (cls !== null) useOf(account).rows.push({ time, cls, n: e.count ?? 1 });
    else if (isSuccessfulKeyListing(e)) {
      const row: ListingRow = { event: e, times: listingTimes(e), spans: [], cut: false };
      const rows = listingsByAccount.get(account);
      if (rows) rows.push(row);
      else listingsByAccount.set(account, [row]);
    }
  }

  const joins: StorageKeyJoin[] = [];
  for (const [account, listings] of listingsByAccount) {
    const use = useByAccount.get(account);
    if (!use) continue;
    // Each operation belongs to the nearest PRECEDING listing whose window covers it, and only that one.
    assignSpans(listings, windowMs);
    for (const listing of listings) {
      const counts = countWithin(use, listing.spans);
      if (!sum(counts.atMost)) continue;
      joins.push({ account, listing, ...counts, notes: gapNotes(use, listing) });
    }
  }
  return joins;
}

/** "10", or "9–12" when a wide time bucket straddles an edge of the window. */
const range = (low: number, high: number): string => (low === high ? `${low}` : `${low}–${high}`);

/** Without milliseconds: the AI reads about the first 197 characters, and the counts must be in them. */
const toSecond = (time: number): string => iso(time).replace(/\.\d{3}Z$/, "Z");

/** Only the row of several listings says this; staleJoinRow reads it back from a stored row. */
const SEVERAL_TEXT = "more than once";

/** Which listing, how many operations and in what time. */
function factsOf({ account, listing, atLeast, atMost }: StorageKeyJoin): string {
  const [reads, writes, deletes] = atMost.map((n, i) => range(atLeast[i], n));
  const { event, times, cut, next } = listing;
  const window = `within ${storageKeyUseWindowHours()}h after`;
  if (severalListings(listing))
    return (
      `Storage key listed for ${account} ${SEVERAL_TEXT}, ${toSecond(times[0])} to ` +
      `${toSecond(times[times.length - 1])}; ${reads} account-key read(s), ${writes} write(s) and ` +
      `${deletes} delete(s) occurred on the same account ${window} a listing` +
      (cut ? " or before the next listing on another row" : "")
    );
  return (
    `Storage key listed for ${account} at ${event.timestamp}; ${reads} account-key-authenticated ` +
    `read(s), ${writes} write(s) and ${deletes} delete(s) occurred on the same account ` +
    (next === undefined ? window : `before the next key listing at ${iso(next)}`)
  );
}

const SAS_NOTE =
  "Operations signed with a SAS are not counted here; SAS reads are in the read summaries, by caller address.";

const JOIN_ID = "storage-key-to-read";
const OMITTED_ID = `${JOIN_ID}-omitted`;

/** Whether a time of `times` lies from one of `starts` up to one window after it. Both are in time order. */
function anyInWindow(starts: readonly number[], times: readonly number[], windowMs: number): boolean {
  let i = 0;
  for (const start of starts) {
    while (i < times.length && times[i] < start) i++;
    if (i === times.length) return false;
    if (times[i] <= start + windowMs) return true;
  }
  return false;
}

const inOrder = (times: Iterable<number>): number[] => [...new Set(times)].sort((a, b) => a - b);

/** The times of each successful listing row, by account: also of the rows that join nothing now. */
function listingTimesByAccount(events: readonly ForensicEvent[]): Map<string, number[][]> {
  const byAccount = new Map<string, number[][]>();
  for (const e of events) {
    if (!isSuccessfulKeyListing(e)) continue;
    const account = accountNameOf(e.canonical?.cloud?.resource ?? "");
    const rows = byAccount.get(account);
    if (rows) rows.push(listingTimes(e));
    else byAccount.set(account, [listingTimes(e)]);
  }
  return byAccount;
}

/**
 * The rows of an earlier merge that are no longer true (#4224): the line about hidden rows, and a row
 * with a joined listing of its account inside a window after one of its listings, which now holds its
 * operations. A stored row has only its first listing time; the others come from the key-listing row it
 * was made from (#4240). They are read only when its text says that it covers several listings: v0.51.0
 * counted after the first listing alone, and never said so. Any other row stays: a case from before the
 * use rows may no longer hold the operations to make it again.
 */
function staleJoinRow(
  events: readonly ForensicEvent[],
  joins: readonly StorageKeyJoin[],
): (e: ForensicEvent) => boolean {
  const windowMs = storageKeyUseWindowHours() * 3_600_000;
  const listed = listingTimesByAccount(events);
  const joinedTimes = new Map<string, number[]>();
  for (const { account, listing } of joins) {
    const times = joinedTimes.get(account) ?? [];
    listing.times.forEach((t) => times.push(t));
    joinedTimes.set(account, times);
  }
  joinedTimes.forEach((times, account) => joinedTimes.set(account, inOrder(times)));
  return (e) => {
    if (e.id === OMITTED_ID) return true;
    if (!e.id.startsWith(`${JOIN_ID}|`)) return false;
    const account = e.id.split("|")[1];
    const time = ms(e.timestamp);
    const times = joinedTimes.get(account);
    if (time === null || !times) return false;
    const own = e.description.includes(SEVERAL_TEXT)
      ? (listed.get(account) ?? []).filter((row) => row.includes(time)).flat()
      : [];
    return anyInWindow(inOrder([time, ...own]), times, windowMs);
  };
}

export function correlateStorageKeyToRead(events: readonly ForensicEvent[]): ForensicEvent[] {
  const joins = storageKeyJoins(events);
  if (joins.length === 0) return events as ForensicEvent[];

  joins.sort((a, b) => a.listing.times[0] - b.listing.times[0]);
  const kept = joins.slice(0, STORAGE_KEY_JOINS_MAX);
  const overflow = joins.length - kept.length;

  const sameId = new Map<string, number>(); // two callers' first listings can have one time
  const rows: ForensicEvent[] = kept.map((join) => {
    const { timestamp } = join.listing.event;
    const description = boundedText(
      `${factsOf(join)} — temporal coexistence only, never proof the same actor used the listed key. ` +
        SAS_NOTE +
        join.notes.map((n) => ` [${n}]`).join(""),
      DESCRIPTION_MAX,
    );
    const key = boundedText(`${JOIN_ID}|${join.account}|${timestamp}`, 390);
    const nth = (sameId.get(key) ?? 0) + 1;
    sameId.set(key, nth);
    return {
      id: nth === 1 ? key : `${key}|${nth}`,
      timestamp,
      description,
      severity: "Medium",
      mitreTechniques: ["T1552.001"],
      relatedFindingIds: [],
      sourceScreenshots: [],
      sources: ["Azure Storage Logs"],
      count: sum(join.atMost), // reads, writes and deletes together
    };
  });
  if (overflow > 0) {
    rows.push({
      id: OMITTED_ID,
      timestamp: "",
      description: `${overflow} further storage key→use join(s) beyond the ${STORAGE_KEY_JOINS_MAX} reported — not shown`,
      severity: "Low",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      sources: ["Azure Storage Logs"],
    });
  }

  const replacedIds = new Set(rows.map((r) => r.id));
  const stale = staleJoinRow(events, joins);
  return [...events.filter((e) => !replacedIds.has(e.id) && !stale(e)), ...rows];
}
