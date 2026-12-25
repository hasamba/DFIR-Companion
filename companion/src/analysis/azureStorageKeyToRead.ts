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
//     inflating a finding when two listings' windows overlap one operation.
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

interface StorageKeyJoin {
  account: string;
  listing: ForensicEvent;
  /** A later listing of the same account inside the window: its operations are counted there. */
  next?: string;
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

/** The account's operations after `after` and up to `until`, from its use rows and older rows. */
function countBetween(
  use: AccountUse,
  after: number,
  until: number,
): { atLeast: OpCounts; atMost: OpCounts } {
  const atLeast: OpCounts = [0, 0, 0];
  const atMost: OpCounts = [0, 0, 0];
  for (const { width, buckets } of use.blocks)
    for (const [index, ...counts] of buckets) {
      const start = index * width;
      const end = start + width - 1;
      if (end <= after || start > until) continue;
      const inside = start > after && end <= until;
      counts.forEach((n, i) => {
        atMost[i] += n;
        if (inside) atLeast[i] += n;
      });
    }
  for (const r of use.rows)
    if (r.time > after && r.time <= until) {
      atLeast[r.cls] += r.n;
      atMost[r.cls] += r.n;
    }
  return { atLeast, atMost };
}

/** What makes the counts incomplete: older rows, a log that covers part of the window, undated records. */
function gapNotes(use: AccountUse, after: number, until: number): string[] {
  const notes: string[] = [];
  if (use.rows.some((r) => r.time > after && r.time <= until))
    notes.push("counted from the kept rows of an earlier import, so the numbers can be incomplete");
  // Said of these imports only: one with no account-key operation has no use row to give its dates.
  const spans = use.blocks.flatMap((b) => (b.from === undefined || b.to === undefined ? [] : [b.from, b.to]));
  const dated = spans.length ? [...spans, ...use.rows.map((r) => r.time)] : [];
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
  const listingsByAccount = new Map<string, { time: number; event: ForensicEvent }[]>();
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
    else if (isSuccessfulKeyListing(e))
      listingsByAccount.set(account, [...(listingsByAccount.get(account) ?? []), { time, event: e }]);
  }

  const joins: StorageKeyJoin[] = [];
  for (const [account, unsorted] of listingsByAccount) {
    const use = useByAccount.get(account);
    if (!use) continue;
    const listings = [...unsorted].sort((a, b) => a.time - b.time);
    listings.forEach((l, i) => {
      // Each operation belongs to the nearest PRECEDING listing whose window covers it, and only that one.
      const next = listings[i + 1];
      const cut = !!next && next.time < l.time + windowMs;
      const until = cut ? next.time : l.time + windowMs;
      const counts = countBetween(use, l.time, until);
      if (!sum(counts.atMost)) return;
      joins.push({
        account,
        listing: l.event,
        ...(cut ? { next: next.event.timestamp } : {}),
        ...counts,
        notes: gapNotes(use, l.time, until),
      });
    });
  }
  return joins;
}

/** "10", or "9–12" when a wide time bucket straddles an edge of the window. */
const range = (low: number, high: number): string => (low === high ? `${low}` : `${low}–${high}`);

export function correlateStorageKeyToRead(events: readonly ForensicEvent[]): ForensicEvent[] {
  const joins = storageKeyJoins(events);
  if (joins.length === 0) return events as ForensicEvent[];

  joins.sort((a, b) => (ms(a.listing.timestamp) ?? 0) - (ms(b.listing.timestamp) ?? 0));
  const kept = joins.slice(0, STORAGE_KEY_JOINS_MAX);
  const overflow = joins.length - kept.length;

  const rows: ForensicEvent[] = kept.map(({ account, listing, next, atLeast, atMost, notes }) => {
    const [reads, writes, deletes] = atMost.map((n, i) => range(atLeast[i], n));
    const window = next
      ? `before the next key listing at ${next}`
      : `within ${storageKeyUseWindowHours()}h after`;
    const description = boundedText(
      `Storage key listed for ${account} at ${listing.timestamp}; ${reads} account-key-authenticated ` +
        `read(s), ${writes} write(s) and ${deletes} delete(s) occurred on the same account ${window} — ` +
        `temporal coexistence only, never proof the same actor used the listed key` +
        notes.map((n) => ` [${n}]`).join(""),
      800,
    );
    const id = boundedText(`storage-key-to-read|${account}|${listing.timestamp}`, 400);
    return {
      id,
      timestamp: listing.timestamp,
      description,
      severity: "Medium",
      mitreTechniques: ["T1552.001"],
      relatedFindingIds: [],
      sourceScreenshots: [],
      sources: ["Azure Storage Logs"],
      count: sum(atMost), // reads, writes and deletes together
    };
  });
  if (overflow > 0) {
    rows.push({
      id: "storage-key-to-read-omitted",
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
  return [...events.filter((e) => !replacedIds.has(e.id)), ...rows];
}
