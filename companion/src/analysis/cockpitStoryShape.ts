import { eventAccounts } from "./eventAccounts.js";
import { canonicalHostName, resolveHost, type HostAliasIndex } from "./hostAlias.js";
import type { ForensicEvent } from "./stateTypes.js";

// The story's shape line (#1493): when the staged activity starts and ends, how long the attacker
// dwelt, and which hosts and accounts the chain touched, in the order it touched them. Derived from
// the SAME staged events the stage cards use (non-Info, tactic-mapped) — an Info row or an untagged
// row outside that window never widens the span. Forensic timeline only (CLAUDE.md §7).

// Hosts and accounts shown before the "(+N)"; the totals still count every distinct one.
export const STORY_SHAPE_LIMIT = 8;

export interface CockpitStoryShape {
  firstAt: string | null;
  lastAt: string | null;
  dwellMs: number | null;
  hosts: string[];
  hostsTotal: number;
  accounts: string[];
  accountsTotal: number;
}

export function parseTime(value: string | undefined): number | null {
  if (!value) return null;
  const time = Date.parse(value);
  return Number.isFinite(time) ? time : null;
}

// Timestamped events first, oldest first; undated events keep their timeline order at the end so
// they count and can be filtered to, but never decide a first-seen time.
export function chronological(events: readonly ForensicEvent[]): ForensicEvent[] {
  return events
    .map(decorateChronological)
    .sort(compareChronological)
    .map((item) => item.event);
}

// The two halves of chronological, exported so cockpitStoryYielding.ts sorts the same way (#3668).
// `index` is the event's place in the array being sorted: it breaks every tie, so the order is total.
export interface ChronologicalItem {
  event: ForensicEvent;
  index: number;
  time: number | null;
}

export function decorateChronological(event: ForensicEvent, index: number): ChronologicalItem {
  return { event, index, time: parseTime(event.timestamp) };
}

export function compareChronological(a: ChronologicalItem, b: ChronologicalItem): number {
  if (a.time === null || b.time === null)
    return Number(a.time === null) - Number(b.time === null) || a.index - b.index;
  return a.time - b.time || a.index - b.index;
}

interface Dated {
  at: string;
  time: number;
}

// The latest instant an event covers: its endTimestamp when an aggregated row carries one that is
// later than its start, otherwise its timestamp. An unparseable end never counts.
function eventEnd(event: ForensicEvent): Dated | null {
  const start = parseTime(event.timestamp);
  const end = parseTime(event.endTimestamp);
  if (end !== null && (start === null || end > start)) return { at: event.endTimestamp ?? "", time: end };
  return start === null ? null : { at: event.timestamp, time: start };
}

// The shape's per-event steps (#3668): span, hosts and accounts, fed the chronological events one at
// a time. deriveStoryShape runs them in one go; cockpitStoryYielding.ts runs the same steps in slices.
export interface StoryShapeAccumulator {
  add(event: ForensicEvent): void;
  finish(): CockpitStoryShape;
}

export function createStoryShapeAccumulator(aliasIndex?: HostAliasIndex): StoryShapeAccumulator {
  const span = createSpan();
  // One host per identity, shown as first seen (or by the merged name — see storyHostName).
  const hosts = new Map<string, string>();
  const accounts = new Map<string, string>();
  const hostValues = hostsOf(aliasIndex);
  const hostKeyOf = hostKey(aliasIndex);
  return {
    add(event) {
      addToSpan(span, event);
      touchValues(hosts, hostValues(event), hostKeyOf);
      touchValues(accounts, accountsOf(event), (value) => value);
    },
    finish() {
      const hostList = [...hosts.values()];
      const accountList = [...accounts.values()];
      return {
        ...spanOf(span),
        hosts: hostList.slice(0, STORY_SHAPE_LIMIT),
        hostsTotal: hostList.length,
        accounts: accountList.slice(0, STORY_SHAPE_LIMIT),
        accountsTotal: accountList.length,
      };
    },
  };
}

// `first` is the first dated event fed in (the earliest, as the feed is chronological); `last` the
// latest instant any event covers — on a tie the first one fed in keeps it.
interface SpanState {
  first: ForensicEvent | undefined;
  firstTime: number | null;
  last: Dated | null;
}

function createSpan(): SpanState {
  return { first: undefined, firstTime: null, last: null };
}

function addToSpan(span: SpanState, event: ForensicEvent): void {
  if (!span.first) {
    const time = parseTime(event.timestamp);
    if (time !== null) {
      span.first = event;
      span.firstTime = time;
    }
  }
  const end = eventEnd(event);
  if (end && (!span.last || end.time > span.last.time)) span.last = end;
}

function spanOf(span: SpanState): Pick<CockpitStoryShape, "firstAt" | "lastAt" | "dwellMs"> {
  const { first, firstTime, last } = span;
  if (!first || firstTime === null || !last) return { firstAt: null, lastAt: null, dwellMs: null };
  return { firstAt: first.timestamp, lastAt: last.at, dwellMs: last.time - firstTime };
}

// Distinct values in the order their first event appears; the feed is chronological, so this is
// first-touch order with undated events' values last. `keyOf` decides what counts as the same
// value; the first-seen spelling is the one kept.
function touchValues(
  seen: Map<string, string>,
  values: readonly string[],
  keyOf: (value: string) => string,
): void {
  for (const value of values) if (!seen.has(keyOf(value))) seen.set(keyOf(value), value);
}

// The host name the story shows for a raw asset spelling (#2066). Without an alias index it is the
// spelling as written. With one, a spelling that an analyst "Same host" merge or the fleet snapshot
// redirected shows the canonical name the analyst picked; an unredirected spelling keeps its own.
// Only evidence-linked aliases fold — never a short name onto an FQDN by first label (hostAlias.ts).
export function storyHostName(raw: string, aliasIndex?: HostAliasIndex): string {
  const host = raw.trim();
  if (!aliasIndex || !host) return host;
  const resolved = resolveHost(aliasIndex, host);
  return resolved === canonicalHostName(host) ? host : resolved;
}

function hostsOf(aliasIndex?: HostAliasIndex): (event: ForensicEvent) => string[] {
  return (event) => {
    const host = storyHostName(event.asset ?? "", aliasIndex);
    return host ? [host] : [];
  };
}

// What counts as one host. Case never matters ("DC01" is "dc01"); with an alias index every
// spelling the index links counts as its canonical name.
function hostKey(aliasIndex?: HostAliasIndex): (host: string) => string {
  return aliasIndex ? (host) => resolveHost(aliasIndex, host) : (host) => host.toLowerCase();
}

function accountsOf(event: ForensicEvent): readonly string[] {
  return eventAccounts(event); // #3664: read once per event, shared with the other panels
}

export function deriveStoryShape(
  events: readonly ForensicEvent[],
  aliasIndex?: HostAliasIndex,
): CockpitStoryShape {
  const acc = createStoryShapeAccumulator(aliasIndex);
  for (const event of chronological(events)) acc.add(event);
  return acc.finish();
}
