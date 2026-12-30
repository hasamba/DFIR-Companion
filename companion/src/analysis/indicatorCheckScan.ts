// The one pass of the indicator check (#4385): every forensic row, then every super-timeline row,
// once, whatever the list size. Analyst-pressed and deterministic: it calls no AI and writes to
// neither timeline (ARCHITECTURE.md, "The forensic / super-timeline boundary").

import type { ForensicEvent } from "./stateTypes.js";
import type { IndicatorValue } from "./indicatorList.js";
import { compileMatcher, type RowHit, type RowMatcher } from "./indicatorMatcher.js";
import { isLabProduced } from "./labIntel.js";

/** Rows matched between two turns of the event loop, so a large case blocks no other request. */
const ROWS_PER_TURN = 200;
export const HOSTS_KEPT = 50;
export const IDS_ALWAYS_KEPT = 20;
export const IDS_KEPT = 500;
export const IDS_RUN_BUDGET = 100_000;

export interface ValueTally {
  rows: number;
  occurrences: number;
  forensicRows: number;
  superOnlyRows: number;
  labRows: number;
  subdomainRows: number;
  undatedRows: number;
  aggregatedRows: number;
  hosts: string[];
  moreHosts: boolean;
  firstSeen?: string;
  lastSeen?: string;
  forensicIds: string[];
  superIds: string[];
}

export interface IndicatorRows {
  forensic(caseId: string): AsyncIterable<ForensicEvent[]>;
  superTimeline(caseId: string): AsyncIterable<ForensicEvent[]>;
  inForensic(caseId: string, ids: readonly string[]): Promise<Set<string>>;
  /** The forensic rows that hold these ids. */
  forensicCopies(caseId: string, ids: readonly string[]): Promise<ForensicEvent[]>;
}

export interface ScanInput {
  caseId: string;
  values: readonly IndicatorValue[];
  rows: IndicatorRows;
  /** Event id -> list positions whose case IOC was extracted from that event. */
  linked?: ReadonlyMap<string, readonly number[]>;
  signal?: AbortSignal;
  /** Rows handled so far, a forensic row's super-timeline copy counted again. */
  onProgress?: (rowsRead: number) => void;
}

export interface ScanOutcome {
  cancelled: boolean;
  rowsForensic: number;
  /** Super-timeline rows with no forensic copy. */
  rowsSuperOnly: number;
  tallies: ValueTally[];
}

const emptyTally = (): ValueTally => ({
  rows: 0,
  occurrences: 0,
  forensicRows: 0,
  superOnlyRows: 0,
  labRows: 0,
  subdomainRows: 0,
  undatedRows: 0,
  aggregatedRows: 0,
  hosts: [],
  moreHosts: false,
  forensicIds: [],
  superIds: [],
});

const timeOf = (text: string | undefined): number => (text ? Date.parse(text) : Number.NaN);

/** The accumulators of one run. Its size grows with the list, never with the rows. */
class Tallies {
  readonly list: ValueTally[];
  private readonly hostSets: Set<string>[];
  private budget = IDS_RUN_BUDGET;

  constructor(size: number) {
    this.list = Array.from({ length: size }, emptyTally);
    this.hostSets = Array.from({ length: size }, () => new Set<string>());
  }

  add(event: ForensicEvent, hit: RowHit, forensic: boolean): void {
    const t = this.list[hit.index];
    t.rows++;
    t.occurrences += event.count ?? 1;
    if (forensic) t.forensicRows++;
    else t.superOnlyRows++;
    if (isLabProduced(event)) t.labRows++;
    if (hit.subdomain) t.subdomainRows++;
    if ((event.count ?? 1) > 1) t.aggregatedRows++;
    this.addHost(hit.index, event.asset);
    this.addTimes(t, event);
    this.addId(t, event.id, forensic ? t.forensicIds : t.superIds);
  }

  private addHost(index: number, asset: string | undefined): void {
    if (!asset) return;
    const seen = this.hostSets[index];
    if (seen.has(asset)) return;
    if (seen.size >= HOSTS_KEPT) {
      this.list[index].moreHosts = true;
      return;
    }
    seen.add(asset);
    this.list[index].hosts.push(asset);
  }

  private addTimes(t: ValueTally, event: ForensicEvent): void {
    const start = timeOf(event.timestamp);
    if (Number.isNaN(start)) {
      t.undatedRows++;
      return;
    }
    const end = timeOf(event.endTimestamp);
    const last = end > start ? event.endTimestamp! : event.timestamp;
    if (!t.firstSeen || start < timeOf(t.firstSeen)) t.firstSeen = event.timestamp;
    if (!t.lastSeen || timeOf(last) > timeOf(t.lastSeen)) t.lastSeen = last;
  }

  private addId(t: ValueTally, id: string, into: string[]): void {
    const held = t.forensicIds.length + t.superIds.length;
    if (held >= IDS_ALWAYS_KEPT) {
      if (held >= IDS_KEPT || this.budget <= 0) return;
      this.budget--;
    }
    into.push(id);
  }
}

interface Pass {
  input: ScanInput;
  match: RowMatcher;
  tallies: Tallies;
  rowsForensic: number;
  rowsSuperOnly: number;
}

function hitsOf(pass: Pass, event: ForensicEvent): RowHit[] {
  const hits = pass.match(event);
  const linked = pass.input.linked?.get(event.id);
  if (!linked) return hits;
  const have = new Set(hits.map((h) => h.index));
  return [...hits, ...linked.filter((i) => !have.has(i)).map((index) => ({ index, subdomain: false }))];
}

function forensicPage(pass: Pass, batch: readonly ForensicEvent[]): void {
  for (const event of batch) {
    pass.rowsForensic++;
    for (const hit of hitsOf(pass, event)) pass.tallies.add(event, hit, true);
  }
}

interface Matched {
  event: ForensicEvent;
  hits: RowHit[];
}

/** Rows that matched and have a forensic copy. Counts every other match of the slice at once. */
function superSlice(pass: Pass, batch: readonly ForensicEvent[], forensic: ReadonlySet<string>): Matched[] {
  const copied: Matched[] = [];
  for (const event of batch) {
    const isForensic = forensic.has(event.id);
    if (!isForensic) pass.rowsSuperOnly++;
    const hits = hitsOf(pass, event);
    if (!hits.length) continue;
    if (isForensic) copied.push({ event, hits });
    else for (const hit of hits) pass.tallies.add(event, hit, false);
  }
  return copied;
}

/**
 * The super-timeline copy of a forensic row adds only the values the forensic copy did not hold. The
 * copies are read again here and matched again, so nothing is kept per row between the two passes.
 */
async function addCopied(pass: Pass, matched: readonly Matched[]): Promise<void> {
  if (!matched.length) return;
  const { rows, caseId } = pass.input;
  const counted = new Map<string, Set<number>>();
  const copies = await rows.forensicCopies(
    caseId,
    matched.map((m) => m.event.id),
  );
  for (const copy of copies) {
    const held = counted.get(copy.id) ?? new Set<number>();
    for (const hit of hitsOf(pass, copy)) held.add(hit.index);
    counted.set(copy.id, held);
  }
  for (const { event, hits } of matched) {
    const done = counted.get(event.id);
    for (const hit of hits) if (!done?.has(hit.index)) pass.tallies.add(event, hit, true);
  }
}

const nextTurn = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

function* slices(page: readonly ForensicEvent[]): Generator<readonly ForensicEvent[]> {
  for (let from = 0; from < page.length; from += ROWS_PER_TURN) yield page.slice(from, from + ROWS_PER_TURN);
}

/** Both passes, checking Cancel between pages. */
async function readRows(pass: Pass): Promise<boolean> {
  const { rows, caseId, signal, onProgress } = pass.input;
  let read = 0;
  const report = (batch: readonly ForensicEvent[]): void => onProgress?.((read += batch.length));
  if (signal?.aborted) return true;
  for await (const page of rows.forensic(caseId))
    for (const batch of slices(page)) {
      if (signal?.aborted) return true;
      forensicPage(pass, batch);
      report(batch);
      await nextTurn();
    }
  for await (const page of rows.superTimeline(caseId)) {
    // A forensic row is one row however many stores hold it; only the rest are "super-timeline only".
    const forensic = await rows.inForensic(
      caseId,
      page.map((e) => e.id),
    );
    for (const batch of slices(page)) {
      if (signal?.aborted) return true;
      await addCopied(pass, superSlice(pass, batch, forensic));
      report(batch);
      await nextTurn();
    }
  }
  return signal?.aborted === true;
}

export async function scanIndicators(input: ScanInput): Promise<ScanOutcome> {
  const pass: Pass = {
    input,
    match: compileMatcher(input.values),
    tallies: new Tallies(input.values.length),
    rowsForensic: 0,
    rowsSuperOnly: 0,
  };
  const cancelled = await readRows(pass);
  return {
    cancelled,
    rowsForensic: pass.rowsForensic,
    rowsSuperOnly: pass.rowsSuperOnly,
    tallies: pass.tallies.list,
  };
}
