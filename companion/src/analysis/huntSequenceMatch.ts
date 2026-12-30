/**
 * Ordered hunt matching (#4387): which rows form "A, then B, then C" for one shared key within a time
 * limit. Pure: it takes compact candidates and returns chains, whatever order the rows arrive in.
 *
 * One chain per (row matching the last step, key), built from the closest earlier rows. A grouped row
 * covers `startMs`..`endMs`; an earlier step is read at min(its end, the next step's time).
 */

export interface SequenceRow {
  id: string;
  /** Corrected start time; null = no usable time, so the row cannot be ordered. */
  startMs: number | null;
  /** Corrected end time of a grouped row, else equal to `startMs`. */
  endMs: number;
  keys: readonly string[];
  /** Bit i: the row matches step i. */
  stepBits: number;
  /** Bit i: the row matches the filter no row may match between step i and step i + 1. */
  gapBits: number;
  yearInferred: boolean;
}

export interface SequenceChainStep {
  id: string;
  /** The row's instant used by the chain: its start, or its end for a grouped later-step row. */
  atMs: number;
  /** Time since the previous step; absent on the first. */
  gapMs?: number;
}

export interface SequenceChain {
  key: string;
  spanMs: number;
  flags: string[];
  steps: SequenceChainStep[];
}

export interface SequenceMatchOptions {
  steps: number;
  withinMs: number;
  /** How many chains to keep (all are counted). */
  limit: number;
  checkRuntime: () => void;
  /** Stops the run: more open chains for one key than are kept, so a result could miss one. */
  tooManyOpen: () => never;
}

export const ORDER_UNKNOWN = "order unknown";
const RANGE_ROW = "row covers a time range; gap not exact";
const YEAR_GUESSED = "year guessed";
const BLOCKED_RANGE = "a grouped excluded row covers this gap";

/** Open chains kept per key and step. Ordinary rows need a handful; only nested grouped rows need more. */
export const MAX_OPEN_CHAINS = 200;
const CHECK_EVERY = 5_000;

interface Node {
  row: SequenceRow;
  at: number;
  gap?: number;
  marks: readonly string[];
  prev: Node | null;
}

/** A chain so far. `first` is the time the window starts (for step 1: the latest it could start). */
interface Partial {
  first: number;
  ids: readonly string[];
  node: Node;
}

interface Instant {
  id: string;
  at: number;
}

/** The excluded-filter rows seen for one key and one gap. */
interface Blockers {
  earlier: Instant[];
  now: Instant[];
  ranges: SequenceRow[];
}

interface KeyState {
  partials: Partial[][];
  blockers: Blockers[];
  emitted: Set<string>;
}

interface Arrival {
  row: SequenceRow;
  at: number;
  start: boolean;
}

function arrivals(rows: readonly SequenceRow[]): Arrival[] {
  const out: Arrival[] = [];
  for (const row of rows) {
    if (row.startMs === null || !row.keys.length) continue;
    out.push({ row, at: row.startMs, start: true });
    if (row.endMs > row.startMs) out.push({ row, at: row.endMs, start: false });
  }
  return out.sort((a, b) => a.at - b.at || (a.row.id < b.row.id ? -1 : a.row.id > b.row.id ? 1 : 0));
}

function keyState(states: Map<string, KeyState>, key: string, steps: number): KeyState {
  let state = states.get(key);
  if (!state) {
    state = {
      partials: Array.from({ length: steps - 1 }, () => []),
      blockers: Array.from({ length: steps - 1 }, () => ({ earlier: [], now: [], ranges: [] })),
      emitted: new Set(),
    };
    states.set(key, state);
  }
  return state;
}

/** The marks an excluded-filter row leaves on a gap, or null when one falls inside it. */
function gapMarks(blockers: Blockers, from: number, to: number, used: readonly string[]): string[] | null {
  const free = (id: string): boolean => !used.includes(id);
  const latest = [...blockers.earlier].reverse().find((item) => free(item.id));
  if (latest && latest.at > from) return null;
  const onEdge = latest?.at === from || blockers.now.some((item) => free(item.id));
  const covered = to > from && blockers.ranges.some((r) => free(r.id) && r.startMs! <= from && r.endMs >= to);
  return [...(onEdge ? [ORDER_UNKNOWN] : []), ...(covered ? [BLOCKED_RANGE] : [])];
}

function extend(
  state: KeyState,
  step: number,
  from: Partial,
  arrival: Arrival,
  withinMs: number,
): Partial | null {
  const { row, at } = arrival;
  const prev = from.node.row;
  if (from.ids.includes(row.id) || at < from.node.at) return null;
  const depart = Math.min(prev.endMs, at);
  const first = step === 1 ? depart : from.first;
  if (at - first > withinMs) return null;
  const marks = gapMarks(state.blockers[step - 1], depart, at, [prev.id, row.id]);
  if (!marks) return null;
  if (prev.endMs === at && !marks.includes(ORDER_UNKNOWN)) marks.push(ORDER_UNKNOWN);
  return { first, ids: [...from.ids, row.id], node: { row, at, gap: at - depart, marks, prev: from.node } };
}

/** Best first: the latest window start, then the rows closest to the next step. */
function closestFirst(a: Partial, b: Partial, at: number): number {
  const depart = (p: Partial): number => Math.min(p.node.row.endMs, at);
  const first = (p: Partial): number => (p.node.prev ? p.first : depart(p));
  return first(b) - first(a) || depart(b) - depart(a) || b.node.at - a.node.at;
}

/**
 * True when some better partial can stand in for `candidate` whatever rows the later steps use. Better
 * means starting and ending no earlier; `left` later rows can spoil at most `left` disjoint ones.
 */
function redundant(candidate: Partial, kept: readonly Partial[], left: number): boolean {
  const taken = new Set<string>();
  let disjoint = 0;
  for (const other of kept) {
    if (other.first < candidate.first || other.node.row.endMs < candidate.node.row.endMs) continue;
    const own = other.ids.filter((id) => !candidate.ids.includes(id));
    if (!own.length) return true;
    if (own.some((id) => taken.has(id))) continue;
    own.forEach((id) => taken.add(id));
    if (++disjoint > left) return true;
  }
  return false;
}

/** Best partials first, without the ones a later row can never need. */
function prune(partials: readonly Partial[], options: SequenceMatchOptions): Partial[] {
  const sorted = [...partials].sort(
    (a, b) => b.first - a.first || b.node.row.endMs - a.node.row.endMs || b.node.at - a.node.at,
  );
  const kept: Partial[] = [];
  for (const candidate of sorted) {
    if (redundant(candidate, kept, options.steps - candidate.ids.length)) continue;
    if (kept.length >= MAX_OPEN_CHAINS) options.tooManyOpen();
    kept.push(candidate);
  }
  return kept;
}

function toChain(key: string, last: Partial): SequenceChain {
  const nodes: Node[] = [];
  for (let node: Node | null = last.node; node; node = node.prev) nodes.unshift(node);
  const flags = new Set(nodes.flatMap((node) => node.marks));
  if (nodes.some((node) => node.row.endMs > node.row.startMs!)) flags.add(RANGE_ROW);
  if (nodes.some((node) => node.row.yearInferred)) flags.add(YEAR_GUESSED);
  return {
    key,
    spanMs: last.node.at - last.first,
    flags: [...flags],
    steps: nodes.map((node) => ({
      id: node.row.id,
      atMs: node.at,
      ...(node.gap === undefined ? {} : { gapMs: node.gap }),
    })),
  };
}

/** Rows of one instant that match step `step`; returns the chains completed when it is the last. */
function advance(
  states: Map<string, KeyState>,
  group: readonly Arrival[],
  step: number,
  options: SequenceMatchOptions,
): SequenceChain[] {
  const completed: SequenceChain[] = [];
  const last = step === options.steps - 1;
  for (const [index, arrival] of group.entries()) {
    // A file of date-only rows puts very many rows on one instant.
    if (index % CHECK_EVERY === CHECK_EVERY - 1) options.checkRuntime();
    const { row, at } = arrival;
    // The first step is read at the row's start: its end is the `min` taken by the next step.
    if (!(row.stepBits & (1 << step)) || (step === 0 && !arrival.start)) continue;
    for (const key of row.keys) {
      const state = keyState(states, key, options.steps);
      if (step === 0) {
        const node: Node = { row, at, marks: [], prev: null };
        const live = state.partials[0].filter((p) => p.first >= at - options.withinMs);
        state.partials[0] = prune([...live, { first: row.endMs, ids: [row.id], node }], options);
        continue;
      }
      if (last && state.emitted.has(row.id)) continue;
      const live = state.partials[step - 1].filter((p) => p.first >= at - options.withinMs);
      state.partials[step - 1] = live;
      const found = [...live]
        .sort((a, b) => closestFirst(a, b, at))
        .flatMap((from) => extend(state, step, from, arrival, options.withinMs) ?? []);
      if (!found.length) continue;
      if (last) {
        state.emitted.add(row.id);
        completed.push(toChain(key, found[0]));
      } else {
        const open = state.partials[step].filter((p) => p.first >= at - options.withinMs);
        state.partials[step] = prune([...open, ...found], options);
      }
    }
  }
  return completed;
}

/**
 * Adds a range that starts now. A chain gap can own at most two of these rows, so a range is of no use
 * once three others that started no later also end no earlier.
 */
function addRange(ranges: readonly SequenceRow[], row: SequenceRow, at: number): SequenceRow[] {
  const live = ranges.filter((range) => range.endMs >= at);
  return live.filter((range) => range.endMs >= row.endMs).length >= 3 ? live : [...live, row];
}

/** Note this instant's excluded-filter rows, so a chain can see one that sits on its edge. */
function openBlockers(states: Map<string, KeyState>, group: readonly Arrival[], steps: number): Blockers[] {
  const touched: Blockers[] = [];
  for (const { row, at, start } of group) {
    if (!row.gapBits) continue;
    for (const key of row.keys) {
      const state = keyState(states, key, steps);
      state.blockers.forEach((blockers, gap) => {
        if (!(row.gapBits & (1 << gap))) return;
        blockers.now.push({ id: row.id, at });
        if (start && row.endMs > at) blockers.ranges = addRange(blockers.ranges, row, at);
        touched.push(blockers);
      });
    }
  }
  return touched;
}

/** Move this instant's excluded rows behind us: the latest three distinct rows are all a gap needs. */
function closeBlockers(touched: readonly Blockers[]): void {
  for (const blockers of touched) {
    for (const item of blockers.now) {
      blockers.earlier = [...blockers.earlier.filter((old) => old.id !== item.id), item].slice(-3);
    }
    blockers.now = [];
  }
}

export function matchSequence(
  rows: readonly SequenceRow[],
  options: SequenceMatchOptions,
): { chains: SequenceChain[]; total: number } {
  const events = arrivals(rows);
  const states = new Map<string, KeyState>();
  const chains: SequenceChain[] = [];
  let total = 0;
  let checkAt = 0;
  for (let from = 0, to = 0; from < events.length; from = to) {
    while (to < events.length && events[to].at === events[from].at) to++;
    if (from >= checkAt) {
      options.checkRuntime();
      checkAt = from + CHECK_EVERY;
    }
    const group = events.slice(from, to);
    const touched = openBlockers(states, group, options.steps);
    for (let step = 0; step < options.steps; step++) {
      for (const chain of advance(states, group, step, options)) {
        total++;
        if (chains.length < options.limit) chains.push(chain);
      }
    }
    closeBlockers(touched);
  }
  return { chains, total };
}
