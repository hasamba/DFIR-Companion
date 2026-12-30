/**
 * Ordered hunt (#4387): scan the rows any step or excluded filter matches, keep only a compact
 * candidate per row, correct host clocks, match the chains and read back the rows of the shown ones.
 * The rows may be super-timeline rows: nothing here promotes them, and no AI path imports this.
 */
import { alignmentOffsets, offsetOf, skewKeyer, type AlignmentState, type SkewKeyer } from "./clockSkew.js";
import type { HuntEventPage, HuntIndexedPlan } from "./huntQueryExecutor.js";
import { readHuntField } from "./huntQueryFields.js";
import type { HuntExpression, HuntSequence, ParsedHuntQuery } from "./huntQueryTypes.js";
import { matchSequence, type SequenceChain, type SequenceRow } from "./huntSequenceMatch.js";
import type { ForensicEvent } from "./stateTypes.js";

/** The case's clock decision and the hosts the keyer must know about. */
export interface HuntSequenceClock extends AlignmentState {
  hosts: readonly string[];
  distinctBareHosts?: ReadonlySet<string>;
}

export interface HuntChainStep {
  eventId: string;
  /** The instant the chain used: for a grouped later row this can be its end. */
  time: string;
  /** The time the row recorded, when a clock correction moved it. */
  recordedTime?: string;
  gapMs?: number;
  count?: number;
  /** What a grouped row covers. */
  startTime?: string;
  endTime?: string;
}

export interface HuntChain {
  key: string;
  spanMs: number;
  flags: string[];
  steps: HuntChainStep[];
}

export interface HuntSequenceDeps {
  /** One plan per filter: the steps, then the excluded filters (huntExpressions order). */
  plans: readonly HuntIndexedPlan[];
  readPage(plan: HuntIndexedPlan, cursor: number | null): Promise<HuntEventPage>;
  matches(expression: HuntExpression, event: ForensicEvent): boolean;
  hydrate(ids: readonly string[]): Promise<ForensicEvent[]>;
  checkRuntime(): void;
  rowsRead(): number;
  tooMany(step: number): never;
  tooManyOpen(): never;
  maxCandidates: number;
  chainLimit: number;
  clock?: HuntSequenceClock;
}

export interface HuntSequenceResult {
  chains: HuntChain[];
  events: ForensicEvent[];
  matched: number;
  truncated: boolean;
  notes: string[];
}

interface Candidate {
  id: string;
  startMs: number | null;
  endMs: number;
  values: string[];
  asset?: string;
  stepBits: number;
  gapBits: number;
  yearInferred: boolean;
}

const MAX_KEYS_PER_ROW = 16;
const HYDRATE_BATCH = 100;

function bitsOf(
  filters: readonly (HuntExpression | null)[],
  event: ForensicEvent,
  matches: HuntSequenceDeps["matches"],
): number {
  return filters.reduce(
    (bits, filter, index) => (filter && matches(filter, event) ? bits | (1 << index) : bits),
    0,
  );
}

function keyValues(event: ForensicEvent, field: string): string[] {
  const read = readHuntField(event, field);
  const values = (Array.isArray(read) ? read : [read])
    .filter((value) => value !== null && value !== undefined)
    .map((value) => String(value).trim())
    .filter(Boolean);
  return [...new Set(values)].slice(0, MAX_KEYS_PER_ROW);
}

function toCandidate(event: ForensicEvent, field: string, stepBits: number, gapBits: number): Candidate {
  const start = Date.parse(event.timestamp ?? "");
  const end = Date.parse(event.endTimestamp ?? "");
  const startMs = Number.isFinite(start) ? start : null;
  return {
    id: event.id,
    startMs,
    endMs: Number.isFinite(end) && startMs !== null && end > startMs ? end : (startMs ?? 0),
    values: keyValues(event, field),
    asset: event.asset,
    stepBits,
    gapBits,
    yearInferred: event.yearInferred === true,
  };
}

/** One scan per distinct indexed plan, or one unfiltered scan when any filter has no index. */
function scanPlans(plans: readonly HuntIndexedPlan[]): HuntIndexedPlan[] {
  if (plans.some((plan) => Object.keys(plan).length === 0)) return [{}];
  return [...new Map(plans.map((plan) => [JSON.stringify(plan), plan])).values()];
}

function busiestStep(candidates: Iterable<Candidate>, steps: number): number {
  const counts = new Array<number>(steps).fill(0);
  for (const candidate of candidates) {
    counts.forEach((_, step) => {
      if (candidate.stepBits & (1 << step)) counts[step]++;
    });
  }
  return counts.indexOf(Math.max(...counts)) + 1;
}

async function scanCandidates(sequence: HuntSequence, deps: HuntSequenceDeps): Promise<Candidate[]> {
  const found = new Map<string, Candidate>();
  for (const plan of scanPlans(deps.plans)) {
    let cursor: number | null = null;
    do {
      const page = await deps.readPage(plan, cursor);
      for (const event of page.events) {
        if (found.has(event.id)) continue;
        const stepBits = bitsOf(sequence.steps, event, deps.matches);
        const gapBits = bitsOf(sequence.without, event, deps.matches);
        if (!stepBits && !gapBits) continue;
        if (found.size >= deps.maxCandidates)
          deps.tooMany(busiestStep(found.values(), sequence.steps.length));
        found.set(event.id, toCandidate(event, sequence.field, stepBits, gapBits));
      }
      cursor = page.nextCursor;
    } while (cursor !== null);
  }
  return [...found.values()];
}

interface Corrected {
  rows: SequenceRow[];
  /** Spelling shown for each key. */
  labels: Map<string, string>;
  offsets: Map<string, number>;
}

/** Candidates on one time axis and one spelling of each key. */
function correct(
  candidates: readonly Candidate[],
  field: string,
  clock: HuntSequenceClock | undefined,
): Corrected {
  const hosts = [...(clock?.hosts ?? []), ...candidates.map((candidate) => candidate.asset)];
  const keyOf: SkewKeyer = skewKeyer(hosts, clock?.distinctBareHosts);
  const shifts = clock?.alignEnabled
    ? alignmentOffsets(clock.results, clock.overrides)
    : new Map<string, number>();
  const labels = new Map<string, string>();
  const offsets = new Map<string, number>();
  const rows = candidates.map((candidate) => {
    const offset = candidate.startMs === null ? 0 : (offsetOf(shifts, keyOf, candidate.asset) ?? 0);
    if (offset) offsets.set(candidate.id, offset);
    const keys = candidate.values.map((value) => {
      const key = (field === "host.name" ? keyOf(value) : value).toLowerCase();
      if (!labels.has(key)) labels.set(key, value);
      return key;
    });
    return {
      id: candidate.id,
      startMs: candidate.startMs === null ? null : candidate.startMs - offset,
      endMs: candidate.endMs - offset,
      keys: [...new Set(keys)],
      stepBits: candidate.stepBits,
      gapBits: candidate.gapBits,
      yearInferred: candidate.yearInferred,
    };
  });
  return { rows, labels, offsets };
}

async function hydrateRows(
  chains: readonly SequenceChain[],
  deps: HuntSequenceDeps,
): Promise<Map<string, ForensicEvent>> {
  const ids = [...new Set(chains.flatMap((chain) => chain.steps.map((step) => step.id)))];
  const events = new Map<string, ForensicEvent>();
  for (let from = 0; from < ids.length; from += HYDRATE_BATCH) {
    deps.checkRuntime();
    for (const event of await deps.hydrate(ids.slice(from, from + HYDRATE_BATCH)))
      events.set(event.id, event);
  }
  deps.checkRuntime();
  return events;
}

function chainStep(
  step: SequenceChain["steps"][number],
  event: ForensicEvent | undefined,
  offset: number,
): HuntChainStep {
  if (!event) throw new Error(`hunt row ${step.id} disappeared during the run; run the hunt again`);
  const shift = (time: string): string => (offset ? new Date(Date.parse(time) - offset).toISOString() : time);
  const count = event.count ?? 1;
  const recorded = new Date(step.atMs + offset).toISOString();
  const grouped = count > 1 || (event.endTimestamp !== undefined && event.endTimestamp !== event.timestamp);
  return {
    eventId: step.id,
    time: new Date(step.atMs).toISOString(),
    ...(offset ? { recordedTime: recorded } : {}),
    ...(step.gapMs === undefined ? {} : { gapMs: step.gapMs }),
    ...(grouped && count > 1 ? { count } : {}),
    ...(grouped && Number.isFinite(Date.parse(event.endTimestamp ?? ""))
      ? { startTime: shift(event.timestamp), endTime: shift(event.endTimestamp!) }
      : {}),
  };
}

function runNotes(
  corrected: Corrected,
  field: string,
  total: number,
  rowsRead: number,
  clock: HuntSequenceClock | undefined,
): string[] {
  const noTime = corrected.rows.filter((row) => row.startMs === null).length;
  const noKey = corrected.rows.filter((row) => row.startMs !== null && !row.keys.length).length;
  return [
    ...(total
      ? []
      : [
          `No chain found (${rowsRead} rows read; ${noTime + noKey} matching rows left out: no time / no ${field}).`,
        ]),
    ...(noTime ? [`${noTime} matching rows have no usable time and were left out.`] : []),
    ...(noKey ? [`${noKey} matching rows have no ${field} and were left out.`] : []),
    clock?.alignEnabled
      ? `Clock correction applied to ${corrected.offsets.size} rows.`
      : "Clock correction is off.",
  ];
}

export async function runHuntSequence(
  parsed: ParsedHuntQuery,
  deps: HuntSequenceDeps,
): Promise<HuntSequenceResult> {
  const sequence = parsed.sequence;
  if (!sequence) throw new Error("not an ordered hunt");
  const candidates = await scanCandidates(sequence, deps);
  deps.checkRuntime();
  const corrected = correct(candidates, sequence.field, deps.clock);
  const matched = matchSequence(corrected.rows, {
    steps: sequence.steps.length,
    withinMs: sequence.withinMs,
    limit: deps.chainLimit,
    checkRuntime: () => deps.checkRuntime(),
    tooManyOpen: () => deps.tooManyOpen(),
  });
  const events = await hydrateRows(matched.chains, deps);
  const chains = matched.chains.map((chain) => ({
    key: corrected.labels.get(chain.key) ?? chain.key,
    spanMs: chain.spanMs,
    flags: chain.flags,
    steps: chain.steps.map((step) =>
      chainStep(step, events.get(step.id), corrected.offsets.get(step.id) ?? 0),
    ),
  }));
  return {
    chains,
    events: [...events.values()],
    matched: matched.total,
    truncated: matched.total > chains.length,
    notes: runNotes(corrected, sequence.field, matched.total, deps.rowsRead(), deps.clock),
  };
}
