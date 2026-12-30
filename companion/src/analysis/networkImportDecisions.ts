import type { ImportDebugRecorder } from "./importDebug.js";
import { aggregateEvents, type AggregateOptions } from "./eventAggregate.js";
import { collectingOverCap, collectOverCap } from "./importOverCapScope.js";
import { currentImportPreGrader, type RowPreGrader } from "./importPreGradeScope.js";
import { createRowRaiser, worstRaisedFirst, type Raise } from "./rowRaiser.js";
import type { MappedEvent } from "./siemImport.js";
import { mapFlow, type FlowAgg } from "./zeekConnFlows.js";

// Split out of networkImport.ts (#1736), which sits at the 800-line cap: the telemetry budget's
// round-robin and the debug record of how each row's stream was chosen.

// Round-robin across families, each already in its own priority order, until `budget` rows.
export function interleave<T>(families: readonly (readonly T[])[], budget: number): T[] {
  const out: T[] = [];
  const cursors = families.map(() => 0);
  let progressed = true;
  while (out.length < budget && progressed) {
    progressed = false;
    for (let i = 0; i < families.length && out.length < budget; i++) {
      if (cursors[i] < families[i].length) {
        out.push(families[i][cursors[i]++]);
        progressed = true;
      }
    }
  }
  return out;
}

/**
 * The telemetry rows that reach the shared aggregator (#3770, review): the rows a tagger rule raised
 * first, outside the round-robin; then — once any row was raised — every row an importer graded
 * above Info (a web request carrying an attack pattern), also outside it, for the aggregator to cut
 * by severity with the raised ones; then the Info telemetry round-robin under what is left. The
 * raised rows must not take the budget the graded rows had before. Nothing raised (no scope, or no
 * rule matched): exactly the round-robin of every family under `budget`, as before #3770.
 */
export function selectTelemetry(
  raised: readonly MappedEvent[],
  families: readonly (readonly MappedEvent[])[],
  budget: number,
): MappedEvent[] {
  if (raised.length === 0) return interleave(families, budget);
  const graded = families.flatMap((f) => f.filter((r) => r.severity !== "Info"));
  const info = families.map((f) => f.filter((r) => r.severity === "Info"));
  return [...raised, ...graded, ...interleave(info, Math.max(0, budget - raised.length - graded.length))];
}

/**
 * Which rule routed a record (#1736): Suricata's own `event_type`, Zeek's `_path`, the per-stream
 * filename, or the field-shape guess. The stream NAME is never recorded — only which rule chose it.
 */
export function noteNetworkStream(
  debug: ImportDebugRecorder | undefined,
  etype: string,
  zpath: string,
  fileStream: string,
): void {
  if (!debug) return;
  if (etype) debug.fallback("suricata_event_type");
  else if (zpath) debug.fallback("zeek_path");
  else if (fileStream) debug.fallback("zeek_filename_stream");
  else debug.fallback("zeek_inferred_stream");
}

/**
 * Distinct flows one import grades before the byte-order cut (#3770). Flows have no shape bound, so
 * grading is linear in them (~80 µs a flow with the bundled rules); past this, flows keep the plain
 * byte order and are counted for the import note. Precedent: #3752's Azure DNS grading cap.
 */
export const FLOW_GRADES_MAX = 100_000;

const flowBytes = (f: FlowAgg): number => (f.origBytes ?? 0) + (f.respBytes ?? 0);

export interface FlowSelection {
  /** Flows a tagger rule raises: outside the byte order and the round-robin, worst first, ≤ budget. */
  raised: MappedEvent[];
  /** The rest, biggest first, up to `budget`. */
  ranked: MappedEvent[];
  /** Flows past the grading cap, never checked against the rules. */
  ungraded: number;
  /** Flows neither list kept. */
  omitted: number;
  /** Those flows, built only when asked for (#4384). */
  cut: () => MappedEvent[];
}

/**
 * Select the flows biggest-first and truncate HERE, before handing them to the shared aggregator: that
 * aggregator orders Info rows by time alone, so its cut would fall on flows in an order that has
 * nothing to do with volume (the 1.5 GB bulk-clone flow lost, a 292 KB one kept). Inside an import's
 * pre-grade scope (#3727) each flow is graded first, in arrival order up to `gradesMax` (#3770): a
 * flow a rule raises — a small C2 flow the byte order would cut — leaves apart for the aggregator to
 * grade and cut by severity. No scope, or no raise: exactly the byte-order selection.
 */
export function selectFlows(
  sink: ReadonlyMap<string, FlowAgg>,
  host: string,
  budget: number,
  grader: RowPreGrader | undefined = currentImportPreGrader(),
  gradesMax = FLOW_GRADES_MAX,
): FlowSelection {
  const rest: FlowAgg[] = [];
  const raised: { f: FlowAgg; raise: Raise }[] = [];
  const raiseOf = grader ? createRowRaiser(grader, { memo: false }) : undefined; // flows never repeat
  let graded = 0;
  for (const f of sink.values()) {
    if (!raiseOf || graded >= gradesMax) {
      rest.push(f);
      continue;
    }
    graded++;
    // The probe carries no envelope (most of a row's cost); only the kept rows are built in full.
    const raise = raiseOf(mapFlow(f, host, false));
    if (raise) raised.push({ f, raise });
    else rest.push(f);
  }
  rest.sort((a, b) => flowBytes(b) - flowBytes(a));
  const ranked = rest.slice(0, budget).map((f) => mapFlow(f, host));
  const worst = worstRaisedFirst(
    raised.sort((a, b) => flowBytes(b.f) - flowBytes(a.f)),
    raised.length,
  );
  const kept = worst.slice(0, budget).map((x) => mapFlow(x.f, host));
  return {
    raised: kept,
    ranked,
    ungraded: raiseOf ? sink.size - graded : 0,
    omitted: sink.size - ranked.length - kept.length,
    cut: () => [...worst.slice(budget).map((x) => x.f), ...rest.slice(budget)].map((f) => mapFlow(f, host)),
  };
}

/**
 * The telemetry rows the families' shared budget left out of `offered`, for an import that keeps every
 * row (#4384). `all` builds every family's rows; it runs only then.
 */
export function collectTelemetryCut(
  offered: readonly MappedEvent[],
  all: () => readonly MappedEvent[],
  opts: Pick<AggregateOptions, "aggregate" | "minSeverity">,
): void {
  if (!collectingOverCap()) return;
  const keys = new Set(offered.map((r) => r.aggKey));
  const cut = all().filter((r) => !keys.has(r.aggKey));
  collectOverCap(aggregateEvents(cut, { ...opts, maxEvents: Infinity }).events);
}

/**
 * Rows an import's pre-grade never checked against the tagger rules (#3770): flows past
 * FLOW_GRADES_MAX, records of new TLS shapes past TLS_GRADES_MAX, TLS graph nodes, and DNS / web /
 * SMB records past their read bound, beyond each grading cap. Absent when none.
 */
export interface UngradedCounts {
  flowsUngraded?: number;
  tlsRecordsUngraded?: number;
  tlsNodesUngraded?: number;
  dnsRecordsUngraded?: number;
  webRecordsUngraded?: number;
  smbRecordsUngraded?: number;
}

const UNGRADED_WORDS: [keyof UngradedCounts, string][] = [
  ["flowsUngraded", "flow(s)"],
  ["tlsRecordsUngraded", "TLS record(s)"],
  ["tlsNodesUngraded", "TLS graph node(s)"],
  ["dnsRecordsUngraded", "DNS record(s)"],
  ["webRecordsUngraded", "web record(s)"],
  ["smbRecordsUngraded", "SMB record(s)"],
];

/** Only the non-zero counts, so a result with none carries no field (byte-identical output). */
export function ungradedCounts(p: Partial<Record<keyof UngradedCounts, number | undefined>>): UngradedCounts {
  return Object.fromEntries(UNGRADED_WORDS.flatMap(([k]) => (p[k] ? [[k, p[k]]] : [])));
}

/** The import note's clause for rows the pre-grade never checked (#3770); "" when there are none. */
export function ungradedNote(p: UngradedCounts): string {
  const parts = UNGRADED_WORDS.flatMap(([k, words]) => (p[k] ? [`${p[k]} ${words}`] : []));
  if (!parts.length) return "";
  const list = parts.length === 1 ? parts[0] : `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`;
  return `${list} not checked against the tagger rules`;
}
