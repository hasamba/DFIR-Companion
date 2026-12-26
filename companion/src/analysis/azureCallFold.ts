// One timeline row per Azure Run Command (#4136): the Started, Accepted and Succeeded / Failed records
// of one call share a row, which states the call's name, result and duration.
//
// Decided over ALL the rows of a file, never while they arrive: a caller can send its own correlation
// id, so one id can hold several calls. Calls that follow one another are told apart by their times.
// When they overlap, or a rule matched the stages differently, nothing is guessed: every record keeps
// its own row, as before. The aggregator still counts and links every source record. Pure.
//
// A role assignment write (#4167) is joined the same way, with one difference: only its begin record
// names the role, and only its end record says how it ended, so the row takes facts from both.

import { appendDerivedNote } from "./derivedNote.js";
import { NOT_GRADED_NOTE } from "./sigmaImportGrade.js";
import { sigmaMatchRecordOf } from "./sigmaMatchRecord.js";
import { SEVERITY_RANK } from "./stateTypes.js";
import type { AzureCallStage, AzureGrant } from "./azureCall.js";
import type { MappedEvent, SiemEvent } from "./siemImport.js";

export const AZURE_CALL_MARKER = "[Azure command:";
export const AZURE_GRANT_MARKER = "[Azure role grant:";

export interface AzureCallPlan {
  /** The rows to aggregate: the stages of a call side by side under one key, the telling one first. */
  rows: MappedEvent[];
  /** The finished event of a call, described as that call; any other event is returned as is. */
  describe(event: SiemEvent): SiemEvent;
  /** How many rows joined a call that already had one. */
  joined: number;
}

interface Call {
  name: string;
  aggKey: string;
  start?: number;
  end?: number;
  result?: AzureCallStage;
  latest: AzureCallStage;
  /** The network block of the first record that states the source address. */
  network?: NonNullable<MappedEvent["canonical"]>["network"];
  /** Only on a role grant (#4167): what its note adds to the words of the shown record. */
  grant?: AzureGrant;
}

const RESULTS: ReadonlySet<AzureCallStage> = new Set(["Succeeded", "Failed", "Canceled"]);
const STAGE_ORDER: readonly AzureCallStage[] = [
  "Started",
  "Accepted",
  "Running",
  "Succeeded",
  "Failed",
  "Canceled",
];
// Which record's words the row shows. A failure has its own text (the reason, the submitted script).
const SHOW_ORDER: readonly AzureCallStage[] = [
  "Failed",
  "Canceled",
  "Succeeded",
  "Started",
  "Accepted",
  "Running",
];

const stageOf = (row: MappedEvent): AzureCallStage => row.azureCall!.stage;
const timeOf = (row: MappedEvent): number => Date.parse(row.timestamp);
const addressOf = (row: MappedEvent): string => row.canonical?.network?.source?.address ?? "";
/** The rules that matched the record: sigmaImportGrade.ts ends the row's key with them. */
const rulesOf = (row: MappedEvent): string => /\|sigma:[^|]*$/.exec(row.aggKey)?.[0] ?? "";
/** A record whose id the case already holds with other content stays on its own row (#2301). */
export const isCallStage = (row: MappedEvent): boolean =>
  !!row.azureCall && !row.recordConflict && !Number.isNaN(timeOf(row));

const byTime = (a: MappedEvent, b: MappedEvent): number =>
  timeOf(a) - timeOf(b) || STAGE_ORDER.indexOf(stageOf(a)) - STAGE_ORDER.indexOf(stageOf(b));

function showRank(row: MappedEvent): number {
  const noAddress = stageOf(row) !== "Failed" && !addressOf(row) ? SHOW_ORDER.length : 0;
  return SHOW_ORDER.indexOf(stageOf(row)) + noAddress;
}
const lacksRole = (row: MappedEvent): number => (row.azureCall!.grant?.role === "" ? 1 : 0);
const byShown = (a: MappedEvent, b: MappedEvent): number =>
  SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
  lacksRole(a) - lacksRole(b) ||
  showRank(a) - showRank(b);

const SIGMA_LINE = /^Sigma (?:rule|note): /;
const BODY_ELSEWHERE = /^The request body is on the matching Begin request row/;
const BODY_MISSING = /^The request body is (?:on the matching Begin request row|not in this record)/;

/** The message lines of a grant's records, each once, without a line that is not true of them together. */
function grantMessage(rows: readonly MappedEvent[], graded: boolean): string {
  const hasRole = rows.some((r) => r.azureCall!.grant!.role);
  const hasBegin = rows.some((r) => stageOf(r) === "Started");
  const untrue = (line: string): boolean =>
    (hasRole && BODY_MISSING.test(line)) ||
    (hasBegin && BODY_ELSEWHERE.test(line)) ||
    (graded && line.startsWith(NOT_GRADED_NOTE));
  const lines = [...new Set(rows.flatMap((r) => (r.message ?? "").split("\n")))].filter(
    (line) => line && !untrue(line),
  );
  const sigma = lines.filter((line) => SIGMA_LINE.test(line));
  return [...lines.filter((line) => !SIGMA_LINE.test(line)), ...sigma].join("\n");
}

/**
 * The shown record of a grant with what its other records add: the HTTP status, and the rules only
 * they matched. So records that different rules matched can share a row, and no match is lost.
 */
function withOtherRecords(shown: MappedEvent, others: readonly MappedEvent[]): MappedEvent {
  const all = [shown, ...others];
  const matches = [
    ...new Map(all.flatMap((r) => sigmaMatchRecordOf(r) ?? []).map((m) => [m.id, m])).values(),
  ];
  const message = grantMessage(
    all,
    matches.some((m) => m.graded),
  );
  const { message: _own, ...row } = shown;
  const c = shown.canonical;
  return {
    ...row,
    mitre: [...new Set(all.flatMap((r) => r.mitre))],
    ...(message ? { message } : {}),
    ...(c?.producer?.sigmaMatches
      ? { canonical: { ...c, producer: { ...c.producer, sigmaMatches: matches } } }
      : {}),
  };
}

/** The records of one call in the order to aggregate: the one whose words the row shows is first. */
function shownFirst(stages: readonly MappedEvent[]): MappedEvent[] {
  const [shown, ...others] = [...stages].sort(byShown);
  return [shown.azureCall!.grant ? withOtherRecords(shown, others) : shown, ...others];
}

function callRowsByKey(input: readonly MappedEvent[]): Map<string, MappedEvent[]> {
  const byKey = new Map<string, MappedEvent[]>();
  for (const row of input) {
    if (!isCallStage(row)) continue;
    const rows = byKey.get(row.azureCall!.key);
    if (rows) rows.push(row);
    else byKey.set(row.azureCall!.key, [row]);
  }
  return byKey;
}

/**
 * One row per record, as a re-grade reads a file: the shown record of a grant says what the joined row
 * says, or a re-grade with the same rules would drop the matches of the other record (#4167).
 */
export function describeGrantRecords(input: readonly MappedEvent[]): MappedEvent[] {
  const composed = new Map<MappedEvent, MappedEvent>();
  for (const rows of callRowsByKey(input).values()) {
    if (!rows[0].azureCall!.grant) continue;
    for (const stages of callsOf(rows) ?? []) {
      const [shown, ...others] = [...stages].sort(byShown);
      composed.set(shown, withOtherRecords(shown, others));
    }
  }
  return input.map((row) => composed.get(row) ?? row);
}

/** The rows of one id as calls, in time order; null when the records do not say which call is whose. */
function callsOf(rows: readonly MappedEvent[]): MappedEvent[][] | null {
  const calls: MappedEvent[][] = [];
  let open = false;
  for (const row of [...rows].sort(byTime)) {
    const stage = stageOf(row);
    const last = calls.at(-1);
    if (stage === "Started") {
      if (open) return null; // two calls at once
      calls.push([row]);
    } else if (last && !open) {
      return null; // a stage after its call ended
    } else if (last) last.push(row);
    else calls.push([row]); // its start is not in the file
    open = !RESULTS.has(stage);
  }
  if (rows[0].azureCall!.grant) return calls; // a grant's row keeps the rule matches of every record
  const sameRules = calls.every((c) => c.every((row) => rulesOf(row) === rulesOf(c[0])));
  return sameRules ? calls : null;
}

function factsOf(rows: readonly MappedEvent[], shown: MappedEvent): Call {
  const at = (row: MappedEvent | undefined) => (row ? timeOf(row) : undefined);
  const result = rows.find((r) => RESULTS.has(stageOf(r)));
  return {
    name: shown.azureCall!.name,
    aggKey: shown.aggKey,
    start: at(rows.find((r) => stageOf(r) === "Started")),
    end: at(result),
    result: result && stageOf(result),
    latest: stageOf(rows[rows.length - 1]),
    network: rows.find((r) => addressOf(r))?.canonical?.network,
    ...(shown.azureCall!.grant ? { grant: grantOf(rows, shown) } : {}),
  };
}

/** What the note must add: the role when the shown record lacks it, and another record's reason. */
function grantOf(rows: readonly MappedEvent[], shown: MappedEvent): AzureGrant {
  const own = shown.azureCall!.grant!;
  const first = (field: keyof AzureGrant): string =>
    own[field] ? "" : (rows.find((r) => r.azureCall!.grant![field])?.azureCall!.grant![field] ?? "");
  return { role: first("role"), reason: first("reason") };
}

function duration(ms: number): string {
  const s = Math.round(ms / 1000);
  if (s < 1) return "under 1 s";
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

function noteOf(call: Call, startedFrom: string): string {
  const parts = [call.name, call.grant?.role].filter((part): part is string => !!part);
  if (call.grant && call.result === "Failed") parts.push("attempted");
  if (!call.result) parts.push(call.latest, "no result in this file");
  else if (call.start === undefined) parts.push(call.result, "its start is not in this file");
  else parts.push(call.result, `took ${duration(call.end! - call.start)}`);
  if (startedFrom) parts.push(`started from ${startedFrom}`);
  return `${parts.join(", ")}${call.grant?.reason ? ` — ${call.grant.reason}` : ""}`;
}

const OUTCOME: Partial<Record<AzureCallStage, string>> = { Succeeded: "success", Failed: "failure" };

function describeCall(event: SiemEvent, call: Call): SiemEvent {
  const { count: _records, ...row } = event; // several records, one command
  const c = row.canonical;
  const shownAddress = c?.network?.source?.address;
  const startedFrom = shownAddress ? "" : (call.network?.source?.address ?? "");
  const network = shownAddress ? c?.network : (call.network ?? c?.network);
  const outcome = OUTCOME[call.result ?? call.latest] ?? "unknown";
  return {
    ...row,
    aggKey: call.aggKey, // the importer's own key: an address is linked to its rows by it
    description: appendDerivedNote(
      row.description,
      call.grant ? AZURE_GRANT_MARKER : AZURE_CALL_MARKER,
      noteOf(call, startedFrom),
    ),
    ...(c ? { canonical: { ...c, event: { ...c.event, outcome }, ...(network ? { network } : {}) } } : {}),
  };
}

export function planAzureCalls(input: readonly MappedEvent[]): AzureCallPlan {
  const calls = new Map<string, Call>();
  const ownKeys = new Map<string, string>(); // records left apart: their group -> the importer's key
  const planned = new Map<string, MappedEvent[]>();
  let joined = 0;
  for (const [key, rows] of callRowsByKey(input)) {
    const found = callsOf(rows);
    if (!found) {
      planned.set(
        key,
        rows.map((row, i) => {
          const own = `${key}|record:${i}`;
          ownKeys.set(own, row.aggKey);
          return { ...row, aggKey: own };
        }),
      );
      continue;
    }
    planned.set(
      key,
      found.flatMap((stages, i) => {
        const group = `${key}|${i}`;
        const ordered = shownFirst(stages);
        calls.set(group, factsOf(stages, ordered[0]));
        joined += stages.length - 1;
        return ordered.map((row) => ({ ...row, aggKey: group }));
      }),
    );
  }
  const placed = new Set<string>();
  const rows = input.flatMap((row) => {
    if (!isCallStage(row)) return [row];
    const key = row.azureCall!.key;
    if (placed.has(key)) return [];
    placed.add(key);
    return planned.get(key)!;
  });
  return {
    rows,
    joined,
    describe(event) {
      const call = calls.get(event.aggKey ?? "");
      if (call) return describeCall(event, call);
      const own = ownKeys.get(event.aggKey ?? "");
      return own ? { ...event, aggKey: own } : event;
    },
  };
}
