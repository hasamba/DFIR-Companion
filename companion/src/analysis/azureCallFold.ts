// One timeline row per Azure Run Command (#4136): the Started, Accepted and Succeeded / Failed records
// of one call share a row, which states the call's name, result and duration.
//
// Two calls never share a row. A second start or result under the same id opens a new row, and so does
// a record from outside the times of the call seen so far. The aggregator still counts and links every
// source record; `describe` only says what the group stands for. Rows may arrive oldest or newest
// first. Stateful, no I/O.

import { appendDerivedNote } from "./derivedNote.js";
import { SEVERITY_RANK } from "./stateTypes.js";
import type { AzureCallStage } from "./azureCall.js";
import type { MappedEvent, SiemEvent } from "./siemImport.js";

export const AZURE_CALL_MARKER = "[Azure command:";

export interface AzureCallFold {
  /** The aggregation key of the row's call, or null for a row that is no call. Once per row. */
  groupKey(row: MappedEvent): string | null;
  /** The finished event of a group, described as the call it is; any other event is returned as is. */
  describe(event: SiemEvent): SiemEvent;
  /** How many rows joined a call that already had one. */
  joined(): number;
}

interface CallTally {
  name: string;
  start?: number;
  end?: number;
  result?: AzureCallStage;
  latest: AzureCallStage;
  shown: MappedEvent;
  /** The first row that states the source address. */
  addressed?: MappedEvent;
}

const RESULTS: ReadonlySet<AzureCallStage> = new Set(["Succeeded", "Failed", "Canceled"]);
// Which record's words the row shows. A failure has its own text (the reason, the submitted script).
const SHOW_ORDER: readonly AzureCallStage[] = [
  "Failed",
  "Canceled",
  "Succeeded",
  "Started",
  "Accepted",
  "Running",
];

const addressOf = (row: MappedEvent): string => row.canonical?.network?.source?.address ?? "";

function showRank(row: MappedEvent): number {
  const stage = row.azureCall!.stage;
  const noAddress = stage !== "Failed" && !addressOf(row) ? SHOW_ORDER.length : 0;
  return SHOW_ORDER.indexOf(stage) + noAddress;
}

function duration(ms: number): string {
  const s = Math.round(ms / 1000);
  if (s < 1) return "under 1 s";
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

/** Whether a record of this stage and time can belong to the call `t` describes so far. */
function fits(t: CallTally, stage: AzureCallStage, at: number): boolean {
  if (stage === "Started" && t.start !== undefined) return false;
  if (RESULTS.has(stage) && t.result) return false;
  return !(t.start !== undefined && at < t.start) && !(t.end !== undefined && at > t.end);
}

function noteOf(t: CallTally): string {
  const parts = t.name ? [t.name] : [];
  if (!t.result) parts.push(t.latest, "no result in this file");
  else if (t.start === undefined) parts.push(t.result, "its start is not in this file");
  else parts.push(t.result, `took ${duration(t.end! - t.start)}`);
  if (t.addressed && !addressOf(t.shown)) parts.push(`started from ${addressOf(t.addressed)}`);
  return parts.join(", ");
}

/** The event, showing the call's most telling record instead of whichever arrived first. */
function showing(event: SiemEvent, t: CallTally): SiemEvent {
  const { count: _records, ...call } = event; // several records, one command
  // A record a rule graded above the others keeps its own words: they explain the grade.
  if (SEVERITY_RANK[event.severity] < SEVERITY_RANK[t.shown.severity]) return call;
  const { description, message, processName, commandLine, canonical } = t.shown;
  return { ...call, description, message, processName, commandLine, canonical };
}

function withCallFacts(event: SiemEvent, t: CallTally): SiemEvent {
  const c = event.canonical;
  if (!c) return event;
  const network = c.network?.source?.address ? c.network : (t.addressed?.canonical?.network ?? c.network);
  const outcome = t.result === "Failed" ? "failure" : c.event.outcome;
  return {
    ...event,
    canonical: { ...c, event: { ...c.event, outcome }, ...(network ? { network } : {}) },
  };
}

export function createAzureCallFold(): AzureCallFold {
  const calls = new Map<string, CallTally[]>();
  const groups = new Map<string, CallTally>();
  let joined = 0;

  function note(t: CallTally, row: MappedEvent, stage: AzureCallStage, at: number): void {
    if (stage === "Started") t.start = at;
    if (RESULTS.has(stage)) {
      t.result = stage;
      t.end = at;
    }
    if (stage === "Accepted" || (stage === "Running" && t.latest === "Started")) t.latest = stage;
    if (showRank(row) < showRank(t.shown)) t.shown = row;
    if (!t.addressed && addressOf(row)) t.addressed = row;
  }

  return {
    groupKey(row) {
      const call = row.azureCall;
      const at = Date.parse(row.timestamp);
      // A record whose id the case already holds with other content stays on its own row (#2301).
      if (!call || row.recordConflict || Number.isNaN(at)) return null;
      const known = calls.get(call.key) ?? [];
      calls.set(call.key, known);
      let i = known.findIndex((t) => fits(t, call.stage, at));
      if (i < 0) {
        i = known.length;
        known.push({ name: call.name, latest: call.stage, shown: row });
      } else joined++;
      note(known[i], row, call.stage, at);
      const group = `${call.key}|${i}`;
      groups.set(group, known[i]);
      return group;
    },
    describe(event) {
      const t = groups.get(event.aggKey ?? "");
      if (!t) return event;
      const shown = withCallFacts(showing(event, t), t);
      return { ...shown, description: appendDerivedNote(shown.description, AZURE_CALL_MARKER, noteOf(t)) };
    },
    joined: () => joined,
  };
}
