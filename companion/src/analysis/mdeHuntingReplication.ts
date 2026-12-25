// The steady replication requests of a directory sync server, as one row (#4140).
//
// A server that syncs the directory (Microsoft Entra Connect, or its cloud sync agent) asks a domain
// controller for replication every few minutes, all day. Each request has the shape of a DCSync, so
// one day of a Defender export was hundreds of High rows, and the few rows of a real DCSync from
// another machine were lost among them.
//
// Requests that differ only in their time, and are many over a long time, share one key here: the
// aggregation then makes them one row with a count, a start and an end. NOTHING IS GRADED DOWN. An
// attacker on that server, or with its account, asks in the same way, so the row stays High.
//
// The test is how many and how long, not an even pace: a real sync server pauses for hours and also
// asks twice in a second. But it was never seen to ask more than 5 times in 10 minutes, and a tool that
// takes every password asks many times in a row: the requests of such a burst keep their own rows,
// with their times, also in the middle of a steady series. Pure.

import { STEADY_REPLICATION_MARKER, appendRowNote, carryNoteMark } from "./derivedNote.js";
import type { MappedEvent } from "./siemImport.js";

export { STEADY_REPLICATION_MARKER };
export const STEADY_REPLICATION_MIN = 20;
export const STEADY_REPLICATION_SPAN_MS = 2 * 60 * 60_000;
export const REPLICATION_BURST_MIN = 10;
export const REPLICATION_BURST_WINDOW_MS = 10 * 60_000;
export const STEADY_REPLICATION_NOTE =
  "many requests over hours, as a directory sync server makes them; check that this server is one";

/** A row the DCSync rule graded, with the key its request has when the time is left out. */
export interface ReplicationRequest {
  row: MappedEvent;
  series: string;
}

/** One request: its time, and every row that is a copy of its record. */
interface TimedRequest {
  at: number;
  rows: MappedEvent[];
}

function requestsInOrder(group: readonly ReplicationRequest[]): TimedRequest[] {
  // Copies of one record have one key, and are one request.
  const byKey = new Map<string, TimedRequest>();
  for (const { row } of group) {
    const at = Date.parse(row.timestamp);
    if (!Number.isFinite(at)) continue; // no time, no place in a time range
    const known = byKey.get(row.aggKey);
    if (known) known.rows.push(row);
    else byKey.set(row.aggKey, { at, rows: [row] });
  }
  return [...byKey.values()].sort((a, b) => a.at - b.at);
}

/** The requests that are not part of a burst: REPLICATION_BURST_MIN of them inside one window. */
function outsideBursts(requests: readonly TimedRequest[]): TimedRequest[] {
  let burstUntil = -1; // the last index known to be in a burst
  const calm: TimedRequest[] = [];
  requests.forEach((r, i) => {
    const end = requests[i + REPLICATION_BURST_MIN - 1];
    if (end && end.at - r.at <= REPLICATION_BURST_WINDOW_MS) burstUntil = i + REPLICATION_BURST_MIN - 1;
    if (i > burstUntil) calm.push(r);
  });
  return calm;
}

function steadyRows(group: readonly ReplicationRequest[]): MappedEvent[] {
  const calm = outsideBursts(requestsInOrder(group));
  if (calm.length < STEADY_REPLICATION_MIN) return [];
  if (calm[calm.length - 1].at - calm[0].at < STEADY_REPLICATION_SPAN_MS) return [];
  return calm.flatMap((r) => r.rows);
}

/** The rows, with one shared key and a note on the requests of each steady series. */
export function foldSteadyReplication(
  rows: readonly MappedEvent[],
  requests: readonly ReplicationRequest[],
): MappedEvent[] {
  const bySeries = new Map<string, ReplicationRequest[]>();
  for (const r of requests) {
    const group = bySeries.get(r.series);
    if (group) group.push(r);
    else bySeries.set(r.series, [r]);
  }
  const folded = new Map<MappedEvent, string>();
  for (const [series, group] of bySeries) for (const row of steadyRows(group)) folded.set(row, series);
  if (!folded.size) return [...rows];
  return rows.map((row) => {
    const series = folded.get(row);
    if (series === undefined) return row;
    const own = { ...row, aggKey: series };
    const description = appendRowNote(own, STEADY_REPLICATION_MARKER, STEADY_REPLICATION_NOTE);
    const noted = { ...own, description };
    carryNoteMark(own, noted); // our note, which the aggregator must not read as the log's own text
    return noted;
  });
}
