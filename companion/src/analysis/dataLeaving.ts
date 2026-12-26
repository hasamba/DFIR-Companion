// "Data leaving the network" (#3235): how much left, from which host, to where — added up in code
// from the byte counters importers recorded, with the events behind every number. No AI, no store:
// the loader (dataLeavingLoad.ts) hands in rows from both timelines and this pure pass sums them.
//
// The three rules that keep a number defensible:
//   1. One record counts once. Rows are deduplicated on id and on content (a re-import under new
//      ids), and SRUM on its intervals.
//   2. Two sources measuring the SAME path (one host to one destination) are not added: the larger
//      single-source total is shown, with each source's own figure beside it. Different hosts ARE
//      added — their traffic is disjoint.
//   3. "Unknown" is never 0. A host with no byte telemetry says so in words, and a counter a record
//      did not carry contributes nothing rather than a zero.

import type { ForensicEvent } from "./stateTypes.js";
import type {
  ByteRow,
  DataLeavingSummary,
  DestinationTotal,
  EvidenceRef,
  HostBasis,
  LeavingRow,
  LegacyByteRow,
  StagingLink,
  UndirectedRow,
} from "./dataLeavingTypes.js";
import { EVIDENCE_TEXT_MAX, readFlow, rowFingerprint } from "./dataLeavingRows.js";
import { hostVolumes } from "./dataLeavingHosts.js";
import { earliestTime, latestTime } from "./timeOrder.js";
import { archiveInWindow, CONFIRMED_EXFIL_MARKER, stagingByHost } from "./exfilCorrelate.js";

/** Events listed under one number; the count beside it is always the true one. */
export const EVIDENCE_PER_ROW = 50;
/** Rows returned per table, largest first. */
export const MAX_ROWS = 500;

export interface DataLeavingInput {
  rows: readonly ByteRow[];
  legacy: readonly LegacyByteRow[];
  hosts: readonly string[]; // every host name the case holds
  forensic: readonly ForensicEvent[]; // for the staging → upload pairing (graded rows only)
  /** A host name for an internal address at a time, when the case can tie it to exactly one. */
  resolveHost?: (ip: string, at: string) => string | undefined;
  evictedRows?: number;
}

interface Acc {
  host: string;
  hostBasis: HostBasis;
  process: string;
  key2: string; // the group the row belongs to beyond host/process (destination, or source)
  ports: Set<number>;
  bySource: Map<string, number>;
  first: string;
  last: string;
  estimate: boolean;
  partial: boolean;
  evidence: EvidenceRef[];
  evidenceCount: number;
}

function dedupe(rows: readonly ByteRow[]): ByteRow[] {
  // Forensic copies first, so a row in both timelines keeps its "jump" target.
  const ordered = [...rows].sort((a, b) => Number(b.inForensic) - Number(a.inForensic));
  const ids = new Set<string>();
  const prints = new Set<string>();
  const out: ByteRow[] = [];
  for (const r of ordered) {
    // SRUM rows are deduplicated per interval downstream; a content key over them would merge two
    // users' identical samples.
    const print = r.transfer.intervals?.length ? `id:${r.id}` : rowFingerprint(r);
    if (ids.has(r.id) || prints.has(print)) continue;
    ids.add(r.id);
    prints.add(print);
    out.push(r);
  }
  return out;
}

function ref(r: ByteRow, bytes: number | undefined): EvidenceRef {
  return {
    id: r.id,
    timestamp: r.timestamp,
    source: r.source,
    ...(bytes !== undefined ? { bytes } : {}),
    description: r.description,
    inForensic: r.inForensic,
  };
}

function eventRef(e: ForensicEvent): EvidenceRef {
  return {
    id: e.id,
    timestamp: e.timestamp ?? "",
    source: (e.sources ?? [])[0] ?? "unknown source",
    description: (e.description ?? "").slice(0, EVIDENCE_TEXT_MAX),
    inForensic: true,
  };
}

function newAcc(host: string, hostBasis: HostBasis, process: string, key2: string): Acc {
  return {
    host,
    hostBasis,
    process,
    key2,
    ports: new Set(),
    bySource: new Map(),
    first: "",
    last: "",
    estimate: false,
    partial: false,
    evidence: [],
    evidenceCount: 0,
  };
}

/** Widen a span by the moments, not the text: the rows come from tools with different precision (#4116). */
function widen(span: { first: string; last: string }, first: string, last: string): void {
  span.first = earliestTime([span.first, first]) ?? "";
  span.last = latestTime([span.last, last]) ?? "";
}

function note(acc: Acc, r: ByteRow, bytes: number | undefined): void {
  acc.bySource.set(r.source, (acc.bySource.get(r.source) ?? 0) + (bytes ?? 0));
  widen(acc, r.timestamp, r.transfer.last ?? r.timestamp);
  if (r.port !== undefined) acc.ports.add(r.port);
  if (r.transfer.estimate) acc.estimate = true;
  if (r.transfer.truncated || bytes === undefined) acc.partial = true;
  acc.evidenceCount += 1;
  if (acc.evidence.length < EVIDENCE_PER_ROW) acc.evidence.push(ref(r, bytes));
}

function accFor(map: Map<string, Acc>, host: string, basis: HostBasis, process: string, key2: string): Acc {
  const key = `${host.toLowerCase()}|${process.toLowerCase()}|${key2}`;
  const acc = map.get(key) ?? newAcc(host, basis, process, key2);
  map.set(key, acc);
  return acc;
}

function maxSource(acc: Acc): number {
  return Math.max(0, ...acc.bySource.values());
}

function sortedEvidence(acc: Acc): EvidenceRef[] {
  return [...acc.evidence].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
}

interface FlowPass {
  leaving: Map<string, Acc>;
  internalHosts: Set<string>;
  unmatched: Set<string>;
  unattributable: number;
  unmeasured: number;
}

function flowHost(r: ByteRow, inside: string, input: DataLeavingInput): { host: string; basis: HostBasis } {
  if (r.transfer.onHost && r.asset) return { host: r.asset, basis: "name" };
  const lastAt = r.transfer.last ?? r.timestamp;
  const atFirst = input.resolveHost?.(inside, r.timestamp);
  const atLast = lastAt === r.timestamp ? atFirst : input.resolveHost?.(inside, lastAt);
  // Both ends of the observation must name the same host, or an address reassigned between them
  // would hand one machine's traffic to the other.
  return atFirst && atFirst === atLast
    ? { host: atFirst, basis: "name" }
    : { host: inside, basis: "address" };
}

function passFlows(rows: readonly ByteRow[], input: DataLeavingInput): FlowPass {
  const pass: FlowPass = {
    leaving: new Map(),
    internalHosts: new Set(),
    unmatched: new Set(),
    unattributable: 0,
    unmeasured: 0,
  };
  for (const r of rows) {
    const reading = readFlow(r);
    if (reading.kind === "unattributable") {
      pass.unattributable += 1;
      continue;
    }
    const { host, basis } = flowHost(r, reading.inside, input);
    if (reading.kind === "internal") {
      pass.internalHosts.add(host);
      continue;
    }
    // A record that did not carry the outbound counter says nothing about how much left: no row.
    if (reading.bytes === undefined) {
      pass.unmeasured += 1;
      continue;
    }
    if (basis === "address") pass.unmatched.add(host);
    note(accFor(pass.leaving, host, basis, r.processName ?? "", reading.remote), r, reading.bytes);
  }
  return pass;
}

interface AppGroup {
  acc: Acc;
  samples: Map<string, number>;
  plain: number;
}

// SRUM: a known host's two exports overlap, so one interval of one attribution counts once (the
// larger snapshot). With no host recorded, two machines can share an interval, so only an identical
// row (same record id and counter) is a duplicate.
function passUndirected(rows: readonly ByteRow[]): UndirectedRow[] {
  const groups = new Map<string, AppGroup>();
  for (const r of rows) {
    const host = r.asset ?? "";
    const process = r.processName ?? "";
    const key = `${host.toLowerCase()}|${process.toLowerCase()}|${r.source}`;
    const group = groups.get(key) ?? {
      acc: newAcc(host || "host not recorded", host ? "name" : "not-recorded", process, r.source),
      samples: new Map<string, number>(),
      plain: 0,
    };
    groups.set(key, group);
    note(group.acc, r, r.transfer.sent);
    if (!r.transfer.intervals?.length) {
      group.plain += r.transfer.sent ?? 0;
      continue;
    }
    for (const s of r.transfer.intervals) {
      // An event's own time is its group's first row; the intervals carry the real span.
      widen(group.acc, s.end, s.end);
      const k = host ? `${s.scope}|${s.end}` : `${s.scope}|${s.end}|${s.row ?? ""}|${s.sent}`;
      group.samples.set(k, Math.max(group.samples.get(k) ?? 0, s.sent));
    }
  }
  return [...groups.values()]
    .map(({ acc, samples, plain }) => ({
      host: acc.host,
      hostBasis: acc.hostBasis,
      process: acc.process,
      source: acc.key2,
      bytes: plain + [...samples.values()].reduce((n, v) => n + v, 0),
      intervals: samples.size,
      first: acc.first,
      last: acc.last,
      partial: acc.partial,
      evidence: sortedEvidence(acc),
      evidenceCount: acc.evidenceCount,
    }))
    .sort((a, b) => b.bytes - a.bytes)
    .slice(0, MAX_ROWS);
}

function toRow(acc: Acc): LeavingRow {
  return {
    host: acc.host,
    hostBasis: acc.hostBasis,
    process: acc.process,
    destination: acc.key2,
    ports: [...acc.ports].sort((a, b) => a - b).slice(0, 20),
    bytes: maxSource(acc),
    bySource: [...acc.bySource].map(([source, bytes]) => ({ source, bytes })),
    first: acc.first,
    last: acc.last,
    estimate: acc.estimate,
    partial: acc.partial,
    evidence: sortedEvidence(acc),
    evidenceCount: acc.evidenceCount,
  };
}

interface Pair {
  host: string;
  destination: string;
  bytes: number;
  accs: Acc[];
}

/** Per host and destination: the largest single-source total, summed over that host's processes. */
function pairTotals(accs: readonly Acc[]): Map<string, Pair> {
  const pairs = new Map<string, Omit<Pair, "bytes"> & { perSource: Map<string, number> }>();
  for (const acc of accs) {
    const key = `${acc.host.toLowerCase()}|${acc.key2}`;
    const p = pairs.get(key) ?? {
      host: acc.host,
      destination: acc.key2,
      perSource: new Map<string, number>(),
      accs: [] as Acc[],
    };
    for (const [source, bytes] of acc.bySource)
      p.perSource.set(source, (p.perSource.get(source) ?? 0) + bytes);
    p.accs.push(acc);
    pairs.set(key, p);
  }
  const out = new Map<string, Pair>();
  for (const [k, p] of pairs)
    out.set(k, {
      host: p.host,
      destination: p.destination,
      bytes: Math.max(0, ...p.perSource.values()),
      accs: p.accs,
    });
  return out;
}

function destinationTotals(pairs: ReadonlyMap<string, Pair>): DestinationTotal[] {
  const byDest = new Map<string, DestinationTotal>();
  for (const p of pairs.values()) {
    const d = byDest.get(p.destination) ?? {
      destination: p.destination,
      bytes: 0,
      hosts: [],
      sources: [],
      estimate: false,
      first: "",
      last: "",
      evidenceCount: 0,
    };
    d.bytes += p.bytes;
    if (!d.hosts.includes(p.host)) d.hosts.push(p.host);
    for (const acc of p.accs) {
      for (const s of acc.bySource.keys()) if (!d.sources.includes(s)) d.sources.push(s);
      if (acc.estimate) d.estimate = true;
      widen(d, acc.first, acc.last);
      d.evidenceCount += acc.evidenceCount;
    }
    byDest.set(p.destination, d);
  }
  return [...byDest.values()].sort((a, b) => b.bytes - a.bytes);
}

/** Uploads exfilCorrelate.ts marked, each with the archive that pass measured it against. */
export function stagingLinks(forensic: readonly ForensicEvent[]): StagingLink[] {
  const stagedOn = stagingByHost(forensic);
  const byId = new Map(forensic.map((e) => [e.id, e]));
  const out: StagingLink[] = [];
  for (const e of forensic) {
    if (!e.asset || !(e.description ?? "").includes(CONFIRMED_EXFIL_MARKER)) continue;
    const archives = stagedOn.get(e.asset) ?? [];
    // A mark from an older import can have no archive in the window; the host's earliest is shown then.
    const staged = archiveInWindow(archives, Date.parse(e.timestamp)) ?? archives[0];
    const archive = staged ? byId.get(staged.id) : undefined;
    if (!staged || !archive) continue;
    const minutes = Math.round((Date.parse(e.timestamp) - staged.time) / 60_000);
    out.push({ host: e.asset, archive: eventRef(archive), upload: eventRef(e), minutesBetween: minutes });
  }
  return out.sort((a, b) => a.upload.timestamp.localeCompare(b.upload.timestamp)).slice(0, MAX_ROWS);
}

function notesFor(s: Omit<DataLeavingSummary, "notes">): string[] {
  const notes = [
    "Volume shows bytes that left; it does not show what the data was. Only rows an import kept are counted.",
  ];
  if (s.estimate)
    notes.push("Figures marked as estimates come from sampled flow records (GCP, sampled NetFlow).");
  if (s.counts.unmatchedAddresses)
    notes.push(
      "Network-sensor rows are listed under the internal address when the case cannot tie it to one host name; such a row can overlap that host's own reading.",
    );
  if (s.counts.legacyRows)
    notes.push(
      `${s.counts.legacyRows} byte-bearing row(s) were imported before byte counting was added and are not in these totals.`,
    );
  if (s.counts.unmeasured)
    notes.push(
      `${s.counts.unmeasured} flow record(s) to an external peer did not record the outbound direction and add nothing.`,
    );
  if (s.destinationCount > s.destinations.length)
    notes.push(
      `The ${s.destinations.length} largest of ${s.destinationCount} destinations are listed; the total counts all.`,
    );
  if (s.counts.evictedRows)
    notes.push(`The raw record dropped ${s.counts.evictedRows} row(s) at its size cap; totals may be low.`);
  if (s.undirected.length)
    notes.push(
      "SRUM and tool run summaries record volume with no destination; they are listed apart and never added to a destination.",
    );
  return notes;
}

export function buildDataLeaving(input: DataLeavingInput): DataLeavingSummary {
  const rows = dedupe(input.rows);
  const flows = passFlows(
    rows.filter((r) => r.transfer.kind === "flow"),
    input,
  );
  const undirected = passUndirected(rows.filter((r) => r.transfer.kind === "app"));
  const accs = [...flows.leaving.values()];
  const pairs = pairTotals(accs);
  // Totals over EVERY destination; only the displayed table is capped.
  const allDestinations = destinationTotals(pairs);
  const destinations = allDestinations.slice(0, MAX_ROWS);
  const leavingRows = accs
    .map(toRow)
    .sort((a, b) => b.bytes - a.bytes)
    .slice(0, MAX_ROWS);
  const base = {
    totalOut: allDestinations.reduce((n, d) => n + d.bytes, 0),
    estimate: allDestinations.some((d) => d.estimate),
    destinationCount: allDestinations.length,
    destinations,
    rows: leavingRows,
    undirected,
    hosts: hostVolumes({
      hosts: input.hosts,
      pairs: [...pairs.values()],
      undirected,
      internalHosts: flows.internalHosts,
      legacy: input.legacy,
      unmatchedAddresses: flows.unmatched.size,
    }),
    staging: stagingLinks(input.forensic),
    counts: {
      byteRows: rows.length,
      legacyRows: input.legacy.length,
      unattributable: flows.unattributable,
      unmatchedAddresses: flows.unmatched.size,
      unmeasured: flows.unmeasured,
      evictedRows: input.evictedRows ?? 0,
    },
  };
  return { ...base, notes: notesFor(base) };
}
