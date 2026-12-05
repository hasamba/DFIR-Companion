// The "Data leaving the network" summary (#3235): the shapes the rollup produces and the panel, the
// route and the report section read. Types only.

import type { ForensicEvent, Severity } from "./stateTypes.js";
import type { TransferVolume } from "./transferVolume.js";

/** One event carrying a byte counter, as the rollup reads it (from either timeline). */
export interface ByteRow {
  id: string;
  timestamp: string;
  asset?: string;
  processName?: string;
  srcIp?: string;
  dstIp?: string;
  port?: number;
  srcPort?: number; // with the protocol, what tells two flows on one address pair apart
  protocol?: string;
  source: string; // the first tool that reported the row
  severity: Severity;
  description: string; // clipped for the evidence list
  inForensic: boolean; // the row is in the forensic timeline (a "jump" target), not only the raw record
  transfer: TransferVolume;
  /** A log importer's record-ledger group (#3294): two such groups are two sets of records. */
  recordGroup?: string;
}

/** A row from a byte-bearing importer that predates the counters: it has bytes only in its text. */
export interface LegacyByteRow {
  id: string;
  timestamp: string;
  asset?: string;
  source: string;
}

/** One event behind a number. */
export interface EvidenceRef {
  id: string;
  timestamp: string;
  source: string;
  bytes?: number; // what this event contributed, when it contributed a counted figure
  description: string;
  inForensic: boolean;
}

export interface SourceBytes {
  source: string;
  bytes: number;
}

/** How a host name was arrived at for a row. */
export type HostBasis = "name" | "address" | "not-recorded";

/** Bytes from one host (and process) to one external destination. */
export interface LeavingRow {
  host: string;
  hostBasis: HostBasis;
  process: string; // "" when no source named one
  destination: string;
  ports: number[];
  bytes: number; // the largest single-source total: two sources measuring one path are not added
  bySource: SourceBytes[];
  first: string;
  last: string;
  estimate: boolean; // a contributing source calls its counts an estimate (sampled)
  partial: boolean; // a contributing counter was truncated or a direction was not recorded
  evidence: EvidenceRef[];
  evidenceCount: number;
}

/** Volume a host-local counter recorded with no destination at all (SRUM, an rclone run summary). */
export interface UndirectedRow {
  host: string;
  hostBasis: HostBasis;
  process: string;
  source: string;
  bytes: number;
  intervals: number; // distinct SRUM intervals counted (0 for a summary)
  first: string;
  last: string;
  partial: boolean;
  evidence: EvidenceRef[];
  evidenceCount: number;
}

export interface DestinationTotal {
  destination: string;
  bytes: number; // summed over hosts; per host, the largest single-source total
  hosts: string[];
  sources: string[];
  estimate: boolean;
  first: string;
  last: string;
  evidenceCount: number;
}

/**
 * - outbound: counted bytes to an external destination
 * - undirected: volume recorded with no destination (SRUM / tool summary) and nothing external
 * - internal-only: byte telemetry exists but every destination it names is internal
 * - legacy: only rows imported before byte counting was added
 * - none: no byte telemetry for this host
 */
export type HostVolumeState = "outbound" | "undirected" | "internal-only" | "legacy" | "none";

export interface HostVolume {
  host: string;
  state: HostVolumeState;
  bytesOut?: number; // only when state is "outbound" — never a 0 standing in for "unknown"
  note: string;
}

/** A staged archive and the upload exfilCorrelate.ts paired with it (a time association). */
export interface StagingLink {
  host: string;
  archive: EvidenceRef;
  upload: EvidenceRef;
  minutesBetween: number;
}

export interface DataLeavingSummary {
  totalOut: number;
  estimate: boolean;
  destinationCount: number; // every external destination; `destinations` lists the largest
  destinations: DestinationTotal[];
  rows: LeavingRow[];
  undirected: UndirectedRow[];
  hosts: HostVolume[];
  staging: StagingLink[];
  counts: {
    byteRows: number; // distinct counted rows after deduplication
    legacyRows: number;
    unattributable: number; // flow rows with no internal side (or no valid external side)
    unmatchedAddresses: number; // internal addresses with external bytes not matched to a host name
    unmeasured: number; // flow records to an external peer that did not record the outbound direction
    evictedRows: number; // rows the raw record dropped at its cap (any kind)
  };
  notes: string[];
}

/** The report writer's source for the section: the rollup over the report's own filtered rows. */
export type DataLeavingReportSource = (
  caseId: string,
  forensic: readonly ForensicEvent[],
) => Promise<DataLeavingSummary>;
