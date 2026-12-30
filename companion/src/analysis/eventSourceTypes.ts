// Where a ForensicEvent's record and its time came from. Types only, so stateTypes.ts (the shared
// layer) can carry the fields without growing past its size limit.
import type { AiRowFields } from "./aiRowTypes.js";
import type { FileIdentity } from "./fileIdentity.js";
import type { TransferVolumeFields } from "./transferVolume.js";
import type { EventViewFields } from "./viewFields.js";

// Where an aggregated cloud event came from (#2301). `group` keys its member records in the case's
// provenance relation (analysis/cloudRecordStore.ts; GET /cases/:id/source-records/:group pages them);
// `refs` is a bounded sample of record identities and `count` all of them. `conflict`: a member
// shared its record id with a DIFFERENT payload already imported. `hashIdentified`: a member had no
// provider id and is identified by its content hash.
export interface SourceRecords {
  group: string;
  count: number;
  refs: string[];
  conflict?: boolean;
  hashIdentified?: boolean;
}

/** The optional time-basis field a ForensicEvent carries (#2684). */
export interface EventTimeBasisFields {
  // "scan": `timestamp` is when the scanner looked, not when the artifact's event happened — a THOR
  // row that fell back to the scan time. A coverage gap that closes on such a row is the wait before
  // collection (gapEdgeClass.ts). Importer-only: stripAiExtractedFrom drops it from every model delta.
  timeBasis?: "scan";
}

/** The optional file-identity field a ForensicEvent carries (#2731) — importer-only, see fileIdentity.ts. */
export interface FileIdentityFields {
  fileIdentity?: FileIdentity;
}

/** Which tools read the ONE log record behind a row (#3203); set only by correlate (correlateLineage.ts). */
export interface RecordLineageFields {
  recordReaders?: string[]; // sources that read THAT record here, at its time
  // The record `recordReaders` describes, set only when it is not this row's own `sourceRecordId`: an
  // EDR row shown over a merged record reading (#3260). Read by the lineage only, never by correlation.
  recordReadersRecordId?: string;
  // Short hashes (16 hex of sha256) of the exact keys — time + cleaned text — of record readings folded
  // into this row but not shown (#3261): a re-import of one dedups onto this row. A hash, never the
  // text, so no adversary string or host name rides past the anonymizer's known-field masking.
  recordReadingKeys?: string[];
}

/** The drive letter and the NT volume number of one file's volume, as correlatePath.ts reads them. */
export interface PathVolumes {
  drive: string;
  ntVolume: string;
}

/** Both names of the volume `path` is on, when merged rows recorded both; set only by correlate (#4248). */
export interface PathVolumeFields {
  pathVolumes?: PathVolumes;
}

/** Every optional field group above, as one ForensicEvent extends it. */
export interface EventSourceFields
  extends
    AiRowFields,
    EventTimeBasisFields,
    FileIdentityFields,
    PathVolumeFields,
    RecordLineageFields,
    TransferVolumeFields, // #3235 byte counters, importer-only
    EventViewFields {} // #4389 timeline column values, importer-only
