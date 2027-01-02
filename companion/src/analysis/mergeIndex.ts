import type { ForensicEvent } from "./stateTypes.js";
import {
  cleanDescription,
  eventHashes,
  eventPath,
  LEAPP_ROW,
  MOBILE_ORIGIN_TAG,
  shortHost,
  withSignature,
} from "./correlate.js";
import { yearOf } from "./timeYearClamp.js";
import { readingKeyHash } from "./correlateLineage.js";
import { DERIVED_NOTE_NAMES } from "./derivedNote.js";
import { isHiddenStream, isMark } from "./downloadExecution.js";
import { TIMESTOMP_CORROBORATION_MARKER } from "./timestompCorroborate.js";
import { isRpcPipeCall, isSmbStagedWrite } from "./smbExecution.js";
import { PRECURSOR_CLASSES } from "./ransomwarePrecursor.js";
import { CLOUD_AUDIT_RE, COVERAGE_EVENT_ID, isGeneratedCoverageRow } from "./cloudMetadataAccess.js";
import { LOGGING_COVERAGE_ID, readCloudRecord, roleAssumptions } from "./cloudBulkRead.js";
import { isBulkPassId } from "./cloudBulkReadSummaryId.js";
import { isStorageKeyJoinInput } from "./azureStorageKeyToRead.js";
import { isAws, isObjectRecord, selectsObjects } from "./objectLoggingWindow.js";
import { isOpenPrecursorCheck, isPrecursorChange } from "./cloudPrecursorMerge.js";
import { isOpenTrafficFlow, threatIntelOf } from "./azureThreatMerge.js";
import { isAgwJoinable } from "./agwJoinMerge.js";
import { isAwsFlowEvent } from "./awsFlowResourceAttribution.js";
import { readBrowsing } from "./serviceAccountBrowsing.js";
import { commandOf, configRisks, escapeBehavior } from "./containerEscape.js";
import { isTransferToolRow } from "./transferToolStaging.js";
import { isToolStoreRow } from "./toolStoreFolder.js";
import { isRunKeyValueRow } from "./runKeyExecution.js";
import { isJndiInput } from "./jndiInjection.js";

/**
 * What the incremental importer merge keeps per forensic row (#1874), computed from the row exactly
 * as the next merge will read it. Stored in the case database (caseSqliteWorkerMerge.ts).
 *
 * - `timeMs`: the time byEventTime sorts on (null when unparseable — it sorts last).
 * - `year` / `yearInferred`: the clamp's histogram vote and whether the clamp may move the row.
 * - `keys`: every correlation bucket the row sits in (correlate.ts groupEvents), UNSCOPED — a whole
 *   hash or path bucket, never the host-split part, because host scoping reads the whole bucket.
 * - `flags`: TRIGGER when some chain pass could act on the case because of this row (then the merge
 *   takes the full path); LOAD when a pass that reads only rows like it could (the merge then reads
 *   every such row, and the pass runs over all of them); PROCESS / CLOUD_AUDIT feed the metadata
 *   coverage row's case-wide condition; AWS_LAUNCH / AWS_FLOW count AWS compute summaries and AWS
 *   VPC flow rows, and the merge falls back when a case holds both (#2539).
 */
export interface MergeIndexEntry {
  timeMs: number | null;
  year: number | null;
  yearInferred: boolean;
  keys: string[];
  flags: number;
}

export const MERGE_FLAG_TRIGGER = 1;
export const MERGE_FLAG_PROCESS = 2;
export const MERGE_FLAG_CLOUD_AUDIT = 4;
/** A row a subset-safe pass reads: every merge reads all of them (mergeLoadAlways). */
export const MERGE_FLAG_LOAD = 8;
/** An AWS compute summary: the flow resource attribution's launch index reads it (#2539). */
export const MERGE_FLAG_AWS_LAUNCH = 16;
/** An AWS VPC flow row: the rows the flow attribution passes rewrite (#2539). */
export const MERGE_FLAG_AWS_FLOW = 32;
/** An AWS row: the dated object-logging note starts at the earliest one in the case (#2544). */
export const MERGE_FLAG_AWS = 64;

/**
 * The correlation bucket keys of a row, as groupEvents would key it (on its signature-stamped copy).
 * Each step's key is coarser than or equal to the step's own bucket, so a set closed under these keys
 * holds every bucket that touches it whole.
 */
export function correlationKeys(event: ForensicEvent): string[] {
  const e = withSignature(event);
  const keys = new Set<string>();
  const host = shortHost(e.asset);
  const cleaned = cleanDescription(e.description);
  const exact = `${e.timestamp} ${cleaned} ${host}`;
  keys.add(`x:${exact}`);
  // A reading a merged row hides (#3261): the row's hashes meet the hash of a re-import's own key, even
  // when the shown row shares no other key with it (an EDR row shown over a record reading, #3260).
  keys.add(`k:${readingKeyHash(`${e.timestamp} ${cleaned}`)} ${host}`);
  for (const h of e.recordReadingKeys ?? []) keys.add(`k:${h} ${host}`);
  // The LEAPP legacy join (#988) pairs an untagged row's exact key with a tagged row's legacy key.
  if (LEAPP_ROW.test(cleaned)) {
    keys.add(
      MOBILE_ORIGIN_TAG.test(cleaned)
        ? `l:${e.timestamp} ${cleaned.replace(MOBILE_ORIGIN_TAG, "")} ${host}`
        : `l:${exact}`,
    );
  }
  if (e.sourceRecordId) keys.add(`r:${e.sourceRecordId} ${host}`);
  for (const h of eventHashes(e)) keys.add(`h:${h}`);
  const path = eventPath(e);
  if (path) keys.add(`p:${path.path}`);
  if (e.pid !== undefined) {
    keys.add(`i:${host}|${e.pid}`);
    if (e.chainSignature) keys.add(`s:${e.chainSignature}`);
  }
  return [...keys];
}

// Derived notes the chain passes never strip or recompute, or that importers and settle write: a row
// carrying one is inert for the chain. Every other registered note belongs to a pass that re-reads or
// strips it, so its presence makes the merge take the full path. A note added to the registry later
// is a trigger until someone shows it is inert.
const INERT_NOTES = new Set([
  "Azure command", // azureCallFold (#4136): written at import, no chain pass reads or strips it
  "Azure role grant", // azureCallFold (#4167): written at import, like "Azure command"
  "unexpected parent", // processLifetime: per-row rule, marked rows are skipped
  "sacrificial process", // processLifetime: needs an injector, which is a trigger
  "initial access", // initialAccess: marked rows are skipped, never stripped
  "confirmed exfiltration", // exfilCorrelate: never stripped
  "timestomp corroboration", // timestompCorroborate: never stripped
  "ransomware precursors", // ransomwarePrecursor: never stripped; its rows are LOAD rows anyway
  "ransomware precursor", // cloudPrecursorMerge (#2563): never stripped; marked rows are skipped
  "BEC pairing", // m365BecMerge (#2570): never stripped; its rows are LOAD rows anyway
  "threat address", // azureThreatMerge (#3724): never stripped; raised rows are skipped; inputs are LOAD rows
  "waf verdict", // agwJoinMerge (#3718): rewritten only on rows it can recount, which are LOAD rows
  "new credential sign-in", // entraAppCredentialSignIn (#4008): read from the block, never stripped; inputs are LOAD rows
  "new credential read", // entraAppCredentialRead: read from the block, never stripped; inputs are LOAD rows
  "cloud bulk read", // summaries: re-produced only from read records, which are LOAD rows (#2536)
  "renamed binary",
  "build-time",
  "shared source mtime",
  "inherited modified time",
  "CLR usage log",
  "own-child handle",
  "normal OS behaviour",
  "setting only read", // powershellSettingRead: written by the import seam, no chain pass reads it
  "steady replication", // mdeHuntingReplication (#4140): written at import, no chain pass reads it
  "transfer tool staged", // transferToolStaging: its rows are LOAD rows, read on every merge
  "attack tool store", // toolStoreFolder: its rows are LOAD rows, read on every merge
  "look-alike account", // lookalikeCaseAccount: written by the import settle, no chain pass reads it
  "metadata credential access", // cloudMetadataAccess: per-row passes, the note is never stripped or re-read (#2539)
  "AI reading", // aiPartnerNote (#4077): re-judged only when the note it names changes, which the flags above cover
  "also in the web server log", // webTransferFold (#4172): rewritten after the chain, from LOAD rows
  "also in the gateway log", // webTransferFold (#4172): likewise
  "also matched rule", // matchedRuleNote (#4196): written when rows join, no chain pass reads or strips it
  "also reported", // otherFindingsNote: likewise
]);
const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const TRIGGER_NOTE = new RegExp(
  `\\[(?:${DERIVED_NOTE_NAMES.filter((n) => !INERT_NOTES.has(n))
    .map(escapeRe)
    .join("|")}):`,
  "u",
);
const PRECURSOR_TECHNIQUES = new Set(PRECURSOR_CLASSES.flatMap((c) => c.techniques));

/**
 * Why a chain pass could act on the case because of this row, or null. The contract (#1874): when no
 * row of the whole timeline has a trigger, every pass in runTimelineChain is the identity or a
 * per-row rewrite, so running the chain over only the rows a delta touches gives the full result.
 * Each entry is a superset of the pass's own "is there anything to do" test; see the pass modules.
 */
export function mergeTrigger(e: ForensicEvent): string | null {
  // The cloud coverage row as generated (#2504): its note is advice that no pass reads, and the one
  // pass that rewrites the row, metadataCoverageEvent, is handled by the incremental merge itself.
  // Everything else about the row is still judged, on the row without that note.
  if (isGeneratedCoverageRow(e)) return mergeTrigger({ ...e, description: "" });
  const description = e.description ?? "";
  const mitre = e.mitreTechniques ?? [];
  const c = e.canonical;
  if (TRIGGER_NOTE.test(description)) return "a correlation note";
  if ((e.sources ?? []).includes("Email")) return "email delivery";
  if (e.processName && /executable memory region flagged|malfind/i.test(description))
    return "memory injection";
  // The only rows the timestomp pass changes; with none, it returns its input.
  if (
    mitre.includes("T1070.006") &&
    !description.includes(TIMESTOMP_CORROBORATION_MARKER) &&
    /MFT/i.test((e.sources ?? []).join(" "))
  )
    return "timestomp";
  // The download pass's own "anything to corroborate" test; with neither, it only strips its notes.
  if (isMark(e) || isHiddenStream(e)) return "download mark or hidden stream";
  if (c?.quarantine || c?.quarantineAttribute) return "quarantine record";
  if (isSmbStagedWrite(e) || isRpcPipeCall(e) !== null) return "SMB staging or pipe call";
  if (c?.defender) return "Defender record";
  if (isRunKeyValueRow(e)) return "Run-key value";
  if (c?.mobile) return "mobile record";
  if (c?.event?.category === "process" && (c.event.type === "remote_thread" || c.event.type === "tamper"))
    return "process injection";
  if (/certutil/i.test(`${e.processName ?? ""} ${e.commandLine ?? ""} ${description}`)) return "certutil";
  if (readBrowsing(e) !== null) return "browsing record";
  const cmd = commandOf(e);
  if (escapeBehavior(cmd).length > 0 || configRisks(cmd).length > 0) return "container command";
  if (e.labIntel !== undefined) return "lab intel";
  return null;
}

/**
 * Whether a pass that reads only its own rows could read this one (#1874): the archive-staging →
 * upload link (exfilCorrelate.ts reads staging rows and transfer candidates, nothing else) and the
 * ransomware-precursor clustering (ransomwarePrecursor.ts reads rows carrying a precursor technique).
 * The transfer-tool staging join (transferToolStaging.ts, #1955) reads only rows whose path names a
 * transfer tool or its config. The cloud bulk-read pass (cloudBulkRead.ts summarizeBulkReads, #2536)
 * groups cloud object reads — checked before the asset test, because cloud rows often carry none —
 * and, once it has output, also reads role assumptions and S3 object records and replaces its own
 * rows by id, so those are LOAD rows too (#2544; incrementalMergeBulkTail.ts places what it re-emits).
 * The storage key → read join (azureStorageKeyToRead.ts, #2539) reads key listings, account-key
 * use rows and object ops — also checked before the asset test (Azure rows carry none); the merge falls back
 * whenever those rows form a join. The instance-metadata passes are per-row rewrites and need
 * nothing here; AWS compute summaries and flows are counted instead (MERGE_FLAG_AWS_LAUNCH/FLOW),
 * because flow rows are numerous and reading them all would hit the read limit.
 * All are supersets of what the pass reads; the merge reads every such
 * row, so the pass sees all of its input, in timeline order, however many of them the delta touched.
 */
export function mergeLoadAlways(e: ForensicEvent): boolean {
  if (readCloudRecord(e) !== null) return true;
  // What else the bulk-read pass reads once it has output (#2544): the role assumptions a group's
  // verdict rests on, every S3 object record (the dated note holds only with none before its anchor),
  // and the rows it replaces by id — its summaries and its truncation row.
  if (roleAssumptions([e]).length > 0 || isObjectRecord(e) || isBulkPassId(e.id)) return true;
  if (isStorageKeyJoinInput(e)) return true;
  // The time-aware object-logging note's anchor: without it held, a stored note never refreshes (#2564).
  if (selectsObjects(e)) return true;
  // The note itself, so a later import with an earlier object record can withdraw it (#2564).
  if (e.id === LOGGING_COVERAGE_ID) return true;
  // The cross-upload precursor join (#2563): every privileged change and every open check is held,
  // so the pass raises a stored check when the change arrives, and a new check over a stored change.
  if (isPrecursorChange(e) || isOpenPrecursorCheck(e)) return true;
  // The M365 BEC pairings across batches and uploads (#2570): every side, partner and target alike.
  if (e.canonical?.m365Bec) return true;
  // The Azure traffic analytics threat join (#3724): every threat address and every flow no threat has
  // graded yet, so a stored flow is raised when its threat file arrives. Forensic flow rows are Low+ only.
  if (threatIntelOf(e) !== null || isOpenTrafficFlow(e)) return true;
  // The App Gateway WAF join (#3718): every WAF row, and every access row a WAF verdict from another
  // upload can grade or recount (raised ones too, so "3 of 40" can become "4 of 40").
  if (e.canonical?.agwWaf || isAgwJoinable(e)) return true;
  // The new-credential joins (#4008, entraAppCredentialRead.ts): every part, whichever log arrives second.
  if (e.canonical?.entraCredentialAdd || e.canonical?.entraAppSignIn || e.canonical?.entraAppRead)
    return true;
  // The gateway log ↔ web server log fold (#4172): every file-transfer row with request IDs, both sides.
  if (e.canonical?.webTransferJoin) return true;
  // The JNDI join (#3273): a stored JVM lookup and a shell child a later import adds — before the
  // asset test, since two rows with no host still pair on the empty host key.
  if (isJndiInput(e)) return true;
  if (!e.asset) return false;
  const mitre = e.mitreTechniques ?? [];
  if (mitre.includes("T1560.001") || mitre.includes("T1041")) return true;
  if (/^SRUM total:/.test(e.description ?? "")) return true;
  if (isTransferToolRow(e) || isToolStoreRow(e)) return true;
  return mitre.some((t) => PRECURSOR_TECHNIQUES.has(t));
}

/** The index entry of a row as the next merge will read it. `clean` is decided by the caller. */
export function mergeIndexEntry(e: ForensicEvent): MergeIndexEntry {
  const t = Date.parse(e.timestamp);
  let flags = mergeTrigger(e) ? MERGE_FLAG_TRIGGER : 0;
  if (mergeLoadAlways(e)) flags |= MERGE_FLAG_LOAD;
  if (e.id !== COVERAGE_EVENT_ID && e.processName) flags |= MERGE_FLAG_PROCESS;
  if (e.id !== COVERAGE_EVENT_ID && CLOUD_AUDIT_RE.test(e.description ?? "")) flags |= MERGE_FLAG_CLOUD_AUDIT;
  if (e.canonical?.awsCompute) flags |= MERGE_FLAG_AWS_LAUNCH;
  if (isAwsFlowEvent(e)) flags |= MERGE_FLAG_AWS_FLOW;
  if (isAws(e)) flags |= MERGE_FLAG_AWS;
  return {
    timeMs: Number.isNaN(t) ? null : t,
    year: yearOf(e.timestamp),
    yearInferred: e.yearInferred === true,
    keys: correlationKeys(e),
    flags,
  };
}
