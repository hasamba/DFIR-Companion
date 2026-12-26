// Deterministic importer for Azure Storage resource diagnostic logs (#931 item 4) — the data-plane
// half of the storage key→read correlation. Existing importers already grade the control-plane
// signal (storageAccounts/listKeys/action, High/T1552.001, in cloudActivityImport.ts); nothing
// imported the actual blob/queue/table/file reads Azure Storage itself logs, so there was nothing
// to join the key listing to.
//
// Schema (fetched live from learn.microsoft.com/azure/storage/blobs/monitor-blob-storage-reference
// — the same shape across Blob/Table/Queue/File diagnostic logs, per Microsoft's own docs):
//
//   { "time": "...", "resourceId": ".../storageAccounts/acct1/blobServices/default",
//     "category": "StorageRead", "operationName": "GetBlob", "statusCode": 200,
//     "callerIpAddress": "1.2.3.4:1111", "uri": "https://acct1.blob.core.windows.net/cont1/obj1?...",
//     "identity": { "type": "OAuth" | "Kerberos" | "SAS Key" | "Account Key" | "Anonymous",
//       "tokenHash": "<opaque, format varies by auth type — never the raw key/SAS>",
//       "requester": { "objectId", "tenantId", "upn", "uniqueName", "appId" },
//       "authorization": [{ "result": "Granted" | "Denied" }] },
//     "properties": { "accountName": "acct1" } }
//
// SECURITY: SAS auth is commonly expressed as query parameters (?sv=...&sig=...). The query
// string is stripped from `uri` before it ever touches a description, a canonical field, or an
// IOC — container/object come from the PATH ONLY.
//
// Feeds the existing #908 bulk-read pass (cloudBulkRead.ts) UNCHANGED for reads: `operationName`
// is rendered as "get blob"/"list blobs", the exact tokens that pass's `actionFromDescription`
// already anticipates for Azure. A non-2xx request never gets that label, so a denied/failed
// request can never be miscounted as a successful read (the shared pass's own lack of an outcome
// check for OTHER providers is tracked separately as #1106, not inherited here).
//
// Pure, deterministic, NO AI call.

import type { Severity } from "./stateTypes.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { withSourceArtifactHash } from "./canonicalArtifactHash.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import {
  extractRecords,
  aggregateEvents,
  addIoc,
  cleanIp,
  isObject,
  getCI,
  str,
  oneLine,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { isUnreadableTime, normalizeTimeOrEmpty } from "./undatedTime.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateMappedRecords, type LineRecordLedger } from "./lineRecordGate.js";
import { azureStorageRecordId, createProviderIdentifier } from "./providerRecordIdentity.js";
import type { RecordGate } from "./cloudRecordGate.js";
import { gateRows, isDuplicateRecord } from "./cloudRecordGate.js";
import {
  LIST_OPS,
  READ_OPS,
  byteCount,
  containerObjectFromUri,
  isStorageTableRow,
  maskSas,
  normalizeMechanism,
  normalizeStorageRecord,
  stripPort,
} from "./azureStorageLogRecord.js";
import { STORAGE_LOG_TALLIED_VERSION } from "./canonicalStorageKeyUse.js";
import { createStorageReadGroups, type StorageReadGroups } from "./azureStorageReadGroups.js";

type Row = Record<string, unknown>;

export interface AzureStorageLogImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  /** This attempt's import debug recorder (#1736): decisions and counts only, never row content. */
  debug?: ImportDebugRecorder;
}

// No `hostname` — this is a cloud control-plane-adjacent source, not an endpoint import; matches
// M365ImportOptions'/CloudActivityImportOptions' own result shape, not SiemParseResult's.
export interface AzureStorageLogParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number;
  kept: number;
  dropped: number;
  groups: number;
  format: string;
  /** Records kept undated because their time is not a time (#3783). */
  undatedTimes: number;
}

export const AZURE_STORAGE_LOG_SOURCE = "Azure Storage Logs";

// Also satisfies isAzure()'s looser check (operationName + resourceId/correlationId) in
// importDetect.ts — MUST be checked before isAzure() there, or every storage log mis-routes to
// the generic Activity Log importer, which has no idea what `identity.tokenHash`/`GetBlob` mean.
// A Log Analytics table row (StorageBlobLogs and its siblings, #3709) is flat — no `identity` object —
// and carries OperationName + CorrelationId, which isAzure() would claim as Activity too.
export function isAzureStorageLog(s: Row): boolean {
  return (
    (/^storage(?:read|write|delete)$/i.test(str(getCI(s, "category")).trim()) &&
      isObject(getCI(s, "identity"))) ||
    isStorageTableRow(s)
  );
}

// ───────────────────────────── value helpers ─────────────────────────────

const WRITE_OPS =
  /^(?:putblob|putblock|putblocklist|appendblock|createfile|putfile|insertentity|putmessage|createqueue|createshare|createcontainer)$/i;
const DELETE_OPS =
  /^(?:deleteblob|deletecontainer|deletefile|deleteshare|deletequeue|deleteentity|clearmessages)$/i;

/** operationName -> the exact "get blob"/"list blobs" tokens cloudBulkRead.ts's regex expects. */
function renderReadAction(op: string): string {
  const k = op.trim().toLowerCase();
  if (LIST_OPS.test(k)) return "list blobs";
  if (READ_OPS.test(k)) return "get blob";
  return "";
}

function renderWriteAction(op: string): string {
  const k = op.trim().toLowerCase();
  if (DELETE_OPS.test(k)) return "delete blob";
  if (WRITE_OPS.test(k)) return "put blob";
  return op.trim();
}

function isDenied(identity: Row): boolean {
  const auth = getCI(identity, "authorization");
  if (!Array.isArray(auth)) return false;
  return auth.some((a) => isObject(a) && /denied/i.test(str(getCI(a, "result"))));
}

// ───────────────────────────── per-record mapping ─────────────────────────────

export function mapAzureStorageLogRecord(
  raw: Row,
  sink: Map<string, SiemIoc>,
  recordIndex: number,
  debug?: ImportDebugRecorder,
): MappedEvent | null {
  const rec = normalizeStorageRecord(raw);
  const category = str(getCI(rec, "category")).trim();
  if (!/^storage(?:read|write|delete)$/i.test(category)) {
    debug?.skipped("non_storage_category");
    return null;
  }

  const op = oneLine(str(getCI(rec, "operationName"))).trim();
  if (!op) {
    debug?.skipped("missing_required_field");
    return null;
  }

  const observed = str(getCI(rec, "time")).trim();
  const timestamp = normalizeTimeOrEmpty(observed);
  if (isUnreadableTime(observed, timestamp)) debug?.observed("empty_timestamp");

  const statusCode = Number(getCI(rec, "statusCode"));
  const success = Number.isFinite(statusCode) && statusCode >= 200 && statusCode < 300;

  // Azure Storage's own diagnostic log field, recorded by Azure's own request-handling
  // infrastructure at call time — edge-observed, not client-asserted (#1184 audit).
  const ip = cleanIp(stripPort(str(getCI(rec, "callerIpAddress"))));
  if (ip) addIoc(sink, "ip", ip);

  const uri = str(getCI(rec, "uri")).trim();
  const { container, object } = containerObjectFromUri(uri);
  const properties = getCI(rec, "properties");
  const props: Row = isObject(properties) ? properties : {};
  const accountName = str(getCI(props, "accountName")).trim();
  const responseBytes = byteCount(getCI(props, "responseBodySize"));
  const userAgent = boundedTextTo(maskSas(oneLine(str(getCI(props, "userAgentHeader"))).trim()), 160);
  const statusText = maskSas(oneLine(str(getCI(rec, "statusText"))).trim()).slice(0, 80);
  const resource = [accountName, container, object].filter(Boolean).join("/") || accountName;

  const identity = getCI(rec, "identity");
  const identityObj = isObject(identity) ? identity : {};
  const mechanism = normalizeMechanism(str(getCI(identityObj, "type")));
  // Never the raw key/SAS — Azure's own tokenHash is already an opaque, non-reversible fingerprint,
  // though its FORMAT varies by auth type (a compound value for Account Key/SAS, a bare hash for
  // OAuth) — stored verbatim, never re-labelled as "a SHA-256 hash".
  const tokenHash = oneLine(str(getCI(identityObj, "tokenHash"))).trim();
  const requester = getCI(identityObj, "requester");
  const requesterName = isObject(requester)
    ? str(getCI(requester, "upn")).trim() ||
      str(getCI(requester, "uniqueName")).trim() ||
      str(getCI(requester, "objectId")).trim()
    : "";
  const denied = isDenied(identityObj);

  let action = "";
  let severity: Severity = "Info";
  const mitre: string[] = [];
  if (/^storageread$/i.test(category)) {
    // Only a genuinely successful request gets the action label cloudBulkRead.ts groups on — a
    // denied/failed read must never be counted as a successful one (Codex design review finding).
    action = success ? renderReadAction(op) : "";
    severity = success ? "Low" : "Info";
  } else {
    action = renderWriteAction(op);
    severity = denied || mechanism === "anonymous" ? "Medium" : "Info";
    if (denied) mitre.push("T1530");
  }
  if (!action) action = op;

  let description = `Azure Storage ${op} (${category})`;
  if (accountName) description += ` on ${accountName}`;
  if (container) description += `/${container}${object ? `/${object}` : ""}`;
  description += ` via ${mechanism}`;
  if (requesterName) description += ` by ${requesterName}`;
  if (ip) description += ` from ${ip}`;
  if (!success) description += ` [statusCode ${Number.isFinite(statusCode) ? statusCode : "unknown"}]`;
  if (statusText && !success) description += ` [${statusText}]`;
  if (responseBytes !== null && responseBytes > 0) description += ` (${responseBytes} bytes)`;
  if (userAgent) description += ` (ua ${userAgent})`;
  if (denied) description += " [authorization denied]";
  description = boundedTextTo(maskSas(description), 600);

  return {
    timestamp,
    description,
    severity,
    mitre,
    // Codex review (P1): the reader's identity (requester name, credential fingerprint, source
    // IP) MUST be in the key — cloudBulkRead.ts's own grouping is explicitly principal + credential
    // + source, and without these dimensions here two different readers of the same object
    // collapse into one row, with only the first reader's identity surviving.
    aggKey: boundedAggKey(
      `azure-storage|${op}|${accountName}|${container}|${object}|${mechanism}|${success ? "ok" : "fail"}|${requesterName}|${tokenHash}|${ip}`.toLowerCase(),
    ),
    sources: [AZURE_STORAGE_LOG_SOURCE],
    srcIp: ip || undefined,
    canonical: createCanonicalEvent({
      event: {
        category: "cloud",
        type: "storage-object-op",
        // The RENDERED action (Codex review, P1) — readCloudRecord() in cloudBulkRead.ts prefers
        // canonical.event.action over description parsing, and its regex only matches "get
        // blob"/"list blobs", never the raw unspaced operationName. Storing `op` here silently
        // made every successful Azure Storage read invisible to the bulk-read pass.
        action,
        outcome: success ? "success" : "failure",
      },
      ...(requesterName ? { actor: { kind: "account", name: requesterName } } : {}),
      ...(ip ? { network: { source: { address: ip, provenance: "edge-observed" } } } : {}),
      cloud: { provider: "azure", ...(resource ? { resource } : {}) },
      authentication: {
        mechanism,
        ...(tokenHash ? { credentialId: tokenHash } : {}),
      },
      time: { observed, normalized: timestamp },
      evidence: { rawRecords: [{ source: "azure-storage-log", locator: `record:${recordIndex}` }] },
      producer: {
        importer: "azure-storage-log",
        parserVersion: "1",
        mappingVersion: STORAGE_LOG_TALLIED_VERSION,
        ruleVersions: [STORAGE_LOG_TALLIED_VERSION],
      },
    }),
  };
}

// ───────────────────────────── record extraction ─────────────────────────────

function extractAzureStorageLog(text: string): Row[] {
  const { records } = extractRecords(text);
  return records.filter(isObject).map(normalizeStorageRecord);
}

// ───────────────────────────── top level ─────────────────────────────

export function parseAzureStorageLog(
  text: string,
  opts: AzureStorageLogImportOptions = {},
): AzureStorageLogParseResult {
  const records = extractAzureStorageLog(text);
  const sink = new Map<string, SiemIoc>();
  const groups = createStorageReadGroups();
  const mapped = records.flatMap((rec, index) => {
    groups.observe(rec);
    groups.add(rec);
    return mapAzureStorageLogRecord(rec, sink, index, opts.debug) ?? [];
  });
  return withSourceArtifactHash(finishAzureStorageLog(records.length, mapped, sink, groups, opts), text);
}

function finishAzureStorageLog(
  total: number,
  mapped: MappedEvent[],
  sink: Map<string, SiemIoc>,
  readGroups: StorageReadGroups,
  opts: AzureStorageLogImportOptions,
  duplicates = 0,
  provenance?: AggregateProvenance,
): AzureStorageLogParseResult {
  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(provenance ? { provenance } : {}),
  });
  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  // The caller + container read summaries (#3709) come after the per-operation rows and are never
  // capped by them: they are what carries a credential read burst to the forensic timeline.
  const summaries = readGroups.rows();
  return {
    events: [...events, ...summaries],
    iocs: [...sink.values()].slice(0, opts.maxIocs ?? 5000),
    total,
    kept: events.length,
    // A record the ledger skipped as already imported is not "dropped" (#3361).
    dropped: Math.max(0, total - duplicates - represented),
    groups,
    format: "azure-storage-log",
    // Counted before aggregation; the envelope keeps the raw text the row was read with.
    undatedTimes: mapped.filter((m) => isUnreadableTime(m.canonical?.time?.observed ?? "", m.timestamp))
      .length,
  };
}

/**
 * The import path (#3361): every request record is classified against the case's record ledger before
 * it is aggregated, so a request an earlier, overlapping export already brought in is not counted
 * again. Identity is the request id (`correlationId`) with its resource, operation and time. Without a
 * ledger this is parseAzureStorageLog.
 */
export async function parseAzureStorageLogGated(
  text: string,
  opts: AzureStorageLogImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<AzureStorageLogParseResult> {
  if (!opts.recordLedger) return parseAzureStorageLog(text, opts);
  const records = extractAzureStorageLog(text).map((rec, index) => ({ rec, index }));
  const sink = new Map<string, SiemIoc>();
  const groups = createStorageReadGroups();
  for (const { rec } of records) groups.observe(rec); // also the records the case already holds
  const identify = storageRecordIdentifier();
  const { rows, duplicates } = await gateMappedRecords(
    opts.recordLedger,
    records,
    ({ rec }) => identify(rec),
    ({ rec, index }) => {
      groups.add(rec); // only a record the case does not hold yet is summarized
      return mapAzureStorageLogRecord(rec, sink, index, opts.debug);
    },
  );
  const result = finishAzureStorageLog(
    records.length,
    rows,
    sink,
    groups,
    opts,
    duplicates,
    opts.recordLedger.provenance,
  );
  return withSourceArtifactHash(result, text);
}

/** One import's record identifier (a normalized record → the ledger identity the whole-file path uses). */
export function storageRecordIdentifier(): (
  rec: Row,
) => ReturnType<ReturnType<typeof createProviderIdentifier>> {
  const identify = createProviderIdentifier("azure-storage");
  return (rec) => identify(rec, azureStorageRecordId(rec), str(getCI(rec, "time")));
}

/**
 * One batch of a streamed import (#3709): normalized records, gated by the case ledger, mapped one
 * row per operation (unaggregated — the stream budgets them). Every record the case does not hold
 * yet also feeds `readGroups`, the import's caller + container read summaries.
 */
export function mapAzureStorageBatch(
  records: Row[],
  ctx: { gate?: RecordGate; base: number; debug?: ImportDebugRecorder; readGroups?: StorageReadGroups },
): { mapped: MappedEvent[]; rowRecords: number[]; iocs: SiemIoc[]; undatedTimes: number } {
  const sink = new Map<string, SiemIoc>();
  const mapped: MappedEvent[] = [];
  const rowRecords: number[] = [];
  records.forEach((rec, i) => {
    ctx.readGroups?.observe(rec);
    if (isDuplicateRecord(ctx.gate, i)) return;
    ctx.readGroups?.add(rec);
    const row = mapAzureStorageLogRecord(rec, sink, ctx.base + i, ctx.debug);
    for (const r of gateRows(ctx.gate, i, row ? [row] : [])) {
      mapped.push(r);
      rowRecords.push(i);
    }
  });
  const undatedTimes = mapped.filter((m) =>
    isUnreadableTime(m.canonical?.time?.observed ?? "", m.timestamp),
  ).length;
  return { mapped, rowRecords, iocs: [...sink.values()], undatedTimes };
}
