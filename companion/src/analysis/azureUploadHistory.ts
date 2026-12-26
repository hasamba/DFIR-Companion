// One upload's Azure source history (#3707, #3827): where each caller and each Key Vault identity
// called from, read over every Azure record of the upload — duplicates included, since a record
// already imported is still history. The whole-file importer builds it from its records; a streamed
// import builds it in the preliminary pass over the whole file, so no batch edge loses history.
//
// It also holds which storage key listings were refused (#4224): the begin record of a call does not say
// so, only a later record of the same call does.

import { getCI, getPath, str } from "./siemFieldPick.js";
import { cleanIp, normalizeTime } from "./siemImport.js";
import { callerHistory, type AzureCallSighting, type CallerHistory } from "./azureVmExtension.js";
import { createSourceHistory, type SourceHistory, type SourceSighting } from "./azureSourceHistory.js";
import { keyVaultFacts, keyVaultFailure, keyVaultSightings } from "./azureKeyVaultRead.js";
import { isListKeys } from "./azureStorageKeyListing.js";
import { keyDigest } from "./recordIdentity.js";

type Row = Record<string, unknown>;

export const AZURE_OP_KEYS = ["operationName.value", "operationName", "OperationNameValue", "OperationName"];
export const AZURE_IP_KEYS = [
  "httpRequest.clientIpAddress",
  "claims.ipaddr",
  "CallerIpAddress",
  "callerIpAddress",
];
export const AZURE_TIME_KEYS = ["eventTimestamp", "time", "TimeGenerated", "timeStamp"];
export const AZURE_RESOURCE_KEYS = ["resourceId", "ResourceId", "resourceGroupName", "ResourceGroup"];
const AZURE_STATUS_KEYS = ["status.value", "status", "ActivityStatusValue", "resultType", "ResultType"];
const CALLER_KEYS = ["caller", "Caller", "identity.claims.name"];
const KEY_VAULT_RE = /\/microsoft\.keyvault\/vaults\//i;
const AZURE_CORRELATION_ID_KEYS = ["correlationId", "CorrelationId"];
// Diagnostic settings carry the operation id under `properties`.
const AZURE_OPERATION_ID_KEYS = ["operationId", "OperationId", "properties.operationId"];

function pick(rec: Row, keys: string[]): string {
  for (const k of keys) {
    const v = k.includes(".") ? getPath(rec, k) : getCI(rec, k);
    const s = str(v).trim();
    if (s) return s;
  }
  return "";
}

/** The caller, IP, time, call id and outcome of one Azure record — what the extension-write check reads. */
export function azureSighting(rec: Row): AzureCallSighting {
  const correlationId = pick(rec, AZURE_CORRELATION_ID_KEYS);
  const operationId = pick(rec, AZURE_OPERATION_ID_KEYS);
  const status = pick(rec, AZURE_STATUS_KEYS);
  return {
    caller: pick(rec, CALLER_KEYS),
    ip: cleanIp(pick(rec, AZURE_IP_KEYS)),
    time: normalizeTime(pick(rec, AZURE_TIME_KEYS)),
    callId: correlationId || pick(rec, ["operationId", "OperationId"]),
    correlationId,
    operationId,
    op: pick(rec, AZURE_OP_KEYS),
    resource: pick(rec, AZURE_RESOURCE_KEYS),
    failed: /fail/i.test(status),
    succeeded: /^succe(?:ss|eded)$/i.test(status),
  };
}

/** The Key Vault sightings of one record (none for any other record). */
export function azureKeyVaultSightings(
  rec: Row,
  s: AzureCallSighting = azureSighting(rec),
): SourceSighting[] {
  const f = keyVaultFacts(rec, s.op, s.resource);
  return f ? keyVaultSightings(f, s.ip, s.time, s.callId) : [];
}

export interface AzureUploadHistory {
  callers: CallerHistory;
  keyVault: SourceHistory;
  /** This key-listing record is of a call that failed and never succeeded in the upload (#4224). */
  refusedListing(rec: Row): boolean;
  /** Add one Azure record (already through the diagnostic-settings adapter). */
  add(rec: Row): void;
}

/** One key-listing call: the same four parts as the usual-address check. "" when the record names no call. */
function listingCallKey(s: AzureCallSighting): string {
  if (!isListKeys(s.op) || !s.callId || !s.caller) return "";
  // A digest, not the text: a large upload keeps one key per call.
  return keyDigest([s.callId, s.op, s.resource, s.caller].join("\u0000").toLowerCase());
}

/** The key-listing calls of the upload with a stated result. Kept apart: the callers' own list is cleared. */
function createListingCalls(): { add(s: AzureCallSighting): void; refused(s: AzureCallSighting): boolean } {
  const outcomes = new Map<string, "failed" | "succeeded">();
  return {
    add(s) {
      if (!s.failed && !s.succeeded) return;
      const key = listingCallKey(s);
      if (key && outcomes.get(key) !== "succeeded") outcomes.set(key, s.succeeded ? "succeeded" : "failed");
    },
    refused(s) {
      const key = listingCallKey(s);
      return !!key && outcomes.get(key) === "failed";
    },
  };
}

export function createAzureUploadHistory(records: Iterable<Row> = []): AzureUploadHistory {
  const callers = callerHistory();
  const keyVault = createSourceHistory();
  const listings = createListingCalls();
  const add = (rec: Row): void => {
    // A cheap first look: a record with no caller and no vault (most diagnostics rows) adds nothing.
    if (!pick(rec, CALLER_KEYS) && !KEY_VAULT_RE.test(pick(rec, AZURE_RESOURCE_KEYS))) return;
    const s = azureSighting(rec);
    callers.add(s);
    listings.add(s);
    // A refused call must not make its address or client usual (#4151); it is still judged itself.
    const sightings = azureKeyVaultSightings(rec, s);
    if (sightings.length > 0 && !keyVaultFailure(rec, s.op)?.refused) sightings.forEach(keyVault.add);
  };
  for (const rec of records) add(rec);
  return { callers, keyVault, refusedListing: (rec) => listings.refused(azureSighting(rec)), add };
}
