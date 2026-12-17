import { createHash } from "node:crypto";
import type { MappedEvent, SiemIoc } from "./siemImport.js";
import { mapSignIn } from "./m365Import.js";
import { mapSpSignIn } from "./entraAuditImport.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { canonicalJson, type CloudRecordIdentity } from "./cloudRecordIdentity.js";
import { field, jsonArray, MDE_HUNTING_SOURCE, plainText, readField } from "./mdeHuntingFields.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { entraSignInEvidence, type SignInEvidence } from "./entraSignInObservation.js";

// Defender XDR advanced-hunting sign-in tables (#3688): AADSignInEventsBeta / EntraIdSignInEvents
// (users) and AADSpnSignInEventsBeta / EntraIdSpnSignInEvents (service principals). Each row is
// translated to the Microsoft Graph sign-in shape and mapped by the Entra importer's own mappers, so
// an AH sign-in reads, grades and aggregates exactly like the same sign-in from a Graph export:
// a success is Info, a credential failure Medium (T1110), a high or compromised risk High.
//
// The old and new table names hold the same sign-ins under the same ReportId. Each sign-in gets a
// record identity (`mde-signin|<tenant>|<ReportId>`) for the case's cloud-record ledger, whose
// payload hash is taken over the translated projection — not the raw row, which differs between the
// twins (`Type`, columns one name has and the other lacks). Importing one twin after the other then
// skips the second as duplicates, across files and within one file.
//
// A user sign-in also records the sign-in observation and spray candidate a Graph sign-in records
// (#3713), through the same shared helper, so password-spray and MFA-fatigue detection cover it.

type Row = Record<string, unknown>;

const DESCRIPTION_MAX = 600;

// RiskLevelAggregated / RiskLevelDuringSignIn: 0 not set, 1 none, 10 low, 50 medium, 100 high.
const RISK_LEVEL: Readonly<Record<number, string>> = { 0: "", 1: "", 10: "low", 50: "medium", 100: "high" };
// RiskState: 0 none, 1 confirmed safe, 2 remediated, 3 dismissed, 4 at risk, 5 confirmed compromised.
const RISK_STATE: Readonly<Record<number, string>> = {
  0: "",
  1: "",
  2: "",
  3: "",
  4: "atRisk",
  5: "confirmedCompromised",
};
// Worst first; the Entra mapper grades high / confirmedcompromised / atrisk High and medium Medium.
const RISK_ORDER = ["confirmedcompromised", "high", "atrisk", "medium", "low"];
// ConditionalAccessStatus: 0 policies applied, 1 applying them failed, 2 not applied (not shown).
const CA_STATUS: Readonly<Record<string, string>> = {
  "0": "applied",
  success: "applied",
  "1": "failed",
  failure: "failed",
  "2": "",
  notapplied: "",
};

function decodeCode(raw: string, table: Readonly<Record<number, string>>, unknownLabel: string): string {
  if (!raw) return "";
  if (/^-?\d+$/.test(raw)) {
    const known = table[Number(raw)];
    return known ?? `${unknownLabel} ${raw}`; // an undocumented code is shown raw, never graded
  }
  return /^none$/i.test(raw) ? "" : raw;
}

/** The single worst risk among the three risk columns, so a "none" in one never masks another. */
function worstRisk(row: Row): string {
  const values = [
    decodeCode(field(row, "RiskLevelDuringSignIn"), RISK_LEVEL, "risk level"),
    decodeCode(field(row, "RiskLevelAggregated"), RISK_LEVEL, "risk level"),
    decodeCode(field(row, "RiskState"), RISK_STATE, "risk state"),
  ].filter(Boolean);
  const rank = (v: string): number => {
    const i = RISK_ORDER.indexOf(v.toLowerCase());
    return i === -1 ? RISK_ORDER.length : i;
  };
  return [...values].sort((a, b) => rank(a) - rank(b))[0] ?? "";
}

function conditionalAccess(row: Row): string {
  const raw = field(row, "ConditionalAccessStatus");
  if (!raw) return "";
  return CA_STATUS[raw.toLowerCase()] ?? `status ${raw}`;
}

/** LogonType ships as a JSON-array string (`["nonInteractiveUser"]`); the Graph mapper reads signInEventTypes. */
function signInEventTypes(row: Row): string[] {
  const raw = readField(row, "LogonType");
  const list = jsonArray(raw).map(plainText).filter(Boolean);
  return list.length ? list : [plainText(raw)].filter(Boolean);
}

function errorCode(row: Row): unknown {
  const raw = readField(row, "ErrorCode");
  return plainText(raw) === "" ? undefined : raw; // a `{}` null is an unreadable status, not a success
}

/** A user sign-in row in the Graph sign-in shape `mapSignIn` reads. */
export function graphUserSignIn(row: Row): Row {
  const city = field(row, "City");
  const country = field(row, "Country");
  const ua = field(row, "UserAgent");
  return {
    userPrincipalName: field(row, "AccountUpn") || field(row, "AccountObjectId"),
    userDisplayName: field(row, "AccountDisplayName"),
    appDisplayName: field(row, "Application") || field(row, "ResourceDisplayName"),
    ipAddress: field(row, "IPAddress"),
    status: { errorCode: errorCode(row) },
    riskLevelDuringSignIn: worstRisk(row),
    ...(city || country ? { location: { city, countryOrRegion: country } } : {}),
    ...(ua ? { userAgent: ua } : {}),
    signInEventTypes: signInEventTypes(row),
    createdDateTime: field(row, "Timestamp") || field(row, "TimeGenerated"),
    id: field(row, "ReportId"),
    conditionalAccess: conditionalAccess(row),
  };
}

/** A service-principal sign-in row in the Graph shape `mapSpSignIn` reads. */
export function graphSpSignIn(row: Row): Row {
  return {
    servicePrincipalId: field(row, "ServicePrincipalId"),
    servicePrincipalName: field(row, "ServicePrincipalName") || field(row, "Application"),
    appId: field(row, "ApplicationId"),
    resourceId: field(row, "ResourceId"),
    resourceDisplayName: field(row, "ResourceDisplayName"),
    ipAddress: field(row, "IPAddress"),
    resourceTenantId: field(row, "ResourceTenantId") || field(row, "TenantId"),
    status: { errorCode: errorCode(row) },
    createdDateTime: field(row, "Timestamp") || field(row, "TimeGenerated"),
    id: field(row, "ReportId"),
  };
}

/** The Entra mapper's canonical envelope, re-stamped as this importer's record (not a Graph one). */
function restamp(row: MappedEvent, index: number, recordId: string, mapping: string): MappedEvent {
  if (!row.canonical) return row;
  const {
    schemaVersion: _v,
    evidence: _e,
    producer: _p,
    fieldProvenance: _f,
    fieldProvenanceDefaults: _d,
    ...normalized
  } = row.canonical;
  const canonical = createCanonicalEvent({
    ...normalized,
    evidence: {
      rawRecords: [
        { source: "mde-advanced-hunting", locator: `record:${index}`, ...(recordId ? { recordId } : {}) },
      ],
    },
    producer: { importer: "mdehunting", parserVersion: "1", mappingVersion: mapping },
  });
  return { ...row, canonical };
}

/** Map one AH user or service-principal sign-in row. */
export function mapAhSignIn(
  row: Row,
  spn: boolean,
  sink: Map<string, SiemIoc>,
  index: number,
  debug?: ImportDebugRecorder,
): MappedEvent {
  const recordId = field(row, "ReportId");
  if (spn) {
    const mapped = mapSpSignIn(graphSpSignIn(row), sink, index);
    return { ...restamp(mapped, index, recordId, "mde-spnsignin-v1"), sources: [MDE_HUNTING_SOURCE] };
  }
  const graph = graphUserSignIn(row);
  const mapped = mapSignIn(graph, sink, index, debug);
  const ca = plainText(graph.conditionalAccess);
  return {
    ...restamp(mapped, index, recordId, "mde-signin-v1"),
    description: ca
      ? boundedTextTo(`${mapped.description} [conditional access: ${ca}]`, DESCRIPTION_MAX)
      : mapped.description,
    aggKey: boundedAggKey(`${mapped.aggKey}|ca:${ca}`),
    sources: [MDE_HUNTING_SOURCE],
  };
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

/**
 * The ledger identity of one sign-in row: the tenant and ReportId under this importer's own
 * namespace (a Graph export of the same sign-in has a different id and is not claimed), with the
 * payload hash taken over the translated projection the mappers read.
 */
export function ahSignInIdentity(row: Row, spn: boolean): CloudRecordIdentity {
  const projection = spn ? graphSpSignIn(row) : graphUserSignIn(row);
  const payloadHash = sha256(canonicalJson(projection));
  const family = spn ? "mde-spnsignin" : "mde-signin";
  const reportId = field(row, "ReportId");
  if (!reportId) return { key: `${family}|sha256:${payloadHash}`, payloadHash, hashIdentified: true };
  const tenant = (field(row, "TenantId") || field(row, "ResourceTenantId")).toLowerCase();
  return { key: `${family}|${tenant}|${reportId}`, payloadHash, hashIdentified: false };
}

/**
 * The observation and spray candidate of one AH user sign-in (#3713), read through the Graph
 * importer's own helper. The tenant is added to a COPY of the translated row: the projection
 * `graphUserSignIn` returns is what the ledger hashes, so it must not change. ResourceTenantId is
 * the Entra tenant the sign-in was made to; TenantId (which a Log Analytics-shaped export can fill
 * with the workspace's tenant) is the fallback. `recordId` is the AH ledger key: AH and Graph ids
 * differ, so the store keeps both copies of a sign-in both exports hold, and the detectors collapse
 * them (spray on ip|tenant|account|second|outcome, fatigue on tenant|account|success second).
 * An AH row holds no MFA step detail, so a bare 500121 stays "unconfirmed" and never counts as a
 * rejected prompt.
 */
export function ahSignInEvidence(row: Row, index: number, recordId?: string): SignInEvidence {
  const rec: Row = {
    ...graphUserSignIn(row),
    resourceTenantId: field(row, "ResourceTenantId") || field(row, "TenantId"),
    sessionId: field(row, "SessionId"),
    correlationId: field(row, "CorrelationId"),
  };
  return entraSignInEvidence(rec, `record:${index}`, recordId);
}
