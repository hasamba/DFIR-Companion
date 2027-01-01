import { boundedAggKey } from "./aggKey.js";
import type { Severity } from "./stateTypes.js";
import { createCanonicalEvent, type CanonicalEventEnvelope } from "./canonicalEvent.js";
import { withSourceArtifactHash } from "./canonicalArtifactHash.js";
import {
  extractRecords,
  aggregateEvents,
  addIoc,
  oneLine,
  isObject,
  getCI,
  getPath,
  normalizeTime,
  cleanIp,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateMappedRecords, type LineRecordLedger } from "./lineRecordGate.js";
import { createProviderIdentifier, oktaRecordId } from "./providerRecordIdentity.js";
import { viewFieldsOf } from "./viewFields.js";

// Deterministic importer for the Okta System Log (API v1 `/api/v1/logs`) — the identity ingest path
// for orgs that federate through Okta rather than Entra. Sibling of m365Import.ts; no AI call.
//
// Okta grades its own records with a `severity` field, but that field describes OPERATIONAL
// importance to the Okta admin (INFO/WARN/ERROR), not maliciousness to an investigator — a
// successful attacker login is INFO. Severity is therefore DERIVED from the eventType, the same way
// the SIEM importer derives it per event id, and Okta's own value is ignored. This is not a
// detection engine: every mapping below is "this operation is worth an analyst's attention", not
// "this is an attack".
//
// The tradecraft the table encodes is account-takeover and persistence in the IdP: MFA factors
// removed or reset, policies weakened, API tokens minted, admin roles granted, sessions
// impersonated, OAuth grants consented. Those are the actions that turn one phished password into
// durable access, and they are the reason an Okta log is worth importing at all.

type Row = Record<string, unknown>;

export interface OktaImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  /** This attempt's import debug recorder (#1736): decisions and counts only, never row content. */
  debug?: ImportDebugRecorder;
  /** Every Okta record read, duplicates included (the person sign-in record, #4386). */
  onRecords?: (records: readonly Row[]) => void;
}

export interface OktaParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number;
  kept: number;
  dropped: number;
  groups: number;
  format: string; // "okta-system-log" | "empty"
}

interface EventDef {
  severity: Severity;
  mitre?: string[];
}

// Curated high-signal Okta event types → derived severity + MITRE. Keys are exact eventType values,
// lowercased. Anything absent falls to the prefix heuristics below, then Info.
const OKTA_EVENTS: Record<string, EventDef> = {
  // ── Authentication ──
  "user.session.start": { severity: "Info", mitre: ["T1078.004"] },
  "user.authentication.sso": { severity: "Info", mitre: ["T1078.004"] },
  "user.session.impersonation.initiate": { severity: "High", mitre: ["T1078.004"] },
  "user.session.impersonation.grant": { severity: "High", mitre: ["T1078.004"] },
  "user.account.lock": { severity: "Medium", mitre: ["T1110"] },
  "user.account.unlock": { severity: "Medium" },

  // ── MFA tampering: the single most load-bearing group here. Removing or resetting a factor is
  //    how an attacker who has the password keeps access past the next login.
  "user.mfa.factor.deactivate": { severity: "High", mitre: ["T1556.006"] },
  "user.mfa.factor.suspend": { severity: "High", mitre: ["T1556.006"] },
  "user.mfa.factor.reset_all": { severity: "High", mitre: ["T1556.006"] },
  "system.mfa.factor.deactivate": { severity: "High", mitre: ["T1556.006"] },
  "user.mfa.factor.activate": { severity: "Medium", mitre: ["T1556.006"] },
  "user.mfa.factor.update": { severity: "Medium", mitre: ["T1556.006"] },
  "user.authentication.auth_via_mfa": { severity: "Info" },

  // ── Credential and recovery changes ──
  "user.account.reset_password": { severity: "Medium", mitre: ["T1098"] },
  "user.account.update_password": { severity: "Medium", mitre: ["T1098"] },
  "user.account.unlock_by_admin": { severity: "Medium" },
  "user.account.report_suspicious_activity_by_enduser": { severity: "Medium" },

  // ── Privilege and tenancy ──
  "user.account.privilege.grant": { severity: "High", mitre: ["T1098.003"] },
  "group.user_membership.add": { severity: "Medium", mitre: ["T1098"] },
  "user.lifecycle.create": { severity: "Medium", mitre: ["T1136.003"] },
  "user.lifecycle.activate": { severity: "Medium", mitre: ["T1136.003"] },
  "user.lifecycle.delete.initiated": { severity: "Medium" },

  // ── Durable programmatic access ──
  "system.api_token.create": { severity: "High", mitre: ["T1098.001"] },
  "app.oauth2.client.credential.create": { severity: "High", mitre: ["T1098.001"] },
  "app.oauth2.as.consent.grant": { severity: "High", mitre: ["T1528"] },
  "application.user_membership.add": { severity: "Medium", mitre: ["T1098"] },
  "application.lifecycle.create": { severity: "Medium" },

  // ── Policy weakening: a rule change that drops MFA for a group is silent and total. ──
  "policy.lifecycle.update": { severity: "High", mitre: ["T1556"] },
  "policy.rule.update": { severity: "High", mitre: ["T1556"] },
  "policy.rule.delete": { severity: "High", mitre: ["T1556"] },
  "policy.lifecycle.delete": { severity: "High", mitre: ["T1556"] },
  "zone.update": { severity: "Medium", mitre: ["T1556"] },

  // ── Federation tampering (Golden SAML territory) ──
  "system.idp.lifecycle.create": { severity: "High", mitre: ["T1484.002"] },
  "system.idp.lifecycle.update": { severity: "High", mitre: ["T1484.002"] },
};

// Prefix fallbacks for the long tail, so a type Okta adds later still lands somewhere sensible
// rather than silently at Info. Checked in order; first match wins.
const PREFIX_RULES: ReadonlyArray<readonly [string, EventDef]> = [
  ["user.mfa.", { severity: "Medium", mitre: ["T1556.006"] }],
  ["policy.", { severity: "Medium", mitre: ["T1556"] }],
  ["system.idp.", { severity: "Medium", mitre: ["T1484.002"] }],
  ["system.api_token.", { severity: "Medium", mitre: ["T1098.001"] }],
  ["app.oauth2.", { severity: "Medium", mitre: ["T1528"] }],
];

// Which event types a FAILURE on is credential-access signal. Okta namespaces its types, so the
// prefixes are the contract: session start/end, the authentication family, and the MFA challenge
// path. Everything else (policy, app, token, group, user lifecycle) can fail for a hundred
// operational reasons that have nothing to do with guessing a password.
const AUTH_EVENT_PREFIXES = [
  "user.session.",
  "user.authentication.",
  "user.mfa.attempt",
  "user.mfa.factor.verify",
  "system.push.send_factor_verify",
] as const;

function isAuthEvent(eventType: string): boolean {
  const key = eventType.trim().toLowerCase();
  return AUTH_EVENT_PREFIXES.some((p) => key.startsWith(p));
}

function defFor(eventType: string): EventDef {
  const key = eventType.trim().toLowerCase();
  const exact = OKTA_EVENTS[key];
  if (exact) return exact;
  for (const [prefix, def] of PREFIX_RULES) if (key.startsWith(prefix)) return def;
  return { severity: "Info" };
}

// An Okta System Log record always carries eventType + published. Anything without both is another
// product's JSON and is skipped rather than guessed at.
function isOktaEvent(rec: Row): boolean {
  return Boolean(getCI(rec, "eventType")) && Boolean(getCI(rec, "published"));
}

function text(value: unknown): string {
  return typeof value === "string" ? value : value == null ? "" : String(value);
}

// The first target worth naming — the app or user the operation acted on. Okta sends an array with
// mixed types; an AppInstance is the most useful to an analyst, else the first entry with a name.
function namedTargets(rec: Row): Row[] {
  const targets = getCI(rec, "target");
  return Array.isArray(targets) ? targets.filter(isObject) : [];
}

const appTarget = (rec: Row): Row | undefined =>
  namedTargets(rec).find((t) => /appinstance|app/i.test(text(getCI(t, "type"))));

const nameOf = (target: Row | undefined): string =>
  target ? text(getCI(target, "displayName") || getCI(target, "alternateId")) : "";

const targetLabel = (rec: Row): string => nameOf(appTarget(rec) ?? namedTargets(rec)[0]);

/** An Okta record and its place in the upload, counted over every record of the file. */
interface OktaRecord {
  rec: Row;
  index: number;
}

/**
 * `outcome.result` -> the stored outcome (#4178). SKIPPED and CHALLENGE are left out: neither says that
 * the action succeeded or failed. A Map: the value is free text from the file.
 */
const STORED_OUTCOME = new Map<string, string>([
  ["SUCCESS", "success"],
  ["ALLOW", "success"],
  ["FAILURE", "failure"],
  ["DENY", "denied"],
  ["UNKNOWN", "unknown"],
]);

/**
 * The outcome, the time and the record, and nothing else. The client address stays in `labelAddresses`
 * (canonicalLabelAddresses.ts), and the actor and the action stay in the text: account pools, finding
 * grouping and the cloud passes read those fields.
 */
function oktaEnvelope({ rec, index }: OktaRecord): CanonicalEventEnvelope {
  const observed = text(getCI(rec, "published"));
  const outcome = STORED_OUTCOME.get(text(getPath(rec, "outcome.result")).trim().toUpperCase());
  const recordId = oktaRecordId(rec);
  return createCanonicalEvent({
    event: { category: "cloud", type: "identity-event", ...(outcome ? { outcome } : {}) },
    time: { observed, normalized: normalizeTime(observed) },
    evidence: {
      rawRecords: [
        { source: "okta-system-log", locator: `record:${index}`, ...(recordId ? { recordId } : {}) },
      ],
    },
    producer: { importer: "okta", parserVersion: "1", mappingVersion: "okta-system-log-v1" },
    rawFieldMap: { "time.observed": ["published"], "event.outcome": ["outcome.result"] },
  });
}

function mapEvent(record: OktaRecord, sink: Map<string, SiemIoc>, debug?: ImportDebugRecorder): MappedEvent {
  const { rec } = record;
  const eventType = text(getCI(rec, "eventType"));
  const alternateId = getPath(rec, "actor.alternateId");
  const actor = text(alternateId || getPath(rec, "actor.displayName"));
  if (actor) debug?.field("user", alternateId ? "actor.alternateId" : "actor.displayName");
  const ip = cleanIp(text(getPath(rec, "client.ipAddress")));
  const city = text(getPath(rec, "client.geographicalContext.city"));
  const country = text(getPath(rec, "client.geographicalContext.country"));
  const result = text(getPath(rec, "outcome.result"));
  const reason = text(getPath(rec, "outcome.reason"));
  const target = targetLabel(rec);
  const failed = /failure|deny|skipped/i.test(result);

  const def = defFor(eventType);
  let severity = def.severity;
  const mitre = [...(def.mitre ?? [])];
  // A failure is a different event from a success, but only an AUTHENTICATION failure is
  // brute-force signal. Tagging every failed operation T1110 reported a rejected policy edit or a
  // failed provisioning call as password guessing, which is a different claim about the attacker
  // entirely. Non-auth failures keep the [FAILED] annotation and their own derived severity — they
  // are still worth reading, just not as credential access.
  if (failed && isAuthEvent(eventType)) {
    if (severity === "Info") severity = "Medium";
    if (!mitre.includes("T1110")) mitre.push("T1110");
  }
  if (ip) addIoc(sink, "ip", ip);

  let description = `Okta ${eventType}`;
  if (actor) description += ` by ${actor}`;
  if (target) description += ` → ${oneLine(target).slice(0, 120)}`;
  if (ip) description += ` from ${ip}`;
  if (city || country) description += ` (${[city, country].filter(Boolean).join(", ")})`;
  if (failed) description += ` [FAILED${reason ? `: ${oneLine(reason).slice(0, 80)}` : ""}]`;
  description = description.slice(0, 600);

  return {
    timestamp: normalizeTime(text(getCI(rec, "published"))),
    description,
    severity,
    mitre,
    ...(ip ? { labelAddresses: [{ address: ip, role: "source" as const }] } : {}),
    aggKey: boundedAggKey(`okta|${eventType}|${actor}|${ip}|${result}`.toLowerCase()),
    sources: ["Okta"],
    canonical: oktaEnvelope(record),
    ...viewFieldsOf({ user: actor, sourceAddress: ip, application: nameOf(appTarget(rec)) }), // #4389
  };
}

const EMPTY: OktaParseResult = {
  events: [],
  iocs: [],
  total: 0,
  kept: 0,
  dropped: 0,
  groups: 0,
  format: "empty",
};

/** The upload's Okta records (anything else is skipped, with its reason on the debug record). */
function readOkta(
  input: string,
  { debug, onRecords }: OktaImportOptions,
): { total: number; records: OktaRecord[] } {
  const trimmed = input.trim();
  if (!trimmed) return { total: 0, records: [] };
  const all = extractRecords(trimmed).records;
  const records: OktaRecord[] = [];
  for (const [index, raw] of all.entries()) {
    if (!isObject(raw)) debug?.skipped("not_an_object");
    else if (!isOktaEvent(raw)) debug?.skipped("unrecognized_record");
    else records.push({ rec: raw, index });
  }
  onRecords?.(records.map((r) => r.rec));
  return { total: all.length, records };
}

function finishOkta(
  total: number,
  mapped: MappedEvent[],
  iocSink: Map<string, SiemIoc>,
  opts: OktaImportOptions,
  duplicates = 0,
  provenance?: AggregateProvenance,
): OktaParseResult {
  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(provenance ? { provenance } : {}),
  });
  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  return {
    events,
    iocs: [...iocSink.values()].slice(0, opts.maxIocs ?? 5000),
    total,
    kept: events.length,
    // A record the ledger skipped as already imported is not "dropped" (#3361).
    dropped: Math.max(0, total - duplicates - represented),
    groups,
    format: mapped.length || duplicates ? "okta-system-log" : "empty",
  };
}

export function parseOktaSystemLog(input: string, opts: OktaImportOptions = {}): OktaParseResult {
  const { total, records } = readOkta(input, opts);
  if (total === 0) return EMPTY;
  const iocSink = new Map<string, SiemIoc>();
  const mapped = records.map((record) => mapEvent(record, iocSink, opts.debug));
  return withSourceArtifactHash(finishOkta(total, mapped, iocSink, opts), input);
}

/**
 * The import path (#3361): every Okta record is classified against the case's record ledger before it
 * is aggregated, so a record an earlier, overlapping export already brought in is not counted again.
 * Identity is the record's `uuid`. Without a ledger this is parseOktaSystemLog.
 */
export async function parseOktaSystemLogGated(
  input: string,
  opts: OktaImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<OktaParseResult> {
  if (!opts.recordLedger) return parseOktaSystemLog(input, opts);
  const { total, records } = readOkta(input, opts);
  if (total === 0) return EMPTY;
  const iocSink = new Map<string, SiemIoc>();
  const identify = createProviderIdentifier("okta");
  const { rows, duplicates } = await gateMappedRecords(
    opts.recordLedger,
    records,
    ({ rec }) => identify(rec, oktaRecordId(rec), text(getCI(rec, "published"))),
    (record) => mapEvent(record, iocSink, opts.debug),
  );
  const result = finishOkta(total, rows, iocSink, opts, duplicates, opts.recordLedger.provenance);
  return withSourceArtifactHash(result, input);
}
