import type { Severity } from "./stateTypes.js";
import type { LabelAddress } from "./canonicalLabelAddresses.js";
import {
  aggregateEvents,
  addIoc,
  oneLine,
  isObject,
  getCI,
  normalizeTime,
  cleanIp,
  worst,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import { stampSourceArtifactHash } from "./canonicalEvent.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateRows, isDuplicateRecord, type RecordGate } from "./cloudRecordGate.js";
import { MDE_HUNTING_SOURCE, hasColumn, readField } from "./mdeHuntingFields.js";
import { ahTableOf, isInventoryTable } from "./mdeHuntingTables.js";
import { readMdeHuntingRecords } from "./mdeHuntingRecords.js";
import { isUnreadableTime, normalizeTimeOrEmpty, recordLeftUndated } from "./undatedTime.js";
import { ahSignInEvidence, ahSignInIdentity, mapAhSignIn } from "./mdeHuntingSignIn.js";
import { sprayPatternRows, SPRAY_PATTERNS_MAX, type SprayCandidate } from "./passwordSprayFanout.js";
import { boundedAggKey } from "./aggKey.js";
import { tellApart } from "./mdeHuntingDistinct.js";
import { foldSteadyReplication, type ReplicationRequest } from "./mdeHuntingReplication.js";
import { createServerCommandBurst, markRepeats, withBursts } from "./serverCommandBurst.js";
import { createPortScan, outgoingPort, withPortScans } from "./portScan.js";
import type { StoredAuthObservation } from "./authObservationStore.js";
import { mapEmailTables, type EmailTableRow } from "./mdeHuntingEmail.js";
import { mapInventoryRow } from "./mdeHuntingInventory.js";
import {
  offensiveGrades,
  isProcessCreation,
  processViewOf,
  recordedCommandSpan,
  type MdeProcessView,
} from "./mdeHuntingProcess.js";
import type { CloudRecordIdentity } from "./cloudRecordIdentity.js";

export { MDE_HUNTING_SOURCE, readField } from "./mdeHuntingFields.js";

// Deterministic importer for Microsoft 365 Defender / Defender XDR advanced-hunting exports (#2097).
// One AH export can mix table shapes in one file — DeviceEvents (endpoint, with DeviceName and the
// InitiatingProcess* actor), IdentityDirectoryEvents (MDI, DeviceName → DestinationDeviceName) and
// CloudAppEvents (no device; AccountObjectId / AccountDisplayName). Every row carries Timestamp and
// ActionType, which is what this importer keys on.
//
// Before this importer the file fell to the SIEM catch-all: everything Low, no host on cloud rows,
// and nothing graded the two signals that matter in a Golden SAML chain — directory replication
// requested from a machine that is not the destination DC (DCSync, T1003.006) and an LDAP read of
// the AD FS DKM container (the key that decrypts the token-signing certificate, T1552.004).
//
// Tables without an ActionType (#3688) — sign-ins, email, inventory — are recognised by table name or
// column set (mdeHuntingTables.ts) and mapped by their own modules: sign-ins exactly like Entra
// sign-ins, email joined on NetworkMessageId, inventory as Info super-timeline rows.
//
// Plain rows default Low, matching the SIEM importer. Only the named shapes in GRADE_RULES, and the
// Defender detections / offensive-tool runs of mdeHuntingProcess.ts (#3707), are graded up. This is
// not a detection engine: each rule is "worth an analyst's attention".

type Row = Record<string, unknown>;

export interface MdeHuntingImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  /** This attempt's import debug recorder (#1736): decisions and counts only, never row content. */
  debug?: ImportDebugRecorder;
  /** Pre-extracted records, so the ingest layer reads the upload once (#3688). */
  records?: Array<Record<string, unknown>>;
  /** The case ledger's verdict per SIGN-IN record (#3688); `signInPositions` maps a record index to its slot. */
  recordGate?: RecordGate;
  signInPositions?: ReadonlyMap<number, number>;
  provenance?: AggregateProvenance;
}

export interface MdeHuntingParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number;
  kept: number;
  dropped: number;
  groups: number;
  format: string; // "mde-advanced-hunting" | "empty"
  /** The user sign-ins' spray candidates (#3713); importBatch is stamped by the ingest layer. */
  sprayCandidates: SprayCandidate[];
  /** The user sign-ins' observations for the sign-in observation store (#3713). */
  signInObservations: Array<Omit<StoredAuthObservation, "importBatch">>;
  // The sign-ins of records the case already holds (#4063): never stored again, only held.
  sharedSignIns: Array<Omit<StoredAuthObservation, "importBatch">>;
  /** Action rows kept undated because their time is not a time (#3783). */
  undatedTimes: number;
}

const DEFAULT_SEVERITY: Severity = "Low";
const DESCRIPTION_CAP = 600;
const CLAUSE_CAP = 240;
const TIME_KEYS = ["Timestamp", "TimeGenerated"] as const;
// Any one of these beside Timestamp + ActionType marks an AH row rather than arbitrary JSON.
const AH_ANCHOR_KEYS = ["DeviceName", "AccountObjectId", "AdditionalFields", "ReportId"] as const;
const HASH_KEYS = ["SHA256", "InitiatingProcessSHA256"] as const;
const IP_KEYS = ["IPAddress", "RemoteIP"] as const;

const ADFS_DKM_DN_RE = /CN=ADFS,CN=Microsoft,CN=Program Data/i;
const DOMAIN_ADMINS_FILTER_RE = /memberOf=CN=Domain Admins/i;
const REPLICATION_ACTION_RE = /^directory services replication$/i;
const LDAP_ACTION_RE = /^ldapsearch$/i;
const DELEGATED_GRANT_RE = /^add delegated permission grant/i;

function text(value: unknown): string {
  return typeof value === "string" ? value : value == null ? "" : String(value);
}

function str(row: Row, name: string): string {
  return text(readField(row, name)).trim();
}

/** An event-table row: a time key, a non-empty ActionType string, and one AH anchor column. */
function isActionRow(s: Row): boolean {
  // A blank time cell still marks the shape; the row is kept undated (#3865).
  if (!TIME_KEYS.some((k) => hasColumn(s, k))) return false;
  const action = readField(s, "ActionType");
  if (typeof action !== "string" || !action.trim()) return false;
  return AH_ANCHOR_KEYS.some((k) => readField(s, k) != null);
}

/** Detection signature: an event-table row, or a row of a table without ActionType (#3688). */
export function looksLikeMdeHunting(s: Row): boolean {
  return isActionRow(s) || ahTableOf(s) !== null;
}

/**
 * The ledger identities of an upload's sign-in records (#3688), and each one's slot by record index.
 * Only sign-ins are identified: they are the rows an export ships twice (old and new table name).
 */
export function mdeSignInIdentities(records: readonly unknown[]): {
  identities: CloudRecordIdentity[];
  positions: Map<number, number>;
} {
  const identities: CloudRecordIdentity[] = [];
  const positions = new Map<number, number>();
  records.forEach((raw, index) => {
    if (!isObject(raw) || isActionRow(raw)) return;
    const table = ahTableOf(raw);
    if (table !== "signin" && table !== "spnsignin") return;
    positions.set(index, identities.length);
    identities.push(ahSignInIdentity(raw, table === "spnsignin"));
  });
  return { identities, positions };
}

// Python-repr dicts (`{'a': False}`) appear in some AH re-exports; convert them only as a fallback.
const REPR_WORDS: Record<string, string> = { True: "true", False: "false", None: "null" };
const REPR_SIMPLE_ESCAPES: Record<string, string> = {
  n: "\n",
  t: "\t",
  r: "\r",
  b: "\b",
  f: "\f",
  "0": "\0",
};
/** Python repr's hex escapes and their digit counts: \xNN, \uNNNN and the non-BMP \UNNNNNNNN. */
const REPR_HEX_ESCAPES: Record<string, number> = { x: 2, u: 4, U: 8 };

/** Decode one backslash escape at s[i] (the char after the backslash); returns text and next index. */
function readReprEscape(s: string, i: number): [string, number] | null {
  const c = s[i];
  const hexLen = REPR_HEX_ESCAPES[c];
  if (hexLen) {
    const hex = s.slice(i + 1, i + 1 + hexLen);
    if (!new RegExp(`^[0-9a-fA-F]{${hexLen}}$`).test(hex)) return null;
    const code = parseInt(hex, 16);
    if (code > 0x10ffff) return null;
    return [String.fromCodePoint(code), i + 1 + hexLen];
  }
  if (c in REPR_SIMPLE_ESCAPES) return [REPR_SIMPLE_ESCAPES[c], i + 1];
  if (c === "\\" || c === "'" || c === '"') return [c, i + 1];
  // Python keeps an unrecognised escape verbatim, backslash included — never drop it (#2109).
  return [`\\${c}`, i + 1];
}

/** Read a quoted string starting at s[start]; returns its JSON encoding and the index after it. */
function readReprString(s: string, start: number): [string, number] | null {
  const quote = s[start];
  let out = "";
  let i = start + 1;
  while (i < s.length) {
    const c = s[i];
    if (c === quote) return [JSON.stringify(out), i + 1];
    if (c !== "\\") {
      out += c;
      i += 1;
      continue;
    }
    if (i + 1 >= s.length) return null;
    const esc = readReprEscape(s, i + 1);
    if (!esc) return null;
    out += esc[0];
    i = esc[1];
  }
  return null;
}

/**
 * Quote-aware Python-repr to JSON: strings of either quote style are re-encoded verbatim, and only
 * bare True/False/None outside strings are mapped. Returns null on anything it cannot read.
 */
function reprToJson(s: string): string | null {
  let out = "";
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === "'" || c === '"') {
      const str = readReprString(s, i);
      if (!str) return null;
      out += str[0];
      i = str[1];
    } else if (/[-\d]/.test(c)) {
      const num = /^-?\d[\d.eE+-]*/.exec(s.slice(i))?.[0] ?? c;
      out += num;
      i += num.length;
    } else if (/[A-Za-z_]/.test(c)) {
      const word = /^[A-Za-z_]\w*/.exec(s.slice(i))![0];
      if (!(word in REPR_WORDS)) return null;
      out += REPR_WORDS[word];
      i += word.length;
    } else {
      out += c;
      i += 1;
    }
  }
  return out;
}

function tryParseObject(s: string): Row | null {
  try {
    const v: unknown = JSON.parse(s);
    return isObject(v) ? v : null;
  } catch {
    return null;
  }
}

/** AdditionalFields as an object: object, JSON string or Python-repr string; `{}` otherwise. */
export function parseAdditionalFields(v: unknown): Row {
  if (isObject(v)) return v;
  if (typeof v !== "string" || !v.trim()) return {};
  const direct = tryParseObject(v);
  if (direct) return direct;
  const json = reprToJson(v);
  return (json && tryParseObject(json)) || {};
}

function joinAccount(domain: string, name: string): string {
  if (!name) return "";
  return domain ? `${domain}\\${name}` : name;
}

/** Actor precedence: AccountUpn > Domain\Name > InitiatingProcess UPN > its Domain\Name > display name. */
function actorOf(row: Row): string {
  return (
    str(row, "AccountUpn") ||
    joinAccount(str(row, "AccountDomain"), str(row, "AccountName")) ||
    str(row, "InitiatingProcessAccountUpn") ||
    joinAccount(str(row, "InitiatingProcessAccountDomain"), str(row, "InitiatingProcessAccountName")) ||
    str(row, "AccountDisplayName") ||
    str(row, "AccountObjectId")
  );
}

// DeviceEvents rows about a change to an account: `Account*` is the account that was changed, and the
// one that made the change is `InitiatingProcessAccount*`.
const ACCOUNT_CHANGE_RE = /^(?:UserAccount[A-Z]|PasswordChangeAttempt$)/;
// IdentityDirectoryEvents names the changed account in `TargetAccount*`. A sign-in or a directory
// query can fill those columns too, and changes no account: its text stays as it was.
const DIRECTORY_CHANGE_RE = /\b(?:changed|created|deleted|disabled|enabled|reset|added|removed)\b/i;

interface Accounts {
  actor: string;
  /** The account the row says was changed; "" when it names none. */
  target: string;
}

function accountsOf(row: Row): Accounts {
  if (ACCOUNT_CHANGE_RE.test(str(row, "ActionType")))
    return {
      actor:
        str(row, "InitiatingProcessAccountUpn") ||
        joinAccount(str(row, "InitiatingProcessAccountDomain"), str(row, "InitiatingProcessAccountName")) ||
        str(row, "InitiatingProcessAccountSid"),
      target:
        str(row, "AccountUpn") ||
        joinAccount(str(row, "AccountDomain"), str(row, "AccountName")) ||
        str(row, "AccountSid"),
    };
  return {
    actor: actorOf(row),
    target: DIRECTORY_CHANGE_RE.test(str(row, "ActionType"))
      ? str(row, "TargetAccountUpn") || str(row, "TargetAccountDisplayName")
      : "",
  };
}

interface RowView {
  action: string;
  device: string;
  destDevice: string;
  dn: string;
  filter: string;
}

interface GradeRule {
  match: (v: RowView) => boolean;
  severity: Severity;
  mitre: string[];
}

// DCSync: replication requested by a device that is not the replication destination.
const DCSYNC_RULE: GradeRule = {
  match: (v) =>
    REPLICATION_ACTION_RE.test(v.action) &&
    !!v.device &&
    !!v.destDevice &&
    v.device.toLowerCase() !== v.destDevice.toLowerCase(),
  severity: "High",
  mitre: ["T1003.006"],
};

// Ordered; first match wins.
const GRADE_RULES: readonly GradeRule[] = [
  DCSYNC_RULE,
  {
    // AD FS DKM key read: the container holding the key that decrypts the token-signing cert.
    match: (v) => LDAP_ACTION_RE.test(v.action) && ADFS_DKM_DN_RE.test(v.dn),
    severity: "High",
    mitre: ["T1552.004"],
  },
  {
    match: (v) => LDAP_ACTION_RE.test(v.action) && DOMAIN_ADMINS_FILTER_RE.test(v.filter),
    severity: "Medium",
    mitre: ["T1087.002"],
  },
  {
    match: (v) => DELEGATED_GRANT_RE.test(v.action),
    severity: "Medium",
    mitre: ["T1098.003"],
  },
];

function grade(view: RowView, proc: MdeProcessView): { severity: Severity; mitre: string[] } {
  const rule = GRADE_RULES.find((r) => r.match(view));
  let severity: Severity = rule?.severity ?? DEFAULT_SEVERITY;
  const mitre = new Set(rule?.mitre ?? []);
  // #3707: a Defender detection or an offensive tool raises the grade; MITRE is unioned.
  for (const g of offensiveGrades(view.action, proc)) {
    severity = worst(severity, g.severity);
    for (const t of g.mitre) mitre.add(t);
  }
  return { severity, mitre: [...mitre] };
}

function clause(s: string): string {
  return oneLine(s).slice(0, CLAUSE_CAP);
}

// The shape-specific, high-signal clause goes first so the description cap never cuts it.
function detailOf(row: Row, view: RowView, proc: MdeProcessView): string {
  if (proc.threat) return clause(proc.fileName ? `${proc.threat} in ${proc.fileName}` : proc.threat);
  if (proc.recordedCommand) return recordedCommandSpan(proc, CLAUSE_CAP);
  if (view.filter || view.dn) {
    const parts = [view.filter && `filter ${clause(view.filter)}`, view.dn && `base ${clause(view.dn)}`];
    return parts.filter(Boolean).join(" ");
  }
  if (view.destDevice) return `→ ${clause(view.destDevice)}`;
  const app = str(row, "Application");
  const object = str(row, "ObjectName");
  const parts = [app, object && object !== view.action ? clause(object) : ""].filter(Boolean);
  // The file the row is about (the created process, the loaded image, the written file) — #3707.
  if (!parts.length && proc.fileName) parts.push(clause(proc.fileName));
  return parts.join(": ");
}

function describe(row: Row, view: RowView, proc: MdeProcessView, who: Accounts, ip: string): string {
  let d = view.action;
  if (view.device) d += ` on ${view.device}`;
  const detail = detailOf(row, view, proc);
  if (detail) d += ` ${detail}`;
  if (who.target) d += ` for account ${clause(who.target)}`;
  if (who.actor) d += ` by ${who.actor}`;
  const via = str(row, "InitiatingProcessFileName");
  if (via) d += ` via ${via}`;
  if (ip) d += ` from ${ip}`;
  return d.slice(0, DESCRIPTION_CAP);
}

function collectIocs(row: Row, sink: Map<string, SiemIoc>): string {
  let firstIp = "";
  for (const k of IP_KEYS) {
    const ip = cleanIp(str(row, k));
    if (!ip) continue;
    addIoc(sink, "ip", ip);
    firstIp ||= ip;
  }
  for (const k of HASH_KEYS) {
    const h = str(row, k).toLowerCase();
    if (/^[0-9a-f]{64}$/.test(h)) addIoc(sink, "hash", h);
  }
  return firstIp;
}

/** Both addresses by what their column means: who a sign-in came from, and the far end of a connection. */
function labelAddressesOf(row: Row): LabelAddress[] {
  const from = cleanIp(str(row, "IPAddress"));
  const remote = cleanIp(str(row, "RemoteIP"));
  // An inbound connection's remote end is who connected to the device.
  const inbound = /inbound|listening/i.test(str(row, "ActionType"));
  return [
    ...(from ? [{ address: from, role: "source" as const }] : []),
    ...(remote ? [{ address: remote, role: inbound ? ("source" as const) : ("destination" as const) }] : []),
  ];
}

function rowTime(row: Row): string {
  return text(readField(row, "Timestamp") ?? readField(row, "TimeGenerated"));
}

/** A row kept with no time: its raw time is blank (#3865) or not a time (#3783). */
function leftUndated(raw: string, timestamp: string): boolean {
  return timestamp === "" && (raw.trim() === "" || isUnreadableTime(raw, timestamp));
}

/** As `recordLeftUndated`, but a blank raw time counts too (#3865); a record that mapped to no row counts nothing. */
function rowLeftUndated(raw: string, rows: readonly { timestamp: string }[]): boolean {
  return raw.trim() === "" ? rows.some((r) => r.timestamp === "") : recordLeftUndated(raw, rows);
}

function mapRow(
  row: Row,
  sink: Map<string, SiemIoc>,
  replication: ReplicationRequest[],
  debug?: ImportDebugRecorder,
): MappedEvent {
  const af = parseAdditionalFields(readField(row, "AdditionalFields"));
  const view: RowView = {
    action: str(row, "ActionType"),
    device: str(row, "DeviceName"),
    destDevice: str(row, "DestinationDeviceName"),
    dn: text(getCI(af, "DistinguishedName")).trim(),
    filter: text(getCI(af, "SearchFilter")).trim(),
  };
  const proc = processViewOf(row, view.action, af);
  const who = accountsOf(row);
  const { actor } = who;
  if (actor) debug?.field("user", "actor");
  const ip = collectIocs(row, sink);
  const labelAddresses = labelAddressesOf(row);
  const port = outgoingPort(view.action, str(row, "RemotePort"));
  const { severity, mitre } = grade(view, proc);
  const time = rowTime(row);
  const sha256 = str(row, "SHA256").toLowerCase() || undefined;
  // The key keeps the time as read, so emptying a time that is not one (#3783) merges no new rows.
  const keyTime = normalizeTime(time);
  const timestamp = normalizeTimeOrEmpty(time);
  if (leftUndated(time, timestamp)) debug?.observed("empty_timestamp");
  // Time is part of the key: only exact duplicate rows collapse. Two replication requests minutes
  // apart are two DCSync attempts, not one event with a count; only the all-day requests of a sync
  // server are (#4140, mdeHuntingReplication.ts). The process, object and threat are part of it
  // too (#3707): two same-second rows about different files are two pieces of evidence. So is the
  // command line (#4109): last, as the unbounded part, and in its own case, which Linux tells apart.
  // A recorded command (#4161) stands before it: one process runs many at one recorded time.
  // The port of an outgoing connection (#4156) is in it only when there is one: two ports are two tests.
  const commands = [proc.recordedCommand, proc.commandLine].filter(Boolean).join("|");
  const keyAt = (when: string): string =>
    boundedAggKey(
      `mde|${when}|${view.action}|${view.device}|${proc.processName}|${proc.path}|${proc.threat}|${view.destDevice}|${actor}|${who.target}|${view.dn}|${view.filter}|${ip}|`.toLowerCase() +
        (port ? `port:${port}|` : "") +
        commands,
    );
  const message = proc.detail || proc.recordedCommand;
  const mapped: MappedEvent = {
    timestamp,
    description: describe(row, view, proc, who, ip),
    severity,
    mitre,
    ...(labelAddresses.length ? { labelAddresses } : {}),
    // The port alone: the address stays a labelled one (#4029), never the row's stated peer.
    ...(port ? { port } : {}),
    ...(view.device ? { asset: view.device } : {}),
    ...(proc.processName ? { processName: proc.processName } : {}),
    ...(proc.parentName ? { parentName: proc.parentName } : {}),
    ...(proc.commandLine ? { commandLine: proc.commandLine } : {}),
    ...(proc.path ? { path: proc.path } : {}),
    ...(message ? { message } : {}),
    ...(sha256 && /^[0-9a-f]{64}$/.test(sha256) ? { sha256 } : {}),
    aggKey: keyAt(keyTime),
    sources: [MDE_HUNTING_SOURCE],
  };
  if (DCSYNC_RULE.match(view)) replication.push({ row: mapped, series: keyAt("steady") });
  return mapped;
}

export function parseMdeHunting(input: string, opts: MdeHuntingImportOptions = {}): MdeHuntingParseResult {
  const maxIocs = opts.maxIocs ?? 5000;
  const empty: MdeHuntingParseResult = {
    events: [],
    iocs: [],
    total: 0,
    kept: 0,
    dropped: 0,
    groups: 0,
    format: "empty",
    sprayCandidates: [],
    signInObservations: [],
    sharedSignIns: [],
    undatedTimes: 0,
  };
  const trimmed = input.trim();
  if (!trimmed) return empty;
  const records = opts.records ?? readMdeHuntingRecords(trimmed).records;
  const total = records.length;
  if (total === 0) return empty;

  const iocSink = new Map<string, SiemIoc>();
  const mapped: MappedEvent[] = [];
  const replication: ReplicationRequest[] = [];
  const sprayCandidates: SprayCandidate[] = [];
  const signInObservations: MdeHuntingParseResult["signInObservations"] = [];
  const sharedSignIns: MdeHuntingParseResult["sharedSignIns"] = [];
  const email: Record<"email" | "emailurl" | "emailattachment", EmailTableRow[]> = {
    email: [],
    emailurl: [],
    emailattachment: [],
  };
  let undatedTimes = 0;
  const burst = createServerCommandBurst({ source: MDE_HUNTING_SOURCE, importer: "mdehunting" });
  const scan = createPortScan({ source: MDE_HUNTING_SOURCE, importer: "mdehunting" });
  records.forEach((raw, index) => {
    if (!isObject(raw)) {
      opts.debug?.skipped("not_an_object");
      return;
    }
    if (isActionRow(raw)) {
      const row = mapRow(raw, iocSink, replication, opts.debug);
      if (leftUndated(rowTime(raw), row.timestamp)) undatedTimes++;
      if (isProcessCreation(str(raw, "ActionType"))) {
        burst.note(row, index);
        scan.noteCommand(row, accountsOf(raw).actor, index);
      } else if (row.port) {
        const to = { account: accountsOf(raw).actor, address: str(raw, "RemoteIP") };
        scan.noteConnection(row, to, index);
      }
      mapped.push(row);
      return;
    }
    const table = ahTableOf(raw);
    if (!table) {
      opts.debug?.skipped("unrecognized_record");
      return;
    }
    opts.debug?.observed(`table_${table.toLowerCase()}`);
    if (table === "signin" || table === "spnsignin") {
      const rows = [mapAhSignIn(raw, table === "spnsignin", iocSink, index, opts.debug)];
      const slot = opts.signInPositions?.get(index);
      // A duplicate sign-in (its twin table, or an earlier import) maps to no row; the ingest layer counts it.
      const kept = slot === undefined ? rows : gateRows(opts.recordGate, slot, rows);
      if (rowLeftUndated(rowTime(raw), kept)) undatedTimes++; // #3806, #3865
      mapped.push(...kept);
      // Users only, as for Graph; a duplicate records no second observation (#3713).
      const duplicate = slot !== undefined && isDuplicateRecord(opts.recordGate, slot);
      if (table === "signin") {
        const recordId = slot === undefined ? undefined : opts.recordGate?.identities[slot]?.key;
        const evidence = ahSignInEvidence(raw, index, recordId);
        if (evidence.observation) (duplicate ? sharedSignIns : signInObservations).push(evidence.observation);
        if (evidence.sprayCandidate && !duplicate) sprayCandidates.push(evidence.sprayCandidate);
      }
    } else if (isInventoryTable(table)) {
      const row = mapInventoryRow(table, raw);
      if (rowLeftUndated(rowTime(raw), [row])) undatedTimes++; // #3806, #3865
      mapped.push(row);
    } else {
      // An email row is folded into its message's rows; its own unreadable time is counted here (#3806).
      if (leftUndated(rowTime(raw), normalizeTimeOrEmpty(rowTime(raw)))) undatedTimes++;
      email[table].push({ row: raw, index });
    }
  });
  mapped.push(...mapEmailTables(email.email, email.emailurl, email.emailattachment, iocSink));

  const rows = foldSteadyReplication(markRepeats(tellApart(mapped), burst), replication);
  const { events, groups } = aggregateEvents(rows, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    provenance: opts.provenance,
  });
  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  // The in-upload spray summary (#3713), appended AFTER the cap under its own bound, as for Graph:
  // a summary never evicts a source row, and kept / dropped / groups count source rows alone.
  const spray = sprayCandidates.length
    ? aggregateEvents(
        sprayPatternRows(sprayCandidates, {
          source: MDE_HUNTING_SOURCE,
          importer: "mdehunting",
          mappingVersion: "mde-spray-v1",
        }),
        { aggregate: opts.aggregate, minSeverity: opts.minSeverity, maxEvents: SPRAY_PATTERNS_MAX + 1 },
      ).events
    : [];
  return {
    // The whole text, untrimmed, and around the summary rows, so they carry it too (#4214).
    events: stampSourceArtifactHash(
      withPortScans(withBursts([...events, ...spray], burst, opts), scan, opts),
      input,
    ),
    iocs: [...iocSink.values()].slice(0, maxIocs),
    total,
    kept: events.length,
    dropped: Math.max(0, total - represented),
    groups,
    format: mapped.length ? "mde-advanced-hunting" : "empty",
    sprayCandidates,
    signInObservations,
    sharedSignIns,
    undatedTimes,
  };
}
