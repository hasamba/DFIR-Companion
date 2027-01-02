// Azure DNS query logs (#3691): one Log Analytics row read for what it states. Two tables:
//
// - ASimDnsActivityLogs — the Sentinel ASIM DNS schema (here a Windows DNS Server feeding it). The
//   response code is the numeric `DnsResponseCode`; older ASIM sources carry `DnsResponseCodeName`
//   instead, and `EventResultDetails` names it too. `DnsResponseName` is a JSON-array string.
// - DNSQueryLogs — Azure DNS Private Resolver / DNS security policy: `QueryName` (with the root dot),
//   `QueryType`, numeric `ResponseCode`, `Answer` (an array of {Type, RData}, native or serialized),
//   and `ResolverPolicyRuleAction` (Allow / Block / Alert; None and BilledNoMatch are no decision).
//
// Every string here is the record's — the queried name is adversary-controlled. The reader never
// infers which end is the client: a Windows DNS Server response record states the SERVER as its
// source, so both ends are kept as the record states them.

import { recordedMillis } from "./siemTime.js";
import { getCI } from "./siemFieldPick.js";
import { asciiName, isValidQueryName, TYPE_NAMES } from "./dnsRecord.js";

type Row = Record<string, unknown>;

export type AzureDnsTable = "ASimDnsActivityLogs" | "DNSQueryLogs";

export interface AzureDnsRow {
  table: AzureDnsTable;
  /** Epoch ms and the record's own time string. */
  ms: number;
  time: string;
  src: string;
  dst: string;
  /** The name as recorded, trailing root dot removed. */
  query: string;
  /** Lower-case ASCII form when the name is valid; else the raw string (its own identity). */
  queryKey: string;
  queryValid: boolean;
  type: string;
  /** RFC 1035 name ("NOERROR", "NXDOMAIN", "RCODE 23"); "" when the record carries none. */
  rcode: string;
  /** "request" / "response" when the record says so (ASIM `EventSubType`). */
  subtype: string;
  /** ASIM `EventType`: Query (default), Update, XFR … */
  eventType: string;
  /** A policy decision the record states, as recorded ("Block", "Alert", "Allow"); "" for none. */
  action: string;
  /** Threat-intel category / name the record states; "" for none. */
  threat: string;
  /** Where the record was taken: a VNet id (DNSQueryLogs) or the reporting device (ASIM). */
  scope: string;
  answers: string[];
  /** Records this row stands for (ASIM `EventCount`, default 1). */
  weight: number;
}

const ASIM_TABLE = "asimdnsactivitylogs";
const QUERY_LOGS_TABLE = "dnsquerylogs";
const MAX_WEIGHT = 1_000_000;
const MAX_FIELD = 512;

const RCODE_NAMES: Record<number, string> = {
  0: "NOERROR",
  1: "FORMERR",
  2: "SERVFAIL",
  3: "NXDOMAIN",
  4: "NOTIMP",
  5: "REFUSED",
  6: "YXDOMAIN",
  7: "YXRRSET",
  8: "NXRRSET",
  9: "NOTAUTH",
  10: "NOTZONE",
};
const RCODE_WORD =
  /^(?:NOERROR|FORMERR|SERVFAIL|NXDOMAIN|NOTIMP|REFUSED|YXDOMAIN|YXRRSET|NXRRSET|NOTAUTH|NOTZONE)$/i;
// "None" and "BilledNoMatch" are DNS security policy's "no rule matched", never a decision.
const NO_DECISION = /^(?:|none|billednomatch|na|n\/a|-)$/i;

// Direct key first: these tables keep their column names' case, and a miss on a 150-column ASIM row
// would otherwise scan every key.
const field = (rec: Row, key: string): unknown => (key in rec ? rec[key] : getCI(rec, key));

function text(v: unknown): string {
  if (v == null) return "";
  if (typeof v === "string") return v.trim().slice(0, MAX_FIELD);
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return "";
}

function intOf(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isInteger(v)) return v;
  if (typeof v === "string" && /^\d{1,5}$/.test(v.trim())) return Number(v.trim());
  return undefined;
}

/** A record count such as ASIM `EventCount`: wider than `intOf`, which reads 16-bit codes. */
function countOf(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isInteger(v)) return v;
  if (typeof v === "string" && /^\d{1,9}$/.test(v.trim())) return Number(v.trim());
  return undefined;
}

function tableOf(rec: Row): AzureDnsTable | null {
  const t = text(field(rec, "Type")).toLowerCase();
  if (t === ASIM_TABLE) return "ASimDnsActivityLogs";
  if (t === QUERY_LOGS_TABLE) return "DNSQueryLogs";
  if (t) return null; // another Log Analytics table
  if (/^dns$/i.test(text(field(rec, "EventSchema")))) return "ASimDnsActivityLogs";
  // ASIM DNS projected without Type / EventSchema: the full DNS column signature.
  if (
    text(field(rec, "DnsQuery")) &&
    field(rec, "SrcIpAddr") !== undefined &&
    field(rec, "DnsQueryTypeName") !== undefined &&
    field(rec, "EventProduct") !== undefined
  )
    return "ASimDnsActivityLogs";
  // DNSQueryLogs projected without Type.
  if (
    text(field(rec, "QueryName")) &&
    field(rec, "SourceIpAddress") !== undefined &&
    (field(rec, "ResolverPolicyRuleAction") !== undefined ||
      /^RESPONSE_/i.test(text(field(rec, "OperationName"))) ||
      (field(rec, "QueryType") !== undefined && field(rec, "ResponseCode") !== undefined))
  )
    return "DNSQueryLogs";
  return null;
}

/** Whether a record is an Azure DNS query-log row (import detection). */
export function looksLikeAzureDns(sample: Row | null | undefined): boolean {
  return !!sample && typeof sample === "object" && tableOf(sample) !== null;
}

function rcodeName(n: number | undefined, ...words: unknown[]): string {
  if (n !== undefined) return RCODE_NAMES[n] ?? `RCODE ${n}`;
  for (const w of words) {
    const s = text(w);
    if (RCODE_WORD.test(s)) return s.toUpperCase();
  }
  return "";
}

// An answer list: a native array, a JSON-array string, or a plain comma/semicolon list. Each item is
// a value or an {RData} / {Value} object. Never throws: an unreadable encoding is no answers.
function answersOf(v: unknown): string[] {
  let list: unknown = v;
  if (typeof v === "string") {
    const s = v.trim();
    if (!s || s === "[]") return [];
    if (s.startsWith("[")) {
      try {
        list = JSON.parse(s);
      } catch {
        return [];
      }
    } else list = s.split(/[;,]/);
  }
  if (!Array.isArray(list)) return [];
  const out: string[] = [];
  for (const item of list) {
    const value =
      item && typeof item === "object"
        ? text(field(item as Row, "RData") ?? field(item as Row, "Value"))
        : text(item);
    if (value) out.push(value.replace(/\.$/, ""));
    if (out.length >= 16) break;
  }
  return out;
}

function firstAddress(v: unknown): string {
  const a = answersOf(v);
  return a[0] ?? (typeof v === "string" && !v.trim().startsWith("[") ? text(v) : "");
}

function nameOf(raw: string): Pick<AzureDnsRow, "query" | "queryKey" | "queryValid"> {
  const query = raw.replace(/\.$/, "");
  const queryValid = isValidQueryName(query);
  return { query, queryValid, queryKey: queryValid ? asciiName(query).toLowerCase() : query };
}

function typeName(name: unknown, num: unknown): string {
  const n = text(name);
  if (n) return n.toUpperCase();
  const i = intOf(num);
  return i === undefined ? "" : (TYPE_NAMES[i] ?? `TYPE${i}`);
}

function timeOf(rec: Row, ...keys: string[]): { ms: number; time: string } | null {
  for (const k of keys) {
    const t = text(field(rec, k));
    const ms = t ? recordedMillis(t) : NaN;
    if (Number.isFinite(ms)) return { ms, time: t };
  }
  return null;
}

function readAsim(rec: Row): AzureDnsRow | null {
  const when = timeOf(rec, "TimeGenerated", "EventStartTime");
  const raw = text(field(rec, "DnsQuery"));
  if (!when || !raw) return null;
  const weight = countOf(field(rec, "EventCount"));
  const action = text(field(rec, "DvcAction"));
  return {
    table: "ASimDnsActivityLogs",
    ...when,
    src: text(field(rec, "SrcIpAddr")),
    dst: text(field(rec, "DstIpAddr")),
    ...nameOf(raw),
    type: typeName(field(rec, "DnsQueryTypeName"), field(rec, "DnsQueryType")),
    rcode: rcodeName(
      intOf(field(rec, "DnsResponseCode")),
      field(rec, "DnsResponseCodeName"),
      field(rec, "EventResultDetails"),
    ),
    subtype: text(field(rec, "EventSubType")).toLowerCase().replace(/^na$/, ""),
    eventType: text(field(rec, "EventType")),
    action: NO_DECISION.test(action) ? "" : action,
    threat: [text(field(rec, "ThreatCategory")), text(field(rec, "ThreatName"))].filter(Boolean).join(" / "),
    scope: text(field(rec, "DvcHostname")) || text(field(rec, "Dvc")) || text(field(rec, "DvcIpAddr")),
    answers: answersOf(field(rec, "DnsResponseName")),
    weight: weight && weight > 0 ? Math.min(weight, MAX_WEIGHT) : 1,
  };
}

function readQueryLogs(rec: Row): AzureDnsRow | null {
  const when = timeOf(rec, "TimeGenerated");
  const raw = text(field(rec, "QueryName"));
  if (!when || !raw) return null;
  const action = text(field(rec, "ResolverPolicyRuleAction"));
  return {
    table: "DNSQueryLogs",
    ...when,
    src: text(field(rec, "SourceIpAddress")),
    dst: firstAddress(field(rec, "DestinationIpAddress")),
    ...nameOf(raw),
    type: typeName(field(rec, "QueryType"), undefined),
    rcode: rcodeName(intOf(field(rec, "ResponseCode")), field(rec, "ResponseCode")),
    subtype: "",
    eventType: "",
    action: NO_DECISION.test(action) ? "" : action,
    threat: "",
    scope: text(field(rec, "VirtualNetworkId")),
    answers: answersOf(field(rec, "Answer")),
    weight: 1,
  };
}

/** One record read; null when it is not an Azure DNS row or lacks a name or a usable time. */
export function readAzureDnsRow(rec: Row): AzureDnsRow | null {
  const table = tableOf(rec);
  if (table === "ASimDnsActivityLogs") return readAsim(rec);
  if (table === "DNSQueryLogs") return readQueryLogs(rec);
  return null;
}
