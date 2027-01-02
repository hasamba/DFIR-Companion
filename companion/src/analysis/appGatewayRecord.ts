// Azure Application Gateway access and WAF (firewall) records (#3692): what one record is, read the
// same way from the three shapes Azure writes it in. Pure.
//
//   - Log Analytics resource-specific tables: AGWAccessLogs / AGWFirewallLogs (`ClientIp`,
//     `HttpStatus`, `RuleId`, `DetailedMessage`, `_ResourceId`, `Type`);
//   - the legacy AzureDiagnostics table: `Category` = ApplicationGatewayAccessLog /
//     ApplicationGatewayFirewallLog, columns suffixed by type (`clientIP_s`, `httpStatus_d`,
//     `transactionId_g`, `details_message_s`);
//   - the diagnostic-settings export (storage account / event hub): `category`, `operationName`,
//     `resourceId`, and the fields under `properties` (`properties.details.{message,data,file,line}`).
//
// Field names follow Microsoft's "Monitoring data reference for Azure Application Gateway". Every
// shape is normalised onto one lowercase, suffix-free key set, so one mapper reads all three: a top
// level value wins over `properties`, which wins over `details`; an empty string is absent; a number
// (0 included) is a value.

import { recordedMillis } from "./siemTime.js";
import { getCI, isObject, str } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

export type AgwKind = "access" | "waf";

/** The record's fields under normalised names (lowercase, no `_s`/`_d`/`_g` suffix, no `_` or `.`). */
export type AgwFields = ReadonlyMap<string, unknown>;

const SUFFIX = /_(?:s|d|g|b|t)$/;
const norm = (key: string): string => key.toLowerCase().replace(SUFFIX, "").replace(/[_.]/g, "");

function put(out: Map<string, unknown>, key: string, value: unknown): void {
  if (value === undefined || value === null || (typeof value === "string" && !value.trim())) return;
  if (isObject(value) || Array.isArray(value)) return;
  const k = norm(key);
  if (!out.has(k)) out.set(k, value);
}

// The two spellings of one WAF field: the resource-specific table's and the nested/suffixed one's.
const ALIASES: ReadonlyArray<[string, string]> = [
  ["detailedmessage", "detailsmessage"],
  ["detaileddata", "detailsdata"],
  ["filedetails", "detailsfile"],
  ["linedetails", "detailsline"],
];

/** Normalise one record of any of the three shapes. */
export function agwFields(rec: Row): AgwFields {
  const out = new Map<string, unknown>();
  for (const [k, v] of Object.entries(rec)) put(out, k, v);
  const props = getCI(rec, "properties");
  const layers: Row[] = isObject(props) ? [props] : [];
  for (const layer of [rec, ...layers]) {
    const details = getCI(layer, "details");
    if (isObject(details)) for (const [k, v] of Object.entries(details)) put(out, `details${k}`, v);
  }
  for (const layer of layers) for (const [k, v] of Object.entries(layer)) put(out, k, v);
  for (const [a, b] of ALIASES) {
    if (!out.has(a) && out.has(b)) out.set(a, out.get(b));
  }
  return out;
}

/** A field as trimmed text ("" when absent). */
export const field = (f: AgwFields, key: string): string => str(f.get(key)).trim();

const ACCESS_MARKS = new Set(["applicationgatewayaccesslog", "applicationgatewayaccess", "agwaccesslogs"]);
const WAF_MARKS = new Set(["applicationgatewayfirewalllog", "applicationgatewayfirewall", "agwfirewalllogs"]);

function marks(f: AgwFields): string[] {
  return ["category", "operationname", "type"].map((k) => field(f, k).toLowerCase()).filter(Boolean);
}

/**
 * Which App Gateway record this is, or null. A field COMBINATION, never the table name alone: an
 * export may drop `Type`, and a row of another table must not be claimed for carrying one column.
 */
export function agwKindOf(f: AgwFields): AgwKind | null {
  const m = marks(f);
  if (!field(f, "clientip")) return null;
  if (m.some((x) => WAF_MARKS.has(x)) && field(f, "ruleid")) return "waf";
  if (
    m.some((x) => ACCESS_MARKS.has(x)) &&
    (field(f, "httpstatus") || field(f, "requesturi") || field(f, "httpmethod"))
  )
    return "access";
  return null;
}

/** True when `rec` is an App Gateway access or WAF record (import detection). */
export function isAppGatewayRecord(rec: Row): boolean {
  return agwKindOf(agwFields(rec)) !== null;
}

/** The gateway's ARM resource id, lowercased — half of the join key, and the record's account. */
export function agwGateway(f: AgwFields): string {
  return field(f, "resourceid").toLowerCase();
}

/** The record's own time: TimeGenerated, else the diagnostic export's `time` / `timeStamp`. */
export function agwTime(f: AgwFields): string {
  const raw = field(f, "timegenerated") || field(f, "time") || field(f, "timestamp");
  if (!raw) return "";
  const t = recordedMillis(raw);
  return Number.isNaN(t) ? "" : new Date(t).toISOString();
}

// ───────────────────────────── WAF rule families ─────────────────────────────

export type WafClass = "attack" | "anomaly" | "protocol" | "scanner" | "bot" | "badbot" | "custom" | "other";

export interface WafFamily {
  cls: WafClass;
  label: string;
}

// OWASP CRS / Microsoft DRS rule groups, by the rule id's group prefix.
const CRS_GROUPS: Record<string, WafFamily> = {
  "911": { cls: "protocol", label: "method enforcement" },
  "912": { cls: "protocol", label: "DoS protection" },
  "913": { cls: "scanner", label: "scanner detection" },
  "920": { cls: "protocol", label: "protocol enforcement" },
  "921": { cls: "attack", label: "protocol attack" },
  "930": { cls: "attack", label: "path traversal / LFI" },
  "931": { cls: "attack", label: "RFI" },
  "932": { cls: "attack", label: "RCE" },
  "933": { cls: "attack", label: "PHP injection" },
  "934": { cls: "attack", label: "generic injection" },
  "941": { cls: "attack", label: "XSS" },
  "942": { cls: "attack", label: "SQLi" },
  "943": { cls: "attack", label: "session fixation" },
  "944": { cls: "attack", label: "Java attack" },
  "949": { cls: "anomaly", label: "inbound anomaly score" },
  "959": { cls: "anomaly", label: "outbound anomaly score" },
  "980": { cls: "anomaly", label: "anomaly correlation" },
};

// Microsoft's own DRS groups (8-digit ids).
const MS_GROUPS: Record<string, WafFamily> = {
  "99001": { cls: "attack", label: "CVE exploit" },
  "99005": { cls: "attack", label: "web shell" },
  "99030": { cls: "attack", label: "MS AppSec" },
  "99031": { cls: "attack", label: "SQLi" },
};

/** The rule's family, read with its rule set: a Bot Manager id is not a CRS id. */
export function wafFamily(ruleSetType: string, ruleId: string): WafFamily {
  const set = ruleSetType.toLowerCase();
  if (set.includes("bot")) {
    return ruleId.startsWith("100")
      ? { cls: "badbot", label: "bad bot" }
      : { cls: "bot", label: "bot classification" };
  }
  if (set.includes("custom") || !/^\d{3,9}$/.test(ruleId)) return { cls: "custom", label: "custom rule" };
  if (ruleId.length === 8 && ruleId.startsWith("99"))
    return MS_GROUPS[ruleId.slice(0, 5)] ?? { cls: "attack", label: "MS threat intelligence" };
  return CRS_GROUPS[ruleId.slice(0, 3)] ?? { cls: "other", label: "managed rule" };
}

/** A WAF action as one of the four Azure states, or "unknown". */
export type WafAction = "blocked" | "allowed" | "matched" | "detected" | "unknown";

export function wafAction(raw: string): WafAction {
  const a = raw.trim().toLowerCase();
  return a === "blocked" || a === "allowed" || a === "matched" || a === "detected" ? a : "unknown";
}
