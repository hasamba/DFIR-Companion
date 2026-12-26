// Microsoft Defender for Cloud alerts inside an Azure Activity Log export (#4006). Each is a row of
// category "Security" whose operation is `Microsoft.Security/.../alerts/activate/action`; the alert
// name, the machine (`properties.compromisedEntity`) and the description were all dropped, so the
// case held rows like "Microsoft.Security/locations/alerts/activate/action on ALERTS/<id>".

import type { Severity } from "./stateTypes.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { show } from "./azureComputeState.js";
import { azureRowCanonical } from "./cloudRowCanonical.js";
import { getCI, isObject, str } from "./siemFieldPick.js";
import { normalizeTimeOrEmpty } from "./undatedTime.js";
import type { MappedEvent } from "./siemImport.js";

type Row = Record<string, unknown>;

const ALERT_OP_RE = /^microsoft\.security\/.*alerts\//i;
const SAMPLE_NAME_RE = /\[sample alert\]/i;
const SAMPLE_TEXT_RE = /^\s*this is a sample alert\b/i; // anchored: a quoted string cannot forge it

// Read from the alert's NAME only (Microsoft-authored); the description can quote attacker text.
// Credential theft, web shell, hack tool and pass-the-ticket are High; every other alert is Medium.
const HIGH_ALERTS: [RegExp, string[]][] = [
  [/pass[- ]the[- ]ticket|golden ticket|silver ticket/i, ["T1550.003"]],
  [/pass[- ]the[- ]hash/i, ["T1550.002"]],
  [/kerberoast/i, ["T1558.003"]],
  [/\bntds\b|ntds\.dit/i, ["T1003.003"]],
  [/\blsass\b/i, ["T1003.001"]],
  [/dcsync/i, ["T1003.006"]],
  [/mimikatz|secretsdump/i, ["T1003"]],
  [/rubeus/i, ["T1558"]],
  [/\bcertify\b|certipy|\bad ?cs\b/i, ["T1649"]],
  [/web ?shell/i, ["T1505.003"]],
  [/credential (?:dump|theft|harvest|steal)|dump(?:ing)? of credentials|stolen credential/i, ["T1003"]],
  [/(?:hack|hacking|attack|offensive)[- ]?tool/i, []],
];

function grade(name: string, sample: boolean): { severity: Severity; mitre: string[] } {
  if (sample) return { severity: "Low", mitre: [] };
  const hits = HIGH_ALERTS.filter(([re]) => re.test(name));
  return hits.length
    ? { severity: "High", mitre: [...new Set(hits.flatMap(([, m]) => m))] }
    : { severity: "Medium", mitre: [] };
}

function objectOf(v: unknown): Row {
  if (isObject(v)) return v;
  if (typeof v !== "string" || !v.trim().startsWith("{")) return {};
  try {
    const parsed: unknown = JSON.parse(v);
    return isObject(parsed) ? parsed : {};
  } catch {
    return {}; // not JSON: the alert keeps its name and resource
  }
}

/** A column that is a plain string, or REST's `{ value, localizedValue }`. */
function wordOf(v: unknown): string {
  if (!isObject(v)) return str(v).trim();
  return str(getCI(v, "localizedValue") ?? getCI(v, "value")).trim();
}

export interface DefenderRowFacts {
  operation: string;
  resource: string;
  observed: string;
  /** The record's place in the whole upload. */
  index: number;
  recordId: string | null;
}

/** The row for one Security-category alert record; null for every other record. */
export function mapAzureDefenderAlert(rec: Row, f: DefenderRowFacts): MappedEvent | null {
  const category = wordOf(getCI(rec, "category") ?? getCI(rec, "CategoryValue"));
  if (category.toLowerCase() !== "security" || !ALERT_OP_RE.test(f.operation)) return null;
  const props = objectOf(getCI(rec, "properties"));
  const word = (...keys: string[]): string => keys.map((k) => wordOf(getCI(props, k))).find(Boolean) ?? "";
  const name = wordOf(getCI(rec, "eventName")) || word("alertDisplayName", "title", "eventName", "alertType");
  if (!name) return null; // nothing to add over the generic row
  const about = word("description");
  const resourceVm = /\/virtualmachines\/([^/]+)/i.exec(f.resource)?.[1] ?? "";
  const entity = word("compromisedEntity", "attackedResource") || resourceVm;
  const host = show(entity.split("/").filter(Boolean).pop() ?? "", 80);
  const sample = SAMPLE_NAME_RE.test(name) || SAMPLE_TEXT_RE.test(about);
  const { severity, mitre } = grade(name, sample);
  const alertId = /\/alerts\/([^/]+)/i.exec(f.resource)?.[1] || f.recordId || `record:${f.index}`;
  let description = `Defender for Cloud ${sample ? "SAMPLE " : ""}alert: ${show(name, 160)}`;
  if (host) description += ` on ${host}`;
  if (about) description += ` — ${show(about, 320)}`;
  return {
    timestamp: normalizeTimeOrEmpty(f.observed),
    description: boundedTextTo(description, 600),
    ...(about ? { message: show(about, 2000) } : {}),
    severity,
    mitre,
    ...(host ? { asset: host } : {}),
    // One alert's status updates (Active, Resolved) fold; two alerts never do.
    aggKey: boundedAggKey(`azure|defender|${alertId}|${name}|${host}`.toLowerCase()),
    alertSubject: boundedAggKey(`${name}|${host}`.toLowerCase()),
    sources: ["Azure Activity"],
    canonical: azureRowCanonical({
      operation: f.operation,
      caller: "",
      ip: "",
      resource: f.resource,
      observed: f.observed,
      normalized: normalizeTimeOrEmpty(f.observed),
      failed: false,
      index: f.index,
      recordId: f.recordId,
    }),
  };
}
