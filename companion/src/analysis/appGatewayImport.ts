// Deterministic importer for Azure Application Gateway access and WAF logs (#3692) — the Log
// Analytics tables AGWAccessLogs / AGWFirewallLogs, the legacy AzureDiagnostics categories
// ApplicationGatewayAccessLog / ApplicationGatewayFirewallLog, and the diagnostic-settings export.
// No AI call. appGatewayRecord.ts reads the three shapes; appGatewayAccess.ts maps a request.
//
// A WAF record becomes a detection row graded by its RULE, never by its action (a gateway in
// Detection mode never blocks, so the action would grade nothing) and never by its message (an
// anomaly-score message embeds the score, which would make every score its own row):
//   attack families (SQLi, RCE, XSS, path traversal / LFI, RFI, PHP, Java, web shell, …) → Medium, T1190;
//   anomaly score, protocol enforcement, scanner detection, custom rules, bad bots     → Low;
//   Bot Manager classification                                                         → Info.
// The rows carry the WAF's own grade: the matched data is attacker payload, so the content tagger
// may not raise a WAF row from it (vendorGrade.ts). Repeated identical matches (a scanner) fold into
// one row per gateway, policy, rule set, rule, action, client and path, with a count.
//
// With a Sigma snapshot, access rows are graded by the web-server Sigma pack (#3719,
// appGatewayAccess.ts); WAF rows never are — they are the WAF's own verdict on attacker payload.
//
// Access and WAF rows of the same upload are joined per transaction (appGatewayJoin.ts). Records of
// any other kind in the upload (AGWPerformanceLogs, another resource's diagnostics) are counted and
// not read.

import type { Severity } from "./stateTypes.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import {
  addIoc,
  aggregateEvents,
  cleanIp,
  maxEventsDefault,
  oneLine,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
} from "./siemImport.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { gateRows, isDuplicateRecord, type CloudRecordParseOptions } from "./cloudRecordGate.js";
import type { CloudCoverageDraft } from "./cloudCoverage.js";
import type { JsonRepairs } from "./tolerantJson.js";
import { readCloudRecords } from "./cloudRecords.js";
import { showToken } from "./webRecordFields.js";
import {
  agwFields,
  agwGateway,
  agwKindOf,
  agwTime,
  field,
  wafFamily,
  type AgwFields,
  type WafClass,
} from "./appGatewayRecord.js";
import { agwJoinKey, createAgwJoinLearner, type AgwJoin } from "./appGatewayJoin.js";
import { AGW_ACCESS_SOURCE, mapAgwAccess } from "./appGatewayAccess.js";
import { AGW_WAF_SOURCE } from "./vendorGrade.js";
import type { SigmaGradingSnapshot } from "./sigmaImportGrade.js";
import { sigmaMatchRecordOf } from "./sigmaMatchRecord.js";

export { AGW_ACCESS_SOURCE, AGW_WAF_SOURCE };

type Row = Record<string, unknown>;

const WAF_SEVERITY: Record<WafClass, Severity> = {
  attack: "Medium",
  anomaly: "Low",
  protocol: "Low",
  scanner: "Low",
  custom: "Low",
  badbot: "Low",
  other: "Low",
  bot: "Info",
};
const WAF_MITRE: Partial<Record<WafClass, string[]>> = {
  attack: ["T1190"],
  scanner: ["T1595"],
  badbot: ["T1595"],
};

export interface AppGatewayImportOptions extends CloudRecordParseOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  debug?: ImportDebugRecorder;
  /** The upload's join, learned by the streaming import's preliminary pass; else learned here. */
  join?: AgwJoin;
  /** This import's Sigma snapshot (#3719); absent → no Sigma grading, the pre-#3719 output. */
  sigma?: SigmaGradingSnapshot;
}

export interface AppGatewayParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number;
  kept: number;
  dropped: number;
  groups: number;
  format: string; // "azure-app-gateway" | "empty"
  coverage: CloudCoverageDraft[]; // always empty: the Cloud Coverage panel does not read web logs
  repairs?: JsonRepairs;
  accessRecords: number;
  wafRecords: number;
  /** Access rows that carry their transaction's WAF verdict. */
  joined: number;
  /** Transactions the bounded join map could not hold. */
  joinOverflow: number;
  /** Records that are not App Gateway access or WAF records, never mapped. */
  unrecognized: number;
  mapped?: MappedEvent[];
  rowRecords?: number[];
  /** Rows a Sigma rule matched (#3719); present only when the import was graded. */
  sigmaRowsMatched?: number;
}

const clean = (v: string, max: number): string => boundedTextTo(oneLine(v), max);

function wafDetail(f: AgwFields): string {
  const parts = [
    field(f, "rulesettype") &&
      `rule set ${field(f, "rulesettype")}${field(f, "rulesetversion") ? ` ${field(f, "rulesetversion")}` : ""}`,
    field(f, "detailedmessage") && `matched: ${field(f, "detailedmessage")}`,
    field(f, "detaileddata") && `data: ${field(f, "detaileddata")}`,
    field(f, "filedetails") &&
      `file ${field(f, "filedetails")}${field(f, "linedetails") ? `:${field(f, "linedetails")}` : ""}`,
    field(f, "policyid") && `policy ${field(f, "policyid")}`,
    field(f, "policyscope") && `scope ${field(f, "policyscope")}`,
    field(f, "hostname") && `host ${field(f, "hostname")}`,
    field(f, "transactionid") && `transaction ${field(f, "transactionid")}`,
    agwGateway(f) && `gateway ${agwGateway(f)}`,
  ];
  return clean(parts.filter(Boolean).join("; "), 4000);
}

/** One WAF record → one detection row. */
export function mapAgwWaf(f: AgwFields, sink: Map<string, SiemIoc>, index: number): MappedEvent {
  const client = cleanIp(field(f, "clientip"));
  if (client) addIoc(sink, "ip", client);
  const ruleId = clean(field(f, "ruleid"), 40);
  const ruleSet = clean(field(f, "rulesettype"), 60);
  const action = clean(field(f, "action"), 20) || "logged";
  const family = wafFamily(ruleSet, ruleId);
  const message = clean(field(f, "message"), 200);
  const uri = clean(field(f, "requesturi"), 2048);
  const description = clean(
    `WAF ${action} rule ${ruleId} (${family.label}): ${showToken(message) || "no message"} — ` +
      `${showToken(uri).slice(0, 300) || "(no URI)"}${client ? ` from ${client}` : ""}`,
    600,
  );
  const path = uri.split("?")[0];
  const key =
    `agw-waf|${agwGateway(f)}|${field(f, "policyid")}|${ruleSet}|${ruleId}|${action}|${client}`.toLowerCase();
  return {
    timestamp: agwTime(f),
    description,
    severity: WAF_SEVERITY[family.cls],
    mitre: WAF_MITRE[family.cls] ?? [],
    aggKey: boundedAggKey(`${key}|p${path.length}:${path}`),
    sources: [AGW_WAF_SOURCE],
    ...(client ? { srcIp: client } : {}),
    message: wafDetail(f),
    sourceRecordId: `record:${index}`,
  };
}

/** What a record is about, for the streaming output budget: the rule (or verdict) and the client. */
export function agwRowFacts(rec: Row): { rule: string; actor: string; ip: string } {
  const f = agwFields(rec);
  const kind = agwKindOf(f);
  const ip = cleanIp(field(f, "clientip"));
  if (kind === "waf") return { rule: `waf ${field(f, "ruleid")}`, actor: ip, ip };
  return { rule: `web ${field(f, "httpmethod")} ${field(f, "httpstatus")}`, actor: ip, ip };
}

/** The upload's join over every record (the whole-file path; the stream learns it in its own pass). */
export function learnAgwJoin(records: readonly Row[]): AgwJoin {
  const learner = createAgwJoinLearner();
  learner.add(records);
  return learner.finish();
}

/** Parse an App Gateway export (or the records the ingest layer pre-read). */
export function parseAppGateway(text: string, opts: AppGatewayImportOptions = {}): AppGatewayParseResult {
  const { records, repairs } = opts.records
    ? { records: opts.records, repairs: opts.repairs }
    : readCloudRecords(text);
  const join = opts.join ?? learnAgwJoin(records);
  const base = opts.recordIndexBase ?? 0;
  const gate = opts.recordGate;
  const sink = new Map<string, SiemIoc>();
  const mapped: MappedEvent[] = [];
  const rowRecords: number[] = [];
  const counts = { accessRecords: 0, wafRecords: 0, joined: 0, unrecognized: 0 };
  let sigmaRows = 0;
  records.forEach((rec, i) => {
    if (isDuplicateRecord(gate, i)) return;
    const f = agwFields(rec);
    const kind = agwKindOf(f);
    if (!kind) {
      counts.unrecognized++;
      opts.debug?.skipped("unrecognized_record");
      return;
    }
    const row =
      kind === "waf" ? mapAgwWaf(f, sink, base + i) : mapAgwAccess(f, sink, base + i, join, opts.sigma);
    if (kind === "waf") counts.wafRecords++;
    else {
      counts.accessRecords++;
      if (join.verdicts.has(agwJoinKey(f))) counts.joined++;
    }
    for (const r of gateRows(gate, i, [row])) {
      mapped.push(r);
      rowRecords.push(i);
      if (sigmaMatchRecordOf(r)?.length) sigmaRows++;
    }
  });
  const iocs = [...sink.values()].slice(0, opts.maxIocs ?? 5000);
  const total = records.length;
  const common = {
    iocs,
    total,
    coverage: [],
    repairs,
    ...counts,
    joinOverflow: join.overflow,
    ...(opts.sigma ? { sigmaRowsMatched: sigmaRows } : {}),
  };
  const format = mapped.length ? "azure-app-gateway" : "empty";
  if (opts.rowsOnly)
    return { ...common, events: [], kept: 0, dropped: 0, groups: 0, format, mapped, rowRecords };
  if (!mapped.length) return { ...common, events: [], kept: 0, dropped: total, groups: 0, format };
  const aggregated = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    provenance: opts.provenance,
  });
  const represented = aggregated.events.reduce((n, e) => n + (e.count ?? 1), 0);
  return {
    ...common,
    events: aggregated.events,
    kept: aggregated.events.length,
    dropped: Math.max(0, total - represented),
    groups: aggregated.groups,
    format,
  };
}

/**
 * The streamed import's disclosure of a join past its bound (#3692 review): the streaming note has no
 * per-importer clause, so the count becomes one Low row in the forensic timeline instead — requests
 * whose verdict did not fit stay at their own grade, and the analyst must be told. A lower bound
 * when the overflow count itself saturated.
 */
export function agwJoinOverflowRows(join: AgwJoin | undefined, window: readonly Row[]): SiemEvent[] {
  if (!join?.overflow) return [];
  const first = window.find((r) => agwTime(agwFields(r)));
  return [
    {
      id: "agw-join-overflow",
      timestamp: first ? agwTime(agwFields(first)) : "",
      description:
        `App Gateway import: ${join.overflow}${join.overflow >= join.bound ? "+" : ""} WAF transaction(s) past the ` +
        `join bound (${join.bound}) were not joined to their requests; those requests carry no WAF verdict`,
      severity: "Low",
      mitreTechniques: [],
      sources: [AGW_ACCESS_SOURCE],
    },
  ];
}

/** The import note's extra clauses. */
export function appGatewayNoteDetail(
  r: Pick<AppGatewayParseResult, "accessRecords" | "wafRecords" | "joined" | "joinOverflow" | "unrecognized">,
): string {
  return [
    `${r.accessRecords} access and ${r.wafRecords} WAF record(s)`,
    r.accessRecords && r.wafRecords ? `${r.joined} request(s) joined to their WAF verdict` : "",
    r.accessRecords && !r.wafRecords
      ? "no WAF records in this upload: requests carry no WAF verdict (a separate WAF upload is not joined)"
      : "",
    r.joinOverflow ? `${r.joinOverflow} WAF transaction(s) past the join bound, not joined` : "",
    r.unrecognized
      ? `${r.unrecognized} record(s) that are not App Gateway access or WAF records, not read`
      : "",
  ]
    .filter(Boolean)
    .join(", ");
}
