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
// Access and WAF rows of the same upload are joined per transaction (appGatewayJoin.ts), and so are
// two separate uploads, in either order (#3718): every row carries its transaction keys in an
// envelope block (canonicalAgwJoin.ts, collected over folded rows by appGatewayFold.ts); an access file
// is seeded with the verdicts of the WAF rows the case holds, and a WAF file's verdicts raise the
// stored requests in the merge chain (agwJoinMerge.ts). Records of any other kind in the upload
// (AGWPerformanceLogs, another resource's diagnostics) are counted and not read.

import type { Severity } from "./stateTypes.js";
import { createWebFileTransfers, transferEvents, type WebFileTransfers } from "./webFileTransfers.js";
import { agwRequestRef, type WebRequestRef } from "./webRequestRef.js";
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
import { agwJoinKey, createAgwJoinLearner, TXN_MAX, type AgwFacts, type AgwJoin } from "./appGatewayJoin.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { withSourceArtifactHash } from "./canonicalArtifactHash.js";
import { createAgwFold } from "./appGatewayFold.js";
import { agwBlockIds } from "./appGatewayAccess.js";
import { AGW_ACCESS_SOURCE, clientTarget, mapAgwAccess } from "./appGatewayAccess.js";
import { createSecretRows, type SecretRows } from "./secretRowVariants.js";
import { createAttackRows, type AttackRows } from "./webAttackVariants.js";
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
  /** Verdicts of WAF rows the case already holds (#3718, ingest/agwJoinSeed.ts): seeds the join. */
  seed?: ReadonlyMap<string, AgwFacts>;
  /** This import's Sigma snapshot (#3719); absent → no Sigma grading, the pre-#3719 output. */
  sigma?: SigmaGradingSnapshot;
  /** The whole import's count of different keys (#4146), when this call is one batch of it. */
  secretRows?: SecretRows;
  /** The whole import's count of different attack payloads (#4159), likewise. */
  attackRows?: AttackRows;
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
  /** Access rows that carry their transaction's WAF verdict from this upload. */
  joined: number;
  /** Access rows a WAF verdict of a separate upload (the seed) graded (#3718). */
  joinedSeeded: number;
  /** Requests with no transaction or gateway id, or one too long, not joinable across uploads (#3718). */
  unjoinable: number;
  /** Requests in folded groups whose members could not be listed, so never checked (#3718). */
  unchecked: number;
  /** Distinct WAF attack transactions this upload's fresh records name (#3718), bounded. */
  wafAttackKeys: string[];
  /** Transactions the bounded join map could not hold. */
  joinOverflow: number;
  /** Records that are not App Gateway access or WAF records, never mapped. */
  unrecognized: number;
  mapped?: MappedEvent[];
  rowRecords?: number[];
  /** Per mapped row, the request it is in the log of the server behind the gateway (#4172). */
  rowRequests?: (WebRequestRef | undefined)[];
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

/** The WAF row's envelope: its record and, per its transaction, the verdict the upload resolved (#3718). */
function wafCanonical(f: AgwFields, index: number, join: AgwJoin | undefined) {
  const ids = agwBlockIds(f);
  const v = ids ? join?.verdicts.get(`${ids.gateway}|${ids.txn}`) : undefined;
  const observed = field(f, "timegenerated") || field(f, "time") || field(f, "timestamp");
  return {
    // No network block: the client address stays a flat field, as on every WAF row before #3718.
    ...createCanonicalEvent({
      event: { category: "other", type: "waf-verdict" },
      time: { observed, normalized: agwTime(f) },
      evidence: { rawRecords: [{ source: "azure-app-gateway-waf", locator: `record:${index}` }] },
      // Not "azure-app-gateway": the Sigma re-grade selects that importer, and WAF rows are never graded.
      producer: {
        importer: AGW_WAF_IMPORTER,
        parserVersion: "1",
        mappingVersion: "azure-app-gateway-waf-v1",
      },
    }),
    agwWaf: {
      gateway: ids?.gateway ?? "",
      txns: ids && v ? [{ t: ids.txn, f: v.families, b: v.blocked, a: v.allowed }] : [],
      total: ids ? 1 : 0,
      overflow: false,
    },
  };
}

/** The WAF rows' producer name (#3718). */
export const AGW_WAF_IMPORTER = "azure-app-gateway-waf";

/** One WAF record → one detection row. */
export function mapAgwWaf(
  f: AgwFields,
  sink: Map<string, SiemIoc>,
  index: number,
  join?: AgwJoin,
): MappedEvent {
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
    canonical: wafCanonical(f, index, join),
  };
}

/** What a record is about, for the streaming output budget: the rule (or verdict) and the client. */
export function agwRowFacts(rec: Row): { rule: string; actor: string; ip: string; page?: string } {
  const f = agwFields(rec);
  const kind = agwKindOf(f);
  const ip = cleanIp(field(f, "clientip"));
  if (kind === "waf") return { rule: `waf ${field(f, "ruleid")}`, actor: ip, ip };
  const page = boundedAggKey(`${field(f, "host")}|${clientTarget(f).split("?")[0]}`);
  return { rule: `web ${field(f, "httpmethod")} ${field(f, "httpstatus")}`, actor: ip, ip, page };
}

/** The upload's join over every record (the whole-file path; the stream learns it in its own pass). */
export function learnAgwJoin(records: readonly Row[], seed?: ReadonlyMap<string, AgwFacts>): AgwJoin {
  const learner = createAgwJoinLearner(TXN_MAX, seed);
  learner.add(records);
  return learner.finish();
}

type RecordCounts = Pick<
  AppGatewayParseResult,
  "wafRecords" | "accessRecords" | "joined" | "joinedSeeded" | "unjoinable"
>;

/** One record's share of the note's counts; a fresh WAF attack transaction joins `attackKeys`. */
function countRecord(
  kind: "access" | "waf",
  f: AgwFields,
  row: MappedEvent,
  join: AgwJoin,
  counts: RecordCounts,
  attackKeys: Set<string>,
): void {
  const v = join.verdicts.get(agwJoinKey(f));
  if (kind === "waf") {
    counts.wafRecords++;
    const ids = agwBlockIds(f);
    if (ids && v?.families.length && attackKeys.size < TXN_MAX) attackKeys.add(`${ids.gateway}|${ids.txn}`);
    return;
  }
  counts.accessRecords++;
  if (v?.seeded) counts.joinedSeeded++;
  else if (v) counts.joined++;
  if (row.canonical?.agwAccess && !row.canonical.agwAccess.total) counts.unjoinable++;
}

/** Web file transfers (webFileTransfers.ts), for a whole file and for a streamed one. */
export const AGW_TRANSFERS = {
  source: AGW_ACCESS_SOURCE,
  importer: "azure-app-gateway",
  joinSide: "gateway",
} as const;

/** Hand the mapped rows of one read, or of one batch of it, to the file-transfer check. */
export function noteAgwTransfers(
  transfers: WebFileTransfers,
  mapped: readonly MappedEvent[],
  requests: readonly (WebRequestRef | undefined)[],
): void {
  mapped.forEach((row, i) => {
    transfers.seeId(requests[i]);
    // Another record has this ID, perhaps one the case holds and this read left out: it names neither.
    if (row.recordConflict) transfers.seeId(requests[i]);
    transfers.note(row, undefined, requests[i]);
  });
}

/** Parse an App Gateway export (or the records the ingest layer pre-read). */
export function parseAppGateway(text: string, opts: AppGatewayImportOptions = {}): AppGatewayParseResult {
  const { records, repairs } = opts.records
    ? { records: opts.records, repairs: opts.repairs }
    : readCloudRecords(text);
  const join = opts.join ?? learnAgwJoin(records, opts.seed);
  const fold = createAgwFold();
  const attackKeys = new Set<string>();
  const base = opts.recordIndexBase ?? 0;
  const gate = opts.recordGate;
  const sink = new Map<string, SiemIoc>();
  const mapped: MappedEvent[] = [];
  const rowRecords: number[] = [];
  const rowRequests: (WebRequestRef | undefined)[] = [];
  const counts = {
    accessRecords: 0,
    wafRecords: 0,
    joined: 0,
    joinedSeeded: 0,
    unjoinable: 0,
    unrecognized: 0,
  };
  let sigmaRows = 0;
  const secretRows = opts.secretRows ?? createSecretRows();
  const attackRows = opts.attackRows ?? createAttackRows();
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
      kind === "waf"
        ? mapAgwWaf(f, sink, base + i, join)
        : mapAgwAccess(f, sink, base + i, join, opts.sigma, secretRows, attackRows);
    countRecord(kind, f, row, join, counts, attackKeys);
    for (const r of gateRows(gate, i, [row])) {
      mapped.push(r);
      rowRecords.push(i);
      rowRequests.push(kind === "access" ? agwRequestRef(f) : undefined);
      fold.add(r, r.aggKey);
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
    unchecked: 0,
    wafAttackKeys: [...attackKeys],
    joinOverflow: join.overflow,
    ...(opts.sigma ? { sigmaRowsMatched: sigmaRows } : {}),
  };
  const format = mapped.length ? "azure-app-gateway" : "empty";
  if (opts.rowsOnly)
    return { ...common, events: [], kept: 0, dropped: 0, groups: 0, format, mapped, rowRecords, rowRequests };
  if (!mapped.length) return { ...common, events: [], kept: 0, dropped: total, groups: 0, format };
  const transfers = createWebFileTransfers(AGW_TRANSFERS);
  noteAgwTransfers(transfers, mapped, rowRequests);
  const aggregated = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    provenance: opts.provenance,
  });
  const stamped = fold.stamp(aggregated.events, join);
  const represented = aggregated.events.reduce((n, e) => n + (e.count ?? 1), 0);
  const result = {
    ...common,
    unchecked: stamped.unchecked,
    events: [...stamped.events, ...transferEvents(transfers, opts)],
    kept: aggregated.events.length,
    dropped: Math.max(0, total - represented),
    groups: aggregated.groups,
    format,
  };
  return withSourceArtifactHash(result, text); // the streamed import passes no text (#4228)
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
  r: Pick<
    AppGatewayParseResult,
    | "accessRecords"
    | "wafRecords"
    | "joined"
    | "joinedSeeded"
    | "unjoinable"
    | "unchecked"
    | "joinOverflow"
    | "unrecognized"
  >,
): string {
  return [
    `${r.accessRecords} access and ${r.wafRecords} WAF record(s)`,
    r.accessRecords && r.wafRecords ? `${r.joined} request(s) joined to their WAF verdict` : "",
    r.joinedSeeded
      ? `${r.joinedSeeded} request(s) joined to a WAF verdict from a separate upload already in the case`
      : "",
    r.accessRecords && !r.wafRecords && !r.joinedSeeded
      ? "no WAF records in this upload: requests carry no WAF verdict until a WAF file is imported " +
        "(a later WAF upload joins the requests in the forensic timeline)"
      : "",
    r.unjoinable
      ? `${r.unjoinable} request(s) with no transaction or gateway id, or one too long, not joinable across uploads`
      : "",
    r.unchecked ? `${r.unchecked} request(s) in mixed budget groups not checked for a WAF verdict` : "",
    r.joinOverflow ? `${r.joinOverflow} WAF transaction(s) past the join bound, not joined` : "",
    r.unrecognized
      ? `${r.unrecognized} record(s) that are not App Gateway access or WAF records, not read`
      : "",
  ]
    .filter(Boolean)
    .join(", ");
}
