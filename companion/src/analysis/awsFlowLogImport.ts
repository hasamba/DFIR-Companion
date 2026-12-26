// Deterministic importer for AWS VPC Flow Logs, default (version 2) format (#931 item 13) —
// the data-plane half of the cloud flow-log-to-resource-lifetime correlation. Existing importers
// already grade the control-plane signal (DeleteFlowLogs, High/T1562.008, in awsImport.ts);
// nothing imported the actual traffic records VPC Flow Logs itself writes.
//
// Schema (fetched live from docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html —
// not recalled), exactly 14 space-separated fields in this order:
//
//   version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes
//   start end action log-status
//
// `protocol` is the IANA protocol number, never a name. `action` is ACCEPT|REJECT — REJECT
// includes packets arriving after a connection closed and is never auto-suspicious on its own.
// `log-status` is OK|NODATA|SKIPDATA, and these are NOT equivalent: NODATA is scoped NEGATIVE
// evidence (nothing crossed this interface in this interval); SKIPDATA is a COLLECTION GAP (AWS
// dropped records — a coverage problem, never read as "no traffic"). Both produce zero events
// and are counted separately from each other and from malformed lines.
//
// `start`/`end` are Unix seconds bounding an aggregation interval (up to 10 minutes, 1 minute on
// Nitro instances) with AWS-documented timing slop up to 60s either side — never a single
// packet's exact time.
//
// Every real (OK, well-formed) record is graded Low, uniformly — ACCEPT/REJECT and internal/
// external alike. Deliberate departure from ecarImport.ts's own `external ? Low : Info` split:
// this row must survive the default per-import demote step for awsFlowResourceAttribution.ts's
// cross-import correlator to have anything to attribute, which ecarImport's endpoint netflow
// never needed.
//
// Not fed into beaconDetect.ts: verified that detector assumes one row per connection occurrence
// and reads the row's own timestamp as that occurrence's time. A flow-log row aggregates a whole
// interval — AWS's own fixed-interval cadence would read as a textbook low-jitter beacon to that
// detector. A VPC-flow-aware periodicity detector is a real, separate feature, not this one.
//
// Pure, deterministic, NO AI call.

import type { Severity } from "./stateTypes.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { withSourceArtifactHash } from "./canonicalArtifactHash.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { flowTransfer } from "./transferVolume.js";
import { isInternalIpv4 } from "./internalIp.js";
import {
  addIoc,
  cleanIp,
  type SiemEvent,
  type SiemIoc,
  type MappedEvent,
  aggregateEvents,
  maxEventsDefault,
} from "./siemImport.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateMappedRecords, type LineRecordLedger } from "./lineRecordGate.js";
import { createLineIdentifier } from "./logRecordIdentity.js";

export interface AwsFlowLogImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
}

// No `hostname` — matches AzureStorageLogParseResult's own precedent (a cloud source, not an
// endpoint import). `nodata`/`skipdata`/`malformed` are tracked separately (Codex review, #931
// item 13): lumping them into one `dropped` count would conflate "no traffic occurred" with
// "AWS lost records" with "the line didn't parse" — three different facts an analyst needs told
// apart.
export interface AwsFlowLogParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number;
  kept: number;
  dropped: number;
  groups: number;
  format: string;
  nodata: number;
  skipdata: number;
  malformed: number;
}

const ACTIONS = new Set(["ACCEPT", "REJECT"]);
const LOG_STATUSES = new Set(["OK", "NODATA", "SKIPDATA"]);
const PROTOCOL_NAMES: Record<string, string> = { "1": "icmp", "6": "tcp", "17": "udp" };

interface FlowRecord {
  accountId: string;
  interfaceId: string;
  srcaddr: string;
  dstaddr: string;
  srcport: number;
  dstport: number;
  protocol: string;
  packets: number;
  bytes: number;
  startSec: number;
  endSec: number;
  action: string;
  logStatus: string;
}

/** Parses and validates one default-format (v2) VPC Flow Log line, or null if malformed/skippable. */
function parseLine(line: string): { record: FlowRecord | null; logStatus: string | null } {
  const fields = line.trim().split(/\s+/);
  if (fields.length !== 14) return { record: null, logStatus: null };
  const [
    version,
    accountId,
    interfaceId,
    srcaddr,
    dstaddr,
    srcport,
    dstport,
    protocol,
    packets,
    bytes,
    start,
    end,
    action,
    logStatus,
  ] = fields;
  if (version !== "2") return { record: null, logStatus: null };
  if (!LOG_STATUSES.has(logStatus)) return { record: null, logStatus: null };
  if (logStatus !== "OK") return { record: null, logStatus };

  if (!ACTIONS.has(action)) return { record: null, logStatus: null };
  const numFields = [srcport, dstport, protocol, packets, bytes, start, end];
  if (numFields.some((f) => f === "-" || !/^\d+$/.test(f))) return { record: null, logStatus: null };
  const startSec = Number(start);
  const endSec = Number(end);
  if (endSec < startSec) return { record: null, logStatus: null };
  // Codex review (P2): a malformed line with an absurd epoch must not reach toISOString() and
  // throw — JS Date's own valid range is ±8,640,000,000,000 ms (~year 275760); check it in
  // seconds here so a bad line increments `malformed` instead of aborting the whole upload.
  if (Math.abs(startSec) > 8_640_000_000 || Math.abs(endSec) > 8_640_000_000) {
    return { record: null, logStatus: null };
  }
  const src = cleanIp(srcaddr === "-" ? "" : srcaddr);
  const dst = cleanIp(dstaddr === "-" ? "" : dstaddr);
  if (!src || !dst) return { record: null, logStatus: null };

  return {
    record: {
      accountId: accountId === "-" ? "" : accountId,
      interfaceId: interfaceId === "-" ? "" : interfaceId,
      srcaddr: src,
      dstaddr: dst,
      srcport: Number(srcport),
      dstport: Number(dstport),
      protocol,
      packets: Number(packets),
      bytes: Number(bytes),
      startSec,
      endSec,
      action,
      logStatus,
    },
    logStatus,
  };
}

function mapFlowRecord(r: FlowRecord, sink: Map<string, SiemIoc>, recordIndex: number): MappedEvent {
  const protoName = PROTOCOL_NAMES[r.protocol] ?? r.protocol;
  const observed = new Date(r.startSec * 1000).toISOString();
  const endObserved = new Date(r.endSec * 1000).toISOString();
  if (!isInternalIpv4(r.dstaddr)) addIoc(sink, "ip", r.dstaddr);
  if (!isInternalIpv4(r.srcaddr)) addIoc(sink, "ip", r.srcaddr);

  const description = boundedTextTo(
    `AWS VPC flow: ${r.srcaddr}:${r.srcport} -> ${r.dstaddr}:${r.dstport} (${protoName}) ${r.action}` +
      ` [${r.packets} packet(s), ${r.bytes} byte(s), interval ${observed}–${endObserved}]`,
    600,
  );

  // Codex review (P1): an aggKey with NO time component at all let a private-IP reassignment's
  // before/after flows on the SAME 5-tuple collapse into one event, and the shared aggregator
  // keeps only the EARLIEST timestamp — permanently losing the evidence the attribution
  // correlator needs to attach the later flow to its real (different) owner. An hourly bucket
  // keeps the volume-reduction property (repeated flows within the hour still collapse) while
  // keeping flows on either side of a same-day reassignment in separate groups. Not perfect (a
  // reassignment inside one hour still collapses) — a disclosed, bounded tradeoff, not a fix
  // for exact per-occurrence tracking, which would defeat aggregation's whole purpose here.
  const hourBucket = Math.floor(r.startSec / 3600);
  // Codex review (P1): VPC Flow Logs record ICMP and other portless traffic as srcport/dstport
  // 0 — the canonical port schema requires a positive integer, so passing 0 through crashed
  // createCanonicalEvent and aborted the whole upload. Omitted, not coerced, on both the flat
  // `port` field and the canonical network block.
  const srcPortField = r.srcport > 0 ? r.srcport : undefined;
  const dstPortField = r.dstport > 0 ? r.dstport : undefined;

  return {
    timestamp: observed,
    description,
    severity: "Low",
    mitre: [],
    aggKey: boundedAggKey(
      `aws-flow|${r.accountId}|${r.srcaddr}|${r.dstaddr}|${r.srcport}|${r.dstport}|${r.protocol}|${r.action}|${hourBucket}`.toLowerCase(),
    ),
    sources: ["AWS VPC Flow Logs"],
    srcIp: r.srcaddr,
    dstIp: r.dstaddr,
    // #3235: a REJECTed flow moved nothing past the rule, so only an ACCEPT carries a byte counter.
    ...(r.action.toUpperCase() === "ACCEPT" ? flowTransfer(r.bytes, undefined) : {}),
    ...(dstPortField ? { port: dstPortField } : {}),
    canonical: createCanonicalEvent({
      event: { category: "network", type: "flow", action: r.action.toLowerCase() },
      network: {
        source: {
          address: r.srcaddr,
          provenance: "edge-observed",
          ...(srcPortField ? { port: srcPortField } : {}),
        },
        destination: { address: r.dstaddr, ...(dstPortField ? { port: dstPortField } : {}) },
        protocol: protoName,
      },
      cloud: { provider: "aws", ...(r.accountId ? { accountId: r.accountId } : {}) },
      time: { observed, normalized: observed },
      evidence: { rawRecords: [{ source: "aws-vpc-flow-log", locator: `record:${recordIndex}` }] },
      producer: {
        importer: "aws-vpc-flow-log",
        parserVersion: "1",
        mappingVersion: "aws-vpc-flow-log-v1",
        ruleVersions: ["aws-vpc-flow-log-v1"],
      },
    }),
  };
}

interface FlowLine {
  record: FlowRecord;
  index: number; // the line's index among the upload's non-blank lines (its `record:<n>` locator)
  line: string;
}

interface ReadFlowLog {
  records: FlowLine[];
  total: number;
  nodata: number;
  skipdata: number;
  malformed: number;
}

function readFlowLog(text: string): ReadFlowLog {
  const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const out: ReadFlowLog = { records: [], total: lines.length, nodata: 0, skipdata: 0, malformed: 0 };
  lines.forEach((line, index) => {
    const { record, logStatus } = parseLine(line);
    if (record) out.records.push({ record, index, line });
    else if (logStatus === "NODATA") out.nodata++;
    else if (logStatus === "SKIPDATA") out.skipdata++;
    else out.malformed++;
  });
  return out;
}

function finishFlowLog(
  read: ReadFlowLog,
  mapped: MappedEvent[],
  sink: Map<string, SiemIoc>,
  opts: AwsFlowLogImportOptions,
  provenance?: AggregateProvenance,
): AwsFlowLogParseResult {
  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(provenance ? { provenance } : {}),
  });
  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  return {
    events,
    iocs: [...sink.values()].slice(0, opts.maxIocs ?? 5000),
    total: read.total,
    kept: events.length,
    dropped: Math.max(0, mapped.length - represented),
    groups,
    format: "aws-vpc-flow-log",
    nodata: read.nodata,
    skipdata: read.skipdata,
    malformed: read.malformed,
  };
}

export function parseAwsFlowLog(text: string, opts: AwsFlowLogImportOptions = {}): AwsFlowLogParseResult {
  const read = readFlowLog(text);
  const sink = new Map<string, SiemIoc>();
  const mapped = read.records.map((r) => mapFlowRecord(r.record, sink, r.index));
  return withSourceArtifactHash(finishFlowLog(read, mapped, sink, opts), text);
}

/**
 * The import path (#3361): every record is classified against the case's record ledger before it is
 * aggregated, so a record an earlier, overlapping export already brought in adds neither count nor
 * bytes. Identity is the exact line plus its occurrence, bucketed by the record's `start` — flow lines
 * carry no id. Without a ledger this is parseAwsFlowLog.
 */
export async function parseAwsFlowLogGated(
  text: string,
  opts: AwsFlowLogImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<AwsFlowLogParseResult> {
  const read = readFlowLog(text);
  const sink = new Map<string, SiemIoc>();
  const identify = createLineIdentifier("aws-vpc-flow");
  const { rows } = await gateMappedRecords(
    opts.recordLedger,
    read.records,
    (r) => identify(r.line, new Date(r.record.startSec * 1000).toISOString()),
    (r) => mapFlowRecord(r.record, sink, r.index),
  );
  return withSourceArtifactHash(finishFlowLog(read, rows, sink, opts, opts.recordLedger?.provenance), text);
}

/** True for a plain-text default-format VPC Flow Log line — used by importDetect.ts. */
export function isAwsFlowLogLine(sample: string): boolean {
  const fields = sample.trim().split(/\s+/);
  return fields.length === 14 && fields[0] === "2" && LOG_STATUSES.has(fields[13]);
}
