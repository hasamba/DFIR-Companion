// Deterministic importer for Azure Network Watcher traffic analytics (#3693): NTANetAnalytics,
// NTAIpDetails and NTATopologyDetails as Log Analytics exports them (row shapes: azureTrafficRows.ts).
// One kind reads all three; every ROW is classified, so a file holding several tables works.
//
// NTANetAnalytics -> network-flow events. Each row is expanded into the (src, dst) pairs it observed
// (a public-IP list entry is one pair with its own counters) and every pair folds into ONE group per
// capturing NIC + flow tuple + rule + verdict + UTC day — repeated intervals of the same flow become one
// counted event whose bytes ADD (each interval is its own measurement). Two capture points (the same
// IntraVNet flow seen at both NICs) stay two groups, so neither merges nor doubles the other's bytes.
//
// GRADING (everything else stays Info, so it reaches the super-timeline only, §7):
//   - a threat verdict: the row's own FlowType MaliciousFlow, or an NTAIpDetails row IN THE SAME FILE
//     marking either endpoint — Allowed -> High, Denied -> Low;
//   - bytes leaving the workload (private side) to a public peer, per group: an external peer >= 1 GiB
//     High, >= 100 MiB Medium; an Azure-owned (AzurePublic) peer >= 1 GiB Medium. Absolute volume, not a
//     baseline: a day split across UTC midnight is two groups. EXCEPT a fleet destination (#3829,
//     azureTrafficFleet.ts): when most of the day's internet-facing workloads each sent >= 100 MiB to the
//     same external address, each host's flow is Low and one Medium summary row names the fleet; a host
//     sending 10x the other hosts' median keeps High;
//   - denied-then-allowed: an Allowed group whose capture point, flow tuple and direction had a Denied
//     interval earlier the same UTC day -> Medium.
// The highest applicable grade wins and every reason is printed on the row.
//
// NTAIpDetails -> IOCs and one event per threat-marked IP (C2 / Malware / Phishing Medium, other threat
// types Low); rows without a ThreatType are reference data, counted. NTATopologyDetails rows and
// non-FlowLog NTANetAnalytics rows (StatusMessage) are counted and skipped.
//
// IOCs come from threat evidence only (MaliciousFlow peers, ThreatType rows) — never from volume alone,
// and never from every Azure public address a workload talked to.
//
// DEDUP (#3294 / #3361 pattern). Each pair is its own ledger record: the record's canonical JSON plus
// the pair, timed by its interval — so an identical or overlapping re-import adds nothing, and a pair
// dropped at the event cap is never marked seen through a sibling pair of the same row.
//
// MEMORY. Rows are read one at a time (from disk past 32 MB); what is held is one group per distinct
// flow tuple per day, bounded by AZURE_TRAFFIC_GROUPS_MAX (a row with a threat verdict is never dropped
// by that bound). Past that bound a new group is graded on its first observation before it is dropped
// (#3758): one that grades above Info (the importer's own rules, or the import's tagger rules) is held,
// up to AZURE_TRAFFIC_RAISED_GROUPS_MAX more groups; an ordinary one is dropped. Then capped to
// DFIR_MAX_EVENTS most-severe first. The groups past the cap are handed back as `overflow` (#3725): the
// ingest step sends the ordinary (Info) ones to the super-timeline. Every drop is counted in the note.
//
// Pure, deterministic, NO AI call.

import { SEVERITY_RANK, type Severity } from "./stateTypes.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { boundedAggKey, boundedTextTo, stripNoteBrackets } from "./aggKey.js";
import { flowTransfer } from "./transferVolume.js";
import { canonicalJson, type CloudRecordIdentity } from "./cloudRecordIdentity.js";
import type { RecordVerdict } from "./cloudRecordStore.js";
import { RECORD_CONFLICT_NOTE } from "./cloudRecordGate.js";
import { createLineIdentifier } from "./logRecordIdentity.js";
import { createLineGate, stampLineRow, type LineRecordLedger } from "./lineRecordGate.js";
import { addIoc, type MappedEvent, type SiemEvent, type SiemIoc } from "./siemImport.js";
import { capEvents, createEventAggregator, maxEventsDefault } from "./eventAggregate.js";
import {
  flowPairs,
  flowRowFields,
  ipThreat,
  isPrivateAddress,
  trafficTable,
  vmName,
  type FlowPair,
  type FlowRowFields,
  type IpThreat,
} from "./azureTrafficRows.js";
import {
  describeFlowGroup,
  gradeFlowGroup,
  isAllowedStatus,
  preGradeRow,
  threatSeverity,
  type FleetContext,
  type GroupFacts,
} from "./azureTrafficGrade.js";
import { addThreatLabel, AZURE_TRAFFIC_IMPORTER } from "./azureThreatMerge.js";
import { FleetTally } from "./azureTrafficFleet.js";
import { collectOverCap } from "./importOverCapScope.js";
import { currentImportPreGrader, type RowPreGrader } from "./importPreGradeScope.js";

type Row = Record<string, unknown>;

export const AZURE_TRAFFIC_SOURCE = "Azure traffic analytics";
export const AZURE_TRAFFIC_FORMAT = AZURE_TRAFFIC_IMPORTER;
/** Distinct flow groups one import holds before further new groups are counted and dropped. */
export const AZURE_TRAFFIC_GROUPS_MAX = 200_000;
/** Groups past that bound still held because their first observation grades above Info (#3758). */
export const AZURE_TRAFFIC_RAISED_GROUPS_MAX = 10_000;

export interface AzureTrafficOptions {
  maxEvents?: number;
  maxIocs?: number;
  recordLedger?: LineRecordLedger;
  /** Threat addresses the case already holds (ingest/azureThreatSeed.ts, #3724): ip -> label. */
  knownThreats?: ReadonlyMap<string, string>;
  /** The two group bounds (tests): AZURE_TRAFFIC_GROUPS_MAX and AZURE_TRAFFIC_RAISED_GROUPS_MAX by default. */
  groupsMax?: number;
  raisedGroupsMax?: number;
}

export interface AzureTrafficParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  format: string;
  /** JSON records read. */
  total: number;
  flowRows: number;
  /** NTANetAnalytics rows of another SubType (StatusMessage): no flow fields. */
  statusRows: number;
  /** Flow rows between link-local / loopback / multicast-only addresses (LLMNR, mDNS): no indicator. */
  unroutableRows: number;
  ipRows: number;
  threatRows: number;
  topologyRows: number;
  /** Records that are no traffic analytics table. */
  otherRows: number;
  /** Flow rows (or public-IP entries) that could not be read, and rows with public lists on both sides. */
  malformed: number;
  pairs: number;
  groups: number;
  kept: number;
  /** Groups past the event cap, by severity. */
  overCap: Partial<Record<Severity, number>>;
  /** The groups past the event cap, graded and described like the kept ones (#3725). */
  overflow: SiemEvent[];
  /** Pairs not held because the group bound was reached. */
  groupOverflow: number;
  dropped: number;
}

type PairItem = {
  kind: "pair";
  fields: FlowRowFields;
  pair: FlowPair;
  threat: string;
  ordinal: number;
  locator: string;
};
type GateItem = PairItem | { kind: "threat"; threat: IpThreat; ordinal: number; locator: string };

const DAY_MS = 86_400_000;
const CONFLICT_SUFFIX = "|record-conflict";
const dayOf = (iso: string): string => iso.slice(0, 10);

function newResult(): AzureTrafficParseResult {
  return {
    events: [],
    iocs: [],
    format: AZURE_TRAFFIC_FORMAT,
    total: 0,
    flowRows: 0,
    statusRows: 0,
    unroutableRows: 0,
    ipRows: 0,
    threatRows: 0,
    topologyRows: 0,
    otherRows: 0,
    malformed: 0,
    pairs: 0,
    groups: 0,
    kept: 0,
    overCap: {},
    overflow: [],
    groupOverflow: 0,
    dropped: 0,
  };
}

function pairRow(item: PairItem, aggKey: string, first: boolean): MappedEvent {
  const { fields: f, pair } = item;
  const srcPrivate = isPrivateAddress(pair.src);
  const dstPrivate = isPrivateAddress(pair.dst);
  const workloadIsSrc = srcPrivate || !dstPrivate;
  const vm = vmName(workloadIsSrc ? f.srcVm : f.destVm) || vmName(workloadIsSrc ? f.destVm : f.srcVm);
  const subscription = (workloadIsSrc ? f.srcSubscription : f.destSubscription).toLowerCase();
  return {
    timestamp: f.start,
    description: "",
    severity: "Info",
    mitre: [],
    aggKey,
    sources: [AZURE_TRAFFIC_SOURCE],
    srcIp: pair.src,
    dstIp: pair.dst,
    ...(f.port ? { port: f.port } : {}),
    ...(vm ? { asset: vm, keyedWithoutAsset: true } : {}),
    ...flowTransfer(pair.bytesSrcToDest, pair.bytesDestToSrc),
    ...(first ? { canonical: flowEnvelope(item, subscription) } : {}),
  };
}

function flowEnvelope(item: PairItem, subscription: string) {
  const { fields: f, pair } = item;
  return createCanonicalEvent({
    event: { category: "network", type: "flow", action: /^denied$/i.test(f.status) ? "deny" : "allow" },
    network: {
      source: { address: pair.src, provenance: "edge-observed" },
      destination: { address: pair.dst, ...(f.port ? { port: f.port } : {}) },
      ...(f.protocol ? { protocol: f.protocol } : {}),
    },
    cloud: {
      provider: "azure",
      ...(subscription ? { accountId: subscription } : {}),
      ...(f.target ? { resource: boundedTextTo(f.target, 512) } : {}),
    },
    time: { observed: f.start, normalized: f.start },
    azureThreatFlow: { allowed: isAllowedStatus(f.status) },
    evidence: { rawRecords: [{ source: AZURE_TRAFFIC_FORMAT, locator: item.locator }] },
    producer: {
      importer: AZURE_TRAFFIC_FORMAT,
      parserVersion: "1",
      mappingVersion: "azure-traffic-analytics-v1",
      ruleVersions: ["azure-traffic-analytics-v1"],
    },
  });
}

/** The label the threat join uses for a threat type (the same text in one upload and across uploads). */
export const threatLabel = (threatType: string): string =>
  stripNoteBrackets(`${boundedTextTo(threatType, 120)} (traffic analytics threat intelligence)`);

function threatRow(t: IpThreat, locator: string): MappedEvent {
  const desc = stripNoteBrackets(t.description);
  const where = [t.owner, t.location].filter(Boolean).map(stripNoteBrackets).join(", ");
  return {
    timestamp: t.intervalStart,
    description: boundedTextTo(
      `Azure traffic analytics threat intelligence: ${t.ip} marked ${stripNoteBrackets(t.threatType)}` +
        (desc ? ` — ${desc}` : "") +
        (where ? ` (${where})` : "") +
        (t.flowType ? `, flow type ${stripNoteBrackets(t.flowType)}` : ""),
      600,
    ),
    severity: threatSeverity(t.threatType),
    mitre: [],
    aggKey: boundedAggKey(`azure-ta-ip|${t.ip}|${t.threatType}`.toLowerCase()),
    sources: [AZURE_TRAFFIC_SOURCE],
    dstIp: t.ip,
    canonical: createCanonicalEvent({
      event: { category: "network", type: "indicator" },
      cloud: { provider: "azure" },
      azureThreatIntel: { ip: t.ip, label: threatLabel(t.threatType) },
      time: { observed: t.intervalStart, normalized: t.intervalStart },
      evidence: { rawRecords: [{ source: AZURE_TRAFFIC_FORMAT, locator }] },
      producer: {
        importer: AZURE_TRAFFIC_FORMAT,
        parserVersion: "1",
        mappingVersion: "azure-traffic-analytics-v1",
        ruleVersions: ["azure-traffic-analytics-v1"],
      },
    }),
  };
}

/** Streams traffic analytics records in; `finish()` grades, caps and returns the parse result. */
export class AzureTrafficBuilder {
  private readonly result = newResult();
  private readonly sink = new Map<string, SiemIoc>();
  private readonly agg;
  private readonly facts = new Map<string, GroupFacts>();
  private readonly denied = new Map<string, number>(); // capture+tuple+direction+day -> earliest Denied start
  private readonly threats = new Map<string, string>(); // ip -> threat label (same-file NTAIpDetails)
  // Bytes per external address, day and host (#3829); an address with a threat verdict is never a fleet.
  private readonly fleet = new FleetTally((ip) => this.threatPeer(ip));
  private readonly maliciousPeers = new Set<string>(); // public peers of MaliciousFlow rows
  private readonly identify = createLineIdentifier("azure-traffic-analytics");
  private readonly gate;
  // The import's tagger pre-grade (#3727), applied once per FINISHED row in finish() (#3753).
  private readonly preGrader: RowPreGrader | undefined = currentImportPreGrader();
  private heldPastBound = 0; // groups admitted past the Info bound because they graded above Info (#3758)

  constructor(private readonly opts: AzureTrafficOptions = {}) {
    this.agg = createEventAggregator({
      maxEvents: Infinity,
      // Off here: an observation's row has no text yet and its grade is replaced below, so a per-row raise
      // would be graded on a placeholder, then overwritten (and could swap the group's envelope away).
      preGrade: false,
      ...(opts.recordLedger ? { provenance: opts.recordLedger.provenance } : {}),
    });
    this.gate = createLineGate<GateItem>(opts.recordLedger, (item, verdict, identity) =>
      this.fold(item, verdict, identity),
    );
  }

  /** Non-blank JSON Lines lines that held no JSON object: counted malformed, never silently lost. */
  noteMalformedLines(n: number): void {
    this.result.malformed += n;
  }

  /** One record, in file order. Await it: a full ledger batch is classified before the next record. */
  async add(rec: Row): Promise<void> {
    const ordinal = this.result.total++;
    const table = trafficTable(rec);
    if (table === "topology") return void this.result.topologyRows++;
    if (table === "ip") return this.addIp(rec, ordinal);
    if (table !== "net") return void this.result.otherRows++;
    const subType = String(rec.SubType ?? rec.subType ?? "FlowLog").trim();
    if (subType && !/^flowlog$/i.test(subType)) return void this.result.statusRows++;
    this.result.flowRows++;
    const fields = flowRowFields(rec);
    const pairs = fields ? flowPairs(rec) : null;
    if (!fields || !pairs) return void this.result.malformed++;
    if (!pairs.length) return void this.result.unroutableRows++;
    let canonical: string | undefined; // only a ledger asks for an identity: computed once, on demand
    const recordJson = (): string => (canonical ??= canonicalJson(rec));
    const threat = /^maliciousflow$/i.test(fields.flowType)
      ? "MaliciousFlow (traffic analytics threat verdict)"
      : "";
    for (const [i, pair] of pairs.entries()) {
      const item: GateItem = {
        kind: "pair",
        fields,
        pair,
        threat,
        ordinal,
        locator: `record:${ordinal}/pair:${i}`,
      };
      this.gate.push(item, () =>
        this.identify(`${recordJson()}\n${pair.src}>${pair.dst}`, fields.intervalStart),
      );
      if (this.gate.full) await this.gate.drain();
    }
  }

  private async addIp(rec: Row, ordinal: number): Promise<void> {
    this.result.ipRows++;
    const t = ipThreat(rec);
    if (!t) return;
    this.result.threatRows++;
    if (!t.intervalStart) return void this.result.malformed++;
    addThreatLabel(this.threats, t.ip, threatLabel(t.threatType));
    const item: GateItem = { kind: "threat", threat: t, ordinal, locator: `record:${ordinal}` };
    this.gate.push(item, () => this.identify(canonicalJson(rec), t.intervalStart));
    if (this.gate.full) await this.gate.drain();
  }

  private fold(item: GateItem, verdict?: RecordVerdict, identity?: CloudRecordIdentity): void {
    // A denial the case already holds is still context for this export's allows (never counted again).
    // So is a pair it already holds for the fleet tally (#3829): a partial re-import still sees the fleet.
    if (item.kind === "pair") {
      this.noteDenied(item.fields, item.pair);
      this.fleet.note(item.fields, item.pair);
    }
    if (verdict === "duplicate") return;
    if (item.kind === "threat") {
      const t = item.threat;
      const note = `${t.threatType}${t.description ? `: ${t.description}` : ""}`;
      addIoc(this.sink, "ip", t.ip, undefined, note);
      if (t.domain) addIoc(this.sink, "domain", t.domain, undefined, note);
      if (t.url) addIoc(this.sink, "url", t.url, undefined, note);
      this.agg.add(stampLineRow(threatRow(t, item.locator), verdict, identity), item.ordinal);
      return;
    }
    const { fields: f, pair } = item;
    const key = boundedAggKey(
      [
        AZURE_TRAFFIC_FORMAT,
        f.target,
        f.mac,
        pair.src,
        pair.dst,
        f.port ?? "",
        f.protocol,
        f.direction,
        f.status,
        f.rule,
        f.flowType,
        dayOf(f.intervalStart),
      ]
        .join("|")
        .toLowerCase(),
    );
    let facts = this.facts.get(key);
    const isNew = !facts;
    if (!facts) {
      facts = { fields: f, threat: item.threat, leaving: 0, pairKey: this.pairKey(f, pair), pair };
      if (this.pastBound(item) && !this.holdPastBound(item, key, facts))
        return void this.result.groupOverflow++;
      this.facts.set(key, facts);
    }
    this.result.pairs++;
    facts.leaving += leavingBytes(pair);
    if (item.threat) {
      facts.threat = item.threat;
      const peer = isPrivateAddress(pair.src) ? pair.dst : pair.src;
      if (!isPrivateAddress(peer)) {
        addIoc(this.sink, "ip", peer, undefined, "Azure traffic analytics MaliciousFlow");
        this.maliciousPeers.add(peer);
      }
    }
    // A group's text and identity come from its first row (all rows are Info until finish), so a later row
    // carries only what the aggregator folds — building its envelope would be thrown away.
    // A conflicting record starts its own group (cloudRecordGate.ts suffixes its key), so it carries an
    // envelope too: the cross-upload threat join reads the flow from it (#3724).
    this.agg.add(
      stampLineRow(pairRow(item, key, isNew || verdict === "conflict"), verdict, identity),
      item.ordinal,
    );
  }

  /** A new group would exceed the Info bound (a threat-verdict group is never bounded). */
  private pastBound(item: PairItem): boolean {
    const max = this.opts.groupsMax ?? AZURE_TRAFFIC_GROUPS_MAX;
    return this.facts.size >= max && !item.threat && !this.knownThreat(item.pair);
  }

  /**
   * #3758: grade the new group's first observation, as finish() would grade a group of one, before the
   * bound drops it — the importer's rules from the facts known so far, then the import's tagger rules on
   * that text. Held when the grade is above Info and the extra room is not used up. The held group is graded
   * again on its finished row like every other group, so this decides holding only, never the grade.
   */
  private holdPastBound(item: PairItem, key: string, facts: GroupFacts): boolean {
    if (this.heldPastBound >= (this.opts.raisedGroupsMax ?? AZURE_TRAFFIC_RAISED_GROUPS_MAX)) return false;
    const { mitre, ...row } = pairRow(item, key, true);
    const first = { ...row, id: "", mitreTechniques: mitre };
    const graded = preGradeRow(
      this.gradeWith(first, { ...facts, leaving: leavingBytes(item.pair) }),
      this.preGrader,
    );
    if (graded.severity === "Info") return false;
    this.heldPastBound++;
    return true;
  }

  private threatPeer(ip: string): boolean {
    return this.maliciousPeers.has(ip) || this.threats.has(ip) || !!this.opts.knownThreats?.has(ip);
  }

  private knownThreat(pair: FlowPair): boolean {
    const known = this.opts.knownThreats;
    return !!known && (known.has(pair.src) || known.has(pair.dst));
  }

  private noteDenied(f: FlowRowFields, pair: FlowPair): void {
    if (!/^denied$/i.test(f.status)) return;
    const key = this.pairKey(f, pair);
    const at = Date.parse(f.start); // the denied flow's own start, not its interval's
    const prev = this.denied.get(key);
    if (prev === undefined || at < prev) this.denied.set(key, at);
  }

  private pairKey(f: FlowRowFields, pair: FlowPair): string {
    return [
      f.target,
      f.mac,
      pair.src,
      pair.dst,
      f.port ?? "",
      f.protocol,
      f.direction,
      dayOf(f.intervalStart),
    ]
      .join("|")
      .toLowerCase();
  }

  async finish(): Promise<AzureTrafficParseResult> {
    await this.gate.drain();
    const { events } = this.agg.finish();
    // The importer's grade, then the tagger's rules on the final row, both before the cut (#3753).
    const flows = events.map((e) => preGradeRow(this.regrade(e), this.preGrader));
    // One derived row per fleet destination this upload adds flows to (#3829): not a flow group.
    const fleetRows = this.fleetSummaries(flows).map((e) => preGradeRow(e, this.preGrader));
    const graded = [...flows, ...fleetRows];
    const max = this.opts.maxEvents ?? maxEventsDefault();
    const kept = capEvents(graded, max);
    const keptSet = new Set(kept);
    const overCap: Partial<Record<Severity, number>> = {};
    const overflow = graded.filter((e) => !keptSet.has(e));
    for (const e of overflow) overCap[e.severity] = (overCap[e.severity] ?? 0) + 1;
    // #4384: the Info ones already go to the super-timeline (ingest/azureTrafficOverflow.ts).
    collectOverCap(overflow.filter((e) => e.severity !== "Info"));
    kept.sort(
      (a, b) =>
        SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
        (a.timestamp || "~").localeCompare(b.timestamp || "~"),
    );
    const fleetSet = new Set(fleetRows);
    const represented = kept.reduce((n, e) => n + (fleetSet.has(e) ? 0 : (e.count ?? 1)), 0);
    return {
      ...this.result,
      events: kept,
      iocs: [...this.sink.values()].slice(0, this.opts.maxIocs ?? 5000),
      groups: flows.length,
      kept: kept.length,
      overCap,
      overflow,
      dropped: Math.max(0, this.result.pairs + this.result.threatRows - represented),
    };
  }

  private factsOf(e: SiemEvent): GroupFacts | undefined {
    const conflict = !!e.aggKey?.endsWith(CONFLICT_SUFFIX); // cloudRecordGate.ts splits a conflicting record's key
    return e.aggKey
      ? this.facts.get(conflict ? e.aggKey.slice(0, -CONFLICT_SUFFIX.length) : e.aggKey)
      : undefined;
  }

  private regrade(e: SiemEvent): SiemEvent {
    const facts = this.factsOf(e);
    if (!facts) return e; // a threat-intelligence row: graded and described at mapping
    const fleet = facts.pair ? this.fleet.contextOf(facts.fields, facts.pair) : undefined;
    return this.gradeWith(e, facts, !!e.aggKey?.endsWith(CONFLICT_SUFFIX), fleet);
  }

  private fleetSummaries(flows: readonly SiemEvent[]): SiemEvent[] {
    const groups = flows.flatMap((event) => {
      const facts = this.factsOf(event);
      return facts?.pair ? [{ event, fields: facts.fields, pair: facts.pair }] : [];
    });
    return this.fleet.summaries(groups);
  }

  /** The row with the importer's grade and text for these group facts. */
  private gradeWith(e: SiemEvent, facts: GroupFacts, conflict = false, fleet?: FleetContext): SiemEvent {
    const known = this.opts.knownThreats;
    const inUpload = facts.threat || this.threats.get(e.srcIp ?? "") || this.threats.get(e.dstIp ?? "") || "";
    const threat = inUpload || known?.get(e.srcIp ?? "") || known?.get(e.dstIp ?? "") || "";
    const deniedAt = this.denied.get(facts.pairKey);
    const lastAt = Date.parse(e.endTimestamp ?? e.timestamp);
    const deniedBefore =
      deniedAt !== undefined &&
      /^allowed$/i.test(facts.fields.status) &&
      deniedAt < lastAt &&
      lastAt - deniedAt < DAY_MS;
    const grade = gradeFlowGroup({ ...facts, threat }, deniedBefore, fleet);
    const description = describeFlowGroup(e, facts, grade.reasons) + (conflict ? RECORD_CONFLICT_NOTE : "");
    const canonical =
      e.canonical && threat
        ? {
            ...e.canonical,
            azureThreatFlow: {
              allowed: isAllowedStatus(facts.fields.status),
              label: threat,
              scope: inUpload ? ("upload" as const) : ("case" as const),
            },
          }
        : e.canonical;
    return { ...e, severity: grade.severity, description, ...(canonical ? { canonical } : {}) };
  }
}

/** Bytes that left the workload (private side) toward a public peer; 0 for any other pair. */
function leavingBytes(pair: FlowPair): number {
  const srcPrivate = isPrivateAddress(pair.src);
  const dstPrivate = isPrivateAddress(pair.dst);
  if (srcPrivate && !dstPrivate) return pair.bytesSrcToDest ?? 0;
  if (!srcPrivate && dstPrivate) return pair.bytesDestToSrc ?? 0;
  return 0;
}
