// Fleet egress in Azure traffic analytics (#3829). When most of the workloads that reached the internet on
// one UTC day each sent bulk traffic to the SAME external address, that is infrastructure — log shipping
// to an external SIEM, backup, evidence collection — not one exfiltration per host. The volume rule then
// grades each host's flow Low and ONE summary row (Medium) says what the fleet did; a host that stands
// out from the fleet keeps the volume rule's grade. Every other rule (threat verdict, denied-then-allowed)
// is untouched.
//
// THE RULE, per external address and UTC day:
//   - a "sender" is a workload (private address) whose bytes to that address, summed over all its flow
//     groups that day, reach EXTERNAL_MEDIUM_BYTES (100 MiB);
//   - the address is a fleet destination when it has at least FLEET_MIN_HOSTS senders AND they are at
//     least FLEET_MIN_SHARE of the workloads with any public-peer flow that day (so five hosts out of two
//     hundred are not a fleet, and two or three hosts never are);
//   - a sender stands out when it sent FLEET_STANDOUT_FACTOR times the median of the OTHER senders, and at
//     least 1 GiB: its flows keep the ordinary grade (High), the reason says by how much it stood out.
//
// SCOPE. One upload: the tally counts every observed pair the import reads, including pairs the case
// already holds (a partial re-import still sees the whole fleet), up to FLEET_TALLY_MAX host entries
// (past it new entries are not counted, so a fleet can only look smaller — the conservative side). A fleet
// split over separate uploads (one export per VM) is not joined.
//
// The summary row is DERIVED: event type "flow-fleet-summary" (never "flow", so the cross-upload threat
// join and the flow promotion skip it), no byte counter (the per-host rows carry the bytes, so a volume
// rollup never counts them twice), and its source is this importer's (never an audit log, so synthesis
// never seats it as a cloud operation). Pure, deterministic, NO AI call.

import { createHash } from "node:crypto";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { boundedAggKey, boundedTextTo, stripNoteBrackets } from "./aggKey.js";
import type { SiemEvent } from "./siemImport.js";
import { isPrivateAddress, vmName, type FlowPair, type FlowRowFields } from "./azureTrafficRows.js";
import {
  EXTERNAL_HIGH_BYTES,
  EXTERNAL_MEDIUM_BYTES,
  formatBytes,
  type FleetContext,
} from "./azureTrafficGrade.js";
import { AZURE_TRAFFIC_IMPORTER } from "./azureThreatMerge.js";

export const FLEET_MIN_HOSTS = 4;
export const FLEET_MIN_SHARE = 0.5;
export const FLEET_STANDOUT_FACTOR = 10;
export const FLEET_TALLY_MAX = 200_000;
export const FLEET_SUMMARY_TYPE = "flow-fleet-summary";

interface Fleet {
  peer: string;
  day: string;
  senders: Map<string, number>;
  egressHosts: number;
}

const dayOf = (iso: string): string => iso.slice(0, 10);
const isExternal = (f: FlowRowFields): boolean => !/^azurepublic$/i.test(f.flowType);

interface Side {
  /** The workload: its subscription and VM (its address when Azure named no VM), so two VNets' 10.0.0.4 differ. */
  host: string;
  address: string;
  peer: string;
  leaving: number;
  vm: string;
}

/** The workload (private) side and the public peer of a pair, or null when it is not one of each. */
function sideOf(f: FlowRowFields, pair: FlowPair): Side | null {
  const srcPrivate = isPrivateAddress(pair.src);
  const dstPrivate = isPrivateAddress(pair.dst);
  if (srcPrivate === dstPrivate) return null;
  const out = srcPrivate;
  const address = out ? pair.src : pair.dst;
  const vm = (out ? f.srcVm : f.destVm).trim();
  const sub = (out ? f.srcSubscription : f.destSubscription).trim();
  return {
    host: `${sub}|${vm || address}`.toLowerCase(),
    address,
    peer: out ? pair.dst : pair.src,
    leaving: (out ? pair.bytesSrcToDest : pair.bytesDestToSrc) ?? 0,
    vm,
  };
}

function median(xs: number[]): number {
  if (!xs.length) return 0;
  const s = [...xs].sort((a, b) => a - b);
  const mid = s.length >> 1;
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

/**
 * Bytes per (external address, day, host, capture point), and the hosts with any public-peer flow per
 * day. A host's bytes to an address are the LARGEST of its capture points' sums, so one flow seen at a NIC
 * and again at its VNet's flow log is never counted twice.
 */
export class FleetTally {
  private readonly bytes = new Map<string, Map<string, Map<string, number>>>(); // peer|day -> host -> capture -> bytes
  private readonly egress = new Map<string, Set<string>>(); // day -> hosts
  private readonly names = new Map<string, string>(); // host -> what the summary prints
  private entries = 0;
  private fleets: Map<string, Fleet> | null = null;

  /** `excluded`: a peer with a threat verdict is never a fleet (read once, when the upload is finished). */
  constructor(private readonly excluded: (peer: string) => boolean) {}

  /** One observed pair (duplicates included: they are context, never counted twice in a row's bytes). */
  note(f: FlowRowFields, pair: FlowPair): void {
    const side = sideOf(f, pair);
    if (!side) return;
    const day = dayOf(f.intervalStart);
    const hosts = this.egress.get(day) ?? new Set<string>();
    if (!hosts.has(side.host)) {
      if (!this.room()) return;
      this.entries++;
      hosts.add(side.host);
      this.egress.set(day, hosts);
    }
    if (!this.names.has(side.host)) {
      const vm = vmName(side.vm);
      this.names.set(side.host, vm ? `${side.address} (VM ${stripNoteBrackets(vm)})` : side.address);
    }
    if (!isExternal(f) || side.leaving <= 0) return;
    const key = `${side.peer}|${day}`;
    const perHost = this.bytes.get(key) ?? new Map<string, Map<string, number>>();
    const perCapture = perHost.get(side.host) ?? new Map<string, number>();
    const capture = `${f.target}|${f.mac}`.toLowerCase();
    if (!perCapture.has(capture)) {
      if (!this.room()) return;
      this.entries++;
    }
    perCapture.set(capture, (perCapture.get(capture) ?? 0) + side.leaving);
    perHost.set(side.host, perCapture);
    this.bytes.set(key, perHost);
  }

  private room(): boolean {
    return this.entries < FLEET_TALLY_MAX;
  }

  private build(): Map<string, Fleet> {
    const out = new Map<string, Fleet>();
    for (const [key, perHost] of this.bytes) {
      const sep = key.lastIndexOf("|");
      const peer = key.slice(0, sep);
      if (this.excluded(peer)) continue;
      const day = key.slice(sep + 1);
      const senders = new Map<string, number>();
      for (const [host, perCapture] of perHost) {
        const b = Math.max(...perCapture.values());
        if (b >= EXTERNAL_MEDIUM_BYTES) senders.set(host, b);
      }
      const egressHosts = this.egress.get(day)?.size ?? 0;
      if (senders.size >= FLEET_MIN_HOSTS && senders.size >= FLEET_MIN_SHARE * egressHosts)
        out.set(key, { peer, day, senders, egressHosts });
    }
    return out;
  }

  private all(): Map<string, Fleet> {
    return (this.fleets ??= this.build());
  }

  /** The fleet context of an external flow group with this host and peer, or undefined when none. */
  contextOf(f: FlowRowFields, pair: FlowPair): FleetContext | undefined {
    const side = sideOf(f, pair);
    if (!side || !isExternal(f)) return undefined;
    const fleet = this.all().get(`${side.peer}|${dayOf(f.intervalStart)}`);
    const hostBytes = fleet?.senders.get(side.host);
    if (!fleet || hostBytes === undefined) return undefined;
    const othersMedian = median([...fleet.senders].filter(([h]) => h !== side.host).map(([, b]) => b));
    return {
      senders: fleet.senders.size,
      egressHosts: fleet.egressHosts,
      hostBytes,
      othersMedian,
      standout: hostBytes >= EXTERNAL_HIGH_BYTES && hostBytes >= FLEET_STANDOUT_FACTOR * othersMedian,
    };
  }

  /** One summary row per fleet destination among `groups` (the rows this upload adds). */
  summaries(groups: readonly { event: SiemEvent; fields: FlowRowFields; pair: FlowPair }[]): SiemEvent[] {
    const seen = new Map<string, { first: string; last: string; ports: Set<number> }>();
    for (const { event, fields, pair } of groups) {
      const side = sideOf(fields, pair);
      if (!side || !this.contextOf(fields, pair)) continue;
      const key = `${side.peer}|${dayOf(fields.intervalStart)}`;
      const span = seen.get(key) ?? { first: event.timestamp, last: event.timestamp, ports: new Set() };
      const end = event.endTimestamp ?? event.timestamp;
      if (event.timestamp < span.first) span.first = event.timestamp;
      if (end > span.last) span.last = end;
      if (fields.port) span.ports.add(fields.port);
      seen.set(key, span);
    }
    return [...seen].map(([key, span]) => this.summaryRow(this.all().get(key) as Fleet, span));
  }

  private summaryRow(fleet: Fleet, span: { first: string; last: string; ports: Set<number> }): SiemEvent {
    const total = [...fleet.senders.values()].reduce((a, b) => a + b, 0);
    const top = [...fleet.senders].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    const named = (h: string): string => this.names.get(h) ?? h;
    const largest = top
      .slice(0, 3)
      .map(([h, b]) => `${named(h)} ${formatBytes(b)}`)
      .join(", ");
    const ports = [...span.ports].sort((a, b) => a - b);
    const port = ports.length === 1 ? ` port ${ports[0]}` : "";
    const range = span.last !== span.first ? `${span.first} to ${span.last}` : span.first;
    const text =
      `Azure traffic analytics fleet egress: ${fleet.senders.size} hosts sent ${formatBytes(total)} in total ` +
      `to external address ${fleet.peer}${port} on ${fleet.day} (${range}); ${fleet.senders.size} of ` +
      `${fleet.egressHosts} hosts with internet traffic that day sent 100 MiB or more to it. Largest: ` +
      `${largest}. Graded: a fleet pattern (log shipping, backup, evidence collection), so each host's flow ` +
      `is graded Low; a host sending ${FLEET_STANDOUT_FACTOR}x the other hosts' median stays High`;
    return {
      // Stable per address and day: a later upload of the same fleet replaces this row, never adds one.
      id: fleetSummaryId(fleet.peer, fleet.day),
      timestamp: span.first,
      ...(span.last !== span.first ? { endTimestamp: span.last } : {}),
      description: boundedTextTo(text, 600),
      severity: "Medium",
      mitreTechniques: [],
      aggKey: boundedAggKey(`azure-ta-fleet|${fleet.peer}|${fleet.day}`),
      sources: ["Azure traffic analytics"],
      dstIp: fleet.peer,
      canonical: createCanonicalEvent({
        event: { category: "network", type: FLEET_SUMMARY_TYPE },
        network: { destination: { address: fleet.peer } },
        cloud: { provider: "azure" },
        time: { observed: span.first, normalized: span.first },
        evidence: {
          rawRecords: [{ source: AZURE_TRAFFIC_IMPORTER, locator: `fleet:${fleet.peer}|${fleet.day}` }],
        },
        producer: {
          importer: AZURE_TRAFFIC_IMPORTER,
          parserVersion: "1",
          mappingVersion: "azure-traffic-analytics-v1",
          ruleVersions: ["azure-traffic-analytics-v1"],
        },
      }),
    };
  }
}

/** The summary row's id: the importer's delta keeps it, and the merge upserts by id. */
export function fleetSummaryId(peer: string, day: string): string {
  const h = createHash("sha256").update(`${peer}|${day}`.toLowerCase()).digest("hex").slice(0, 16);
  return `azta-fleet-${h}`;
}
