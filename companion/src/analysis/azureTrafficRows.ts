// Row shapes of the Azure Network Watcher traffic analytics tables as Log Analytics exports them
// (#3693): NTANetAnalytics (processed NSG / VNet flow logs), NTAIpDetails (per-IP reference and threat
// intelligence) and NTATopologyDetails (resource topology). One JSON object per line, `Type` = the
// table name. Schema: learn.microsoft.com/azure/network-watcher/traffic-analytics-schema, checked
// against a real export.
//
// THE PUBLIC SIDE OF A FLOW. `SrcIp` / `DestIp` hold one address each for IntraVNet / Unknown /
// MaliciousFlow rows. For AzurePublic / ExternalPublic rows the public side is EMPTY there and is
// listed in `SrcPublicIps` / `DestPublicIps` instead: space-separated entries of seven `|` fields,
//
//   ip | flowsStarted | flowsEnded | packetsSrcToDest | packetsDestToSrc | bytesSrcToDest | bytesDestToSrc
//
// (on the real export the entries' byte fields add up to the row's BytesSrcToDest / BytesDestToSrc on
// every row). Each entry is one (src, dst) pair with its own counters. A row with lists on BOTH
// sides is never expanded: a Cartesian product would invent pairs the platform never observed.
//
// Which side is the workload is decided by classifying the ADDRESS (private vs public), never by which
// field happened to be populated: a MaliciousFlow row puts the public peer straight into `SrcIp`.
//
// Pure, deterministic, NO AI call.

import { recordedMillis } from "./siemTime.js";
import { cleanIp, getCI, str } from "./siemImport.js";
import { isInternalIpv4 } from "./internalIp.js";

type Row = Record<string, unknown>;

export type TrafficTable = "net" | "ip" | "topology";

const TABLE_BY_TYPE: Record<string, TrafficTable> = {
  ntanetanalytics: "net",
  ntaipdetails: "ip",
  ntatopologydetails: "topology",
};

const has = (rec: Row, key: string): boolean => getCI(rec, key) !== undefined;
const text = (rec: Row, key: string): string => str(getCI(rec, key)).trim();

/** The traffic analytics table a row belongs to: its `Type`, else its field signature; null when none. */
export function trafficTable(rec: Row): TrafficTable | null {
  const byType = TABLE_BY_TYPE[text(rec, "Type").toLowerCase()];
  if (byType) return byType;
  if (has(rec, "FlowIntervalStartTime") && has(rec, "FlowStatus") && has(rec, "FaSchemaVersion")) {
    const flowFields = ["SrcIp", "DestIp", "SrcPublicIps", "DestPublicIps"];
    if (flowFields.some((k) => has(rec, k))) return "net";
  }
  if (has(rec, "Ip") && has(rec, "ThreatType") && has(rec, "FlowIntervalStartTime")) return "ip";
  if (has(rec, "TopologyVersion") && has(rec, "AzureResourceType")) return "topology";
  return null;
}

/** A private (workload-side) address: RFC 1918 and the other internal IPv4 ranges, or IPv6 ULA fc00::/7. */
export function isPrivateAddress(ip: string): boolean {
  return isInternalIpv4(ip) || /^f[cd][0-9a-f]{0,2}:/i.test(ip);
}

const isUnroutable = (raw: string): boolean => /^(fe80:|::1?$|127\.|0\.0\.0\.0$)/i.test(raw.trim());
const isMulticast = (ip: string): boolean => /^ff[0-9a-f]{2}:/i.test(ip) || /^2(2[4-9]|3\d)\./.test(ip);

/** A byte / packet counter: a safe non-negative integer, undefined when absent, null when malformed. */
export function counter(raw: unknown): number | undefined | null {
  if (raw === undefined || raw === null || raw === "") return undefined;
  const n = typeof raw === "number" ? raw : /^\d+$/.test(String(raw).trim()) ? Number(raw) : NaN;
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

/** One observed (src, dst) pair of a flow row, with its own counters. */
export interface FlowPair {
  src: string;
  dst: string;
  bytesSrcToDest?: number;
  bytesDestToSrc?: number;
}

interface PublicEntry {
  ip: string;
  bytesSrcToDest?: number;
  bytesDestToSrc?: number;
}

/** A `*PublicIps` list; null when any entry is malformed (the row is then counted, never guessed at). */
export function parsePublicIps(raw: string): PublicEntry[] | null {
  const out: PublicEntry[] = [];
  for (const entry of raw.split(/\s+/).filter(Boolean)) {
    const f = entry.split("|");
    const ip = cleanIp(f[0] ?? "");
    if (f.length !== 7 || !ip) return null;
    const counters = f.slice(1).map((v) => counter(v));
    if (counters.some((c) => c === null)) return null;
    out.push({
      ip,
      ...(counters[4] !== undefined ? { bytesSrcToDest: counters[4] as number } : {}),
      ...(counters[5] !== undefined ? { bytesDestToSrc: counters[5] as number } : {}),
    });
  }
  return out;
}

/** The (src, dst) pairs a flow row observed; null when the row is malformed or ambiguous. */
export function flowPairs(rec: Row): FlowPair[] | null {
  const srcRaw = text(rec, "SrcIp");
  const dstRaw = text(rec, "DestIp");
  const src = cleanIp(srcRaw);
  const dst = cleanIp(dstRaw);
  // Link-local / loopback / multicast-only chatter (LLMNR, mDNS) names no indicator: no pairs, not malformed.
  if (
    (srcRaw && !src && isUnroutable(srcRaw)) ||
    (dstRaw && !dst && isUnroutable(dstRaw)) ||
    isMulticast(dst)
  )
    return [];
  const srcList = text(rec, "SrcPublicIps");
  const dstList = text(rec, "DestPublicIps");
  if (srcList && dstList) return null;
  if (src && dst) {
    const up = counter(getCI(rec, "BytesSrcToDest"));
    const down = counter(getCI(rec, "BytesDestToSrc"));
    if (up === null || down === null) return null;
    return [
      {
        src,
        dst,
        ...(up !== undefined ? { bytesSrcToDest: up } : {}),
        ...(down !== undefined ? { bytesDestToSrc: down } : {}),
      },
    ];
  }
  const fixed = src || dst;
  const list = src ? dstList : srcList;
  if (!fixed || !list) return null;
  const entries = parsePublicIps(list);
  if (!entries?.length) return null;
  return entries.map((e) => ({
    src: src ? fixed : e.ip,
    dst: src ? e.ip : fixed,
    ...(e.bytesSrcToDest !== undefined ? { bytesSrcToDest: e.bytesSrcToDest } : {}),
    ...(e.bytesDestToSrc !== undefined ? { bytesDestToSrc: e.bytesDestToSrc } : {}),
  }));
}

/** A row's ISO time field, or "" when absent or unparseable. */
export function isoField(rec: Row, key: string): string {
  const raw = text(rec, key);
  const ms = raw ? recordedMillis(raw) : NaN;
  return Number.isFinite(ms) ? new Date(ms).toISOString() : "";
}

/** The fields of a flow row the importer reads, trimmed (VM / NIC names are `<resource group>/<name>`). */
export interface FlowRowFields {
  intervalStart: string;
  start: string;
  end: string;
  flowType: string;
  status: string;
  direction: string;
  protocol: string;
  port: number | undefined;
  rule: string;
  mac: string;
  target: string;
  srcVm: string;
  destVm: string;
  srcSubscription: string;
  destSubscription: string;
}

export function flowRowFields(rec: Row): FlowRowFields | null {
  const intervalStart = isoField(rec, "FlowIntervalStartTime");
  if (!intervalStart) return null;
  const portRaw = counter(getCI(rec, "DestPort"));
  if (portRaw === null || (portRaw !== undefined && portRaw > 65535)) return null;
  return {
    intervalStart,
    start: isoField(rec, "FlowStartTime") || intervalStart,
    end: isoField(rec, "FlowEndTime") || isoField(rec, "FlowIntervalEndTime") || intervalStart,
    flowType: text(rec, "FlowType"),
    status: text(rec, "FlowStatus"),
    direction: text(rec, "FlowDirection"),
    protocol: text(rec, "L4Protocol").toLowerCase(),
    port: portRaw !== undefined && portRaw > 0 ? portRaw : undefined,
    rule: text(rec, "AclRule") || text(rec, "NsgRule"),
    mac: text(rec, "MacAddress"),
    target: text(rec, "TargetResourceId"),
    srcVm: text(rec, "SrcVm"),
    destVm: text(rec, "DestVm"),
    srcSubscription: text(rec, "SrcSubscription"),
    destSubscription: text(rec, "DestSubscription"),
  };
}

/** One NTAIpDetails row's threat verdict; null when the row carries none (reference data). */
export interface IpThreat {
  ip: string;
  threatType: string;
  description: string;
  domain: string;
  url: string;
  flowType: string;
  location: string;
  owner: string;
  intervalStart: string;
}

export function ipThreat(rec: Row): IpThreat | null {
  const threatType = text(rec, "ThreatType");
  const ip = cleanIp(text(rec, "Ip"));
  if (!threatType || !ip) return null;
  return {
    ip,
    threatType,
    description: text(rec, "ThreatDescription"),
    domain: text(rec, "DnsDomain"),
    url: text(rec, "Url"),
    flowType: text(rec, "FlowType"),
    location: text(rec, "Location"),
    owner: text(rec, "PublicIpDetails"),
    intervalStart: isoField(rec, "FlowIntervalStartTime"),
  };
}

/** The short VM name of `<resource group>/<vm>` (the asset the flow belongs to). */
export function vmName(full: string): string {
  const parts = full.split("/").filter(Boolean);
  return parts[parts.length - 1] ?? "";
}
