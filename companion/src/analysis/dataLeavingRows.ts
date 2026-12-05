// Reading byte counters off stored events, and deciding which side of a flow is "ours" (#3235).
// Pure: no store, no AI. The loader (dataLeavingLoad.ts) feeds it rows from both timelines.

import { isIP } from "node:net";
import type { ForensicEvent } from "./stateTypes.js";
import type { ByteRow, LegacyByteRow } from "./dataLeavingTypes.js";
import type { TransferVolume } from "./transferVolume.js";
import { isInternalIpv4 } from "./internalIp.js";
import { isInternalIpv6 } from "./anonymize.js";
import { logLedgerGroup } from "./logLedgerGroup.js";

/** How much of an event's text the evidence list carries. */
export const EVIDENCE_TEXT_MAX = 240;

// Rows from byte-bearing importers written before the counters existed (#3235): their bytes are in
// the text only, and Zeek's are rounded there, so they are COUNTED as "imported before byte counting"
// rather than re-read from prose. Anchored on each importer's own description prefix.
const LEGACY_BYTE_ROW_RE =
  /^(?:Flow: \S+ → \S+.*\bsent\b|AWS VPC flow: .*byte\(s\)|Azure VNet flow: .*byte\(s\) sent|GCP VPC flow \(reported by .*payload byte|VMConnection: .*\bsent \d+ B\b|SRUM network: .*\bsent \S+ \/ recv)/;

/** The counters an event carries — its own, or nfdump's exporter-flow block (#932 item 10). */
export function transferOf(e: ForensicEvent): TransferVolume | undefined {
  if (e.transfer) return e.transfer;
  const flow = e.canonical?.exporterFlow;
  if (!flow) return undefined;
  return { kind: "flow", sent: flow.inBytes, ...(flow.sampled ? { estimate: true as const } : {}) };
}

/** One event as the rollup reads it: a counted row, a legacy row, or nothing. */
export function projectByteRow(e: ForensicEvent, inForensic: boolean): ByteRow | LegacyByteRow | undefined {
  const source = (e.sources ?? [])[0] ?? "unknown source";
  const transfer = transferOf(e);
  if (!transfer) {
    return LEGACY_BYTE_ROW_RE.test(e.description ?? "")
      ? { id: e.id, timestamp: e.timestamp ?? "", ...(e.asset ? { asset: e.asset } : {}), source }
      : undefined;
  }
  const net = e.canonical?.network;
  const srcIp = e.srcIp ?? e.canonical?.exporterFlow?.srcAddr;
  const dstIp = e.dstIp ?? e.canonical?.exporterFlow?.dstAddr;
  return {
    id: e.id,
    timestamp: e.timestamp ?? "",
    ...(e.asset ? { asset: e.asset } : {}),
    ...(e.processName ? { processName: e.processName } : {}),
    ...(srcIp ? { srcIp } : {}),
    ...(dstIp ? { dstIp } : {}),
    ...(e.port !== undefined ? { port: e.port } : {}),
    ...(net?.source?.port !== undefined ? { srcPort: net.source.port } : {}),
    ...(net?.protocol ? { protocol: net.protocol } : {}),
    source,
    severity: e.severity,
    description: (e.description ?? "").slice(0, EVIDENCE_TEXT_MAX),
    inForensic,
    transfer,
    ...recordGroupOf(e),
  };
}

// Two rows that read the same but carry different log-ledger groups came from different records (the
// ledger told them apart, #3294), so the content dedup must not fold one into the other.
function recordGroupOf(e: ForensicEvent): { recordGroup?: string } {
  const group = logLedgerGroup(e.sourceRecords?.group);
  return group ? { recordGroup: group } : {};
}

export function isByteRow(r: ByteRow | LegacyByteRow): r is ByteRow {
  return "transfer" in r;
}

/** Internal (non-routable) address, either family. */
export function isInternalAddress(ip: string): boolean {
  const v = ip.trim();
  return isInternalIpv4(v) || (isIP(v) === 6 && isInternalIpv6(v));
}

function isAddress(ip: string | undefined): ip is string {
  return !!ip && isIP(ip.trim()) !== 0;
}

/** Broadcast, multicast and unspecified addresses: no host outside the network receives these. */
export function isLocalOnlyAddress(ip: string): boolean {
  const v = ip.trim().toLowerCase();
  if (isIP(v) === 6) return /^ff[0-9a-f]{2}:/.test(v) || v === "::";
  const first = Number(v.split(".")[0]);
  return v === "255.255.255.255" || v.startsWith("0.") || (first >= 224 && first <= 239);
}

/** Which side of a flow is ours and how many bytes went to the other side. */
export type FlowReading =
  | { kind: "out"; inside: string; remote: string; bytes: number | undefined }
  | { kind: "internal"; inside: string }
  | { kind: "unattributable" };

/**
 * Data LEAVING is what an internal address sent to an external one. A connection the outside opened
 * still leaks data on its reply: source external and destination internal reads the reply counter.
 * Two internal ends never count; two external ends (or a malformed address) cannot be attributed.
 * `bytes` is undefined when the record did not carry that direction's counter.
 */
export function readFlow(r: ByteRow): FlowReading {
  const { srcIp, dstIp } = r;
  if (!isAddress(srcIp) || !isAddress(dstIp)) return { kind: "unattributable" };
  const srcIn = isInternalAddress(srcIp) || isLocalOnlyAddress(srcIp);
  const dstIn = isInternalAddress(dstIp) || isLocalOnlyAddress(dstIp);
  if (srcIn && dstIn) return { kind: "internal", inside: srcIp };
  if (srcIn) return { kind: "out", inside: srcIp, remote: dstIp, bytes: r.transfer.sent };
  if (dstIn) return { kind: "out", inside: dstIp, remote: srcIp, bytes: r.transfer.received };
  return { kind: "unattributable" };
}

/**
 * A content key, so the same record imported twice under two ids counts once. Every field that
 * tells two genuine records apart is in it: tool, endpoints, port, time and both counters.
 */
export function rowFingerprint(r: ByteRow): string {
  const t = r.transfer;
  return [
    r.source,
    r.asset ?? "",
    r.processName ?? "",
    r.srcIp ?? "",
    r.dstIp ?? "",
    r.port ?? "",
    r.srcPort ?? "",
    r.protocol ?? "",
    r.timestamp,
    r.description,
    t.kind,
    t.sent ?? "",
    t.received ?? "",
    t.intervals?.length ?? "",
    r.recordGroup ?? "",
  ].join("|");
}
