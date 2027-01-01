// Zeek conn flow aggregation, lifted out of networkImport.ts (#3294) when the record ledger gate was
// added: each conn record is folded into its (src → dst:port/proto) flow, and a record the case already
// holds from an earlier import adds nothing to the flow's count, times or bytes.

import { boundedAggKey } from "./aggKey.js";
import { getCI, str } from "./siemFieldPick.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { addCounter, byteCounter, flowTransfer } from "./transferVolume.js";
import type { MappedEvent } from "./siemImport.js";
import type { CloudRecordIdentity } from "./cloudRecordIdentity.js";
import type { RecordVerdict } from "./cloudRecordStore.js";

type Row = Record<string, unknown>;

/** One conn record's ledger verdict (#3294), by record index. */
export interface ConnVerdict {
  identity: CloudRecordIdentity;
  verdict: RecordVerdict;
}

// ───────────────────────── Zeek conn: flow aggregation ─────────────────────────
// A conn record is one TCP/UDP flow, and a busy sensor emits them by the hundred thousand — far too
// many to carry one event each, which is why they used to be dropped outright. Dropping them also
// threw away the one thing only flow telemetry knows: HOW MUCH data moved. On the
// northpeak-insider-codetheft benchmark the bulk repo clone and the NFS design-doc grab left no
// trace anywhere else — they are visible only as 1.5 GB pulled from the git server and a single
// 412 MB NFS read. Folding conn by (src → dst:port/proto) collapses 75,951 rows to ~7,000 and keeps
// exactly that: peers, connection count, byte totals.

export interface FlowAgg {
  src: string;
  dst: string;
  port: string;
  proto: string;
  service: string;
  count: number;
  origBytes?: number; // undefined until a row carries a counter: Zeek's "-" is unknown, not 0 (#3235)
  respBytes?: number;
  firstTs: string;
  lastTs: string;
  uids: Set<string>;
  refs: string[]; // the kept records' ledger keys (#3294), with their payload hashes
  hashes: string[];
  conflict?: true; // a kept record shares its uid and ts with a different earlier one
  hashIdentified?: true;
}

const KB = 1024,
  MB = KB * 1024,
  GB = MB * 1024;
function humanBytes(n: number): string {
  if (n >= GB) return `${(n / GB).toFixed(1)} GB`;
  if (n >= MB) return `${(n / MB).toFixed(1)} MB`;
  if (n >= KB) return `${(n / KB).toFixed(1)} KB`;
  return `${n} B`;
}

function flowKey(row: Row): string {
  return [
    str(getCI(row, "id.orig_h")),
    str(getCI(row, "id.resp_h")),
    str(getCI(row, "id.resp_p")),
    str(getCI(row, "proto")),
  ].join("|");
}

// The in-file "same record read twice" key: the same fields as the ledger's payload (#3294), so an
// in-file and a cross-import duplicate agree, and a same-uid row with different counters is kept.
function inFileKey(row: Row, ts: string): string {
  const uid = str(getCI(row, "uid"));
  if (!uid) return "";
  const fields = ["orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "duration"];
  return [uid, ts, ...fields.map((f) => str(getCI(row, f)))].join("|");
}

function noteRecord(f: FlowAgg, gate: ConnVerdict | undefined): void {
  if (!gate) return;
  f.refs.push(gate.identity.key);
  f.hashes.push(gate.identity.payloadHash);
  if (gate.verdict === "conflict") f.conflict = true;
  if (gate.identity.hashIdentified) f.hashIdentified = true;
}

/**
 * Fold one conn record (time `ts`, already normalized) into the running per-flow tally. Returns false
 * when the record adds nothing: a ledger duplicate, or the same record read twice in this file.
 */
export function tallyFlow(row: Row, ts: string, sink: Map<string, FlowAgg>, gate?: ConnVerdict): boolean {
  if (gate?.verdict === "duplicate") return false; // already in the case (#3294)
  const key = flowKey(row);
  const existing = sink.get(key);
  const orig = byteCounter(getCI(row, "orig_bytes"));
  const resp = byteCounter(getCI(row, "resp_bytes"));
  // The same conn record read twice (a concatenated or re-exported log) adds nothing (#3235).
  const uid = inFileKey(row, ts);
  if (existing && uid && existing.uids.has(uid)) return false;
  if (existing) {
    if (uid) existing.uids.add(uid);
    existing.count += 1;
    existing.origBytes = addCounter(existing.origBytes, orig);
    existing.respBytes = addCounter(existing.respBytes, resp);
    if (ts && ts < existing.firstTs) existing.firstTs = ts;
    if (ts && ts > existing.lastTs) existing.lastTs = ts;
    if (!existing.service) existing.service = str(getCI(row, "service"));
    noteRecord(existing, gate);
    return true;
  }
  const created: FlowAgg = {
    src: str(getCI(row, "id.orig_h")),
    dst: str(getCI(row, "id.resp_h")),
    port: str(getCI(row, "id.resp_p")),
    proto: str(getCI(row, "proto")),
    service: str(getCI(row, "service")),
    count: 1,
    origBytes: orig,
    respBytes: resp,
    firstTs: ts,
    lastTs: ts,
    uids: new Set(uid ? [uid] : []),
    refs: [],
    hashes: [],
  };
  noteRecord(created, gate);
  sink.set(key, created);
  return true;
}

/**
 * `envelope: false` builds the row without its canonical envelope — a pre-grade probe (#3770): the
 * rules read the row's fields, and no aggregator annotator reads a flow's envelope.
 */
export function mapFlow(f: FlowAgg, host: string, envelope = true): MappedEvent {
  const peer = `${f.src} → ${f.dst}${f.port ? `:${f.port}` : ""}`;
  const proto = [f.proto, f.service].filter(Boolean).join("/");
  let description =
    `Flow: ${peer}${proto ? ` (${proto})` : ""}` +
    ` — ${f.count} connection${f.count === 1 ? "" : "s"},` +
    ` ${humanBytes(f.origBytes ?? 0)} sent, ${humanBytes(f.respBytes ?? 0)} received`;
  if (host) description += ` @ ${host}`;
  const destinationPort = Number(f.port);
  const canonical = !envelope
    ? undefined
    : createCanonicalEvent({
        event: { category: "network", type: "flow", action: "connect" },
        ...(f.src ? { actor: { kind: "network", address: f.src } } : {}),
        ...(f.dst
          ? {
              target: {
                kind: "network",
                address: f.dst,
                ...(Number.isInteger(destinationPort) && destinationPort > 0
                  ? { port: destinationPort }
                  : {}),
              },
            }
          : {}),
        network: {
          ...(f.src ? { source: { address: f.src, provenance: "edge-observed" } } : {}),
          ...(f.dst
            ? {
                destination: {
                  address: f.dst,
                  ...(Number.isInteger(destinationPort) && destinationPort > 0
                    ? { port: destinationPort }
                    : {}),
                },
              }
            : {}),
          ...(f.proto ? { protocol: f.proto } : {}),
        },
        time: { observed: f.firstTs, normalized: f.firstTs },
        evidence: {
          rawRecords: [{ source: "zeek-conn", locator: `flow:${f.src}|${f.dst}|${f.port}|${f.proto}` }],
        },
        producer: { importer: "network", parserVersion: "1", mappingVersion: "zeek-flow-v1" },
        rawFieldMap: {
          "time.observed": ["ts"],
          ...(f.src ? { "actor.address": ["id.orig_h"], "network.source.address": ["id.orig_h"] } : {}),
          ...(f.dst ? { "target.address": ["id.resp_h"], "network.destination.address": ["id.resp_h"] } : {}),
          ...(Number.isInteger(destinationPort) && destinationPort > 0
            ? {
                "target.port": ["id.resp_p"],
                "network.destination.port": ["id.resp_p"],
              }
            : {}),
          ...(f.proto ? { "network.protocol": ["proto"] } : {}),
        },
      });
  return {
    timestamp: f.firstTs,
    description: description.slice(0, 600),
    // Pure telemetry: Info keeps it out of the AI prompt (the forensic gate demotes it to the
    // analyst-only super-timeline) while making it searchable and promotable. No MITRE claim —
    // a flow on its own asserts nothing about technique.
    severity: "Info",
    mitre: [],
    ...(canonical ? { canonical } : {}),
    // Already unique per flow: the aggregator passes these through; the description, not `count`, carries the tally.
    aggKey: boundedAggKey(`zeek|conn|${f.src}|${f.dst}|${f.port}|${f.proto}`),
    sources: ["Zeek"],
    ...(host ? { asset: host } : {}),
    ...(f.src ? { srcIp: f.src } : {}),
    ...(f.dst ? { dstIp: f.dst } : {}),
    ...(Number.isFinite(Number(f.port)) && f.port ? { port: Number(f.port) } : {}),
    ...flowTransfer(f.origBytes, f.respBytes, f.lastTs !== f.firstTs ? { last: f.lastTs } : {}),
    ...(f.refs.length ? { recordRefs: f.refs, recordHashes: f.hashes } : {}),
    ...(f.conflict ? { recordConflict: true } : {}),
    ...(f.hashIdentified ? { recordHashIdentified: true } : {}),
  };
}
