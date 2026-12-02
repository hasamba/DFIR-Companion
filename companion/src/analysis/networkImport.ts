// Deterministic importer for network-monitor logs — Suricata `eve.json` and Zeek (Bro)
// JSON logs, the network side of Security Onion / Corelight. The sixth deterministic ingest
// path; no AI call.
//
// Per the Companion's post-detection principle, the DETECTIONS — Suricata `event_type:"alert"`
// (an IDS signature hit: signature/category/severity + ATT&CK metadata) and Zeek `_path:"notice"`
// (Zeek's notice framework) — are the graded rows. The surrounding TELEMETRY is high-volume and
// is folded into bounded Info rows that land in the analyst-only super-timeline: `conn` per flow
// (below), `ssl`/`x509`/`tls` per relationship (tlsSession.ts) with the certificate / name / client /
// JA3 relationship rows one upload establishes (tlsGraph*.ts, #997), and `http`/`files`/`fileinfo` per
// request and per transfer with the hops one upload establishes (webChainRows.ts, #993), and
// `dns` per exchange with what the same upload's `conn` / `flow` records establish about the
// client contacting a returned address (dnsWireRows.ts, #996), and `smb` per operation, joined by
// file identity (fuid) — never by share context alone — and to a matching `fileinfo` transfer
// where one exists (smbChainRows.ts, #1085, importer half of #933 item 4). The rest contribute
// OBSERVED IOCs only (domains, URLs, file hashes, the alert/notice IPs).
//
// Inputs: NDJSON (the native `eve.json` / Zeek JSON form), a JSON array, or an Elastic-style
// wrapper. Rows are routed per-record: Suricata (has `event_type`) vs Zeek (has `_path`).
// Events are tagged "Suricata" / "Zeek" for cross-source correlation.

import type { Severity } from "./stateTypes.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { interleave, noteNetworkStream } from "./networkImportDecisions.js";
import { readSuricataCertificates, readSuricataTls, readZeekSsl, readZeekX509 } from "./tlsSession.js";
import { addTls, emptyTlsObservations } from "./tlsGraphJoin.js";
import { tlsFamilies } from "./tlsGraphRows.js";
import { createCanonicalEvent, stampSourceArtifactHash } from "./canonicalEvent.js";
import {
  readSuricataFileinfo,
  readSuricataHttp,
  readZeekFiles,
  readZeekHttp,
  sensorOf,
} from "./webChainRead.js";
import { addRequest, addTransfer, emptyWebObservations, joinWebChain } from "./webChainJoin.js";
import { mapWebRows, tallyWebChains } from "./webChainRows.js";
import { readSuricataSmb } from "./smbChainRead.js";
import { addSmb, emptySmbOperations, joinSmbChains } from "./smbChainJoin.js";
import { mapSmbRows, tallySmbChains } from "./smbChainRows.js";
import { addConn, addDns, addSuricataQuery, emptyDnsObservations, joinDnsLeads } from "./dnsConnJoin.js";
import {
  isSuricataDnsAnswer,
  pairSuricataQueries,
  readSuricataDns,
  readSuricataDnsQueryCandidate,
  readSuricataFlow,
  readZeekConn,
  readZeekDns,
  suricataQueryNames,
} from "./dnsWireRead.js";
import { mapDnsRows, tallyDnsChains } from "./dnsWireRows.js";
import { asciiName, isIndicatorName } from "./dnsRecord.js";
import { looksLikeZeekTsv, parseZeekTsv } from "./zeekTsv.js";
import { addCounter, byteCounter, flowTransfer } from "./transferVolume.js";
export { countLines } from "./zeekTsv.js";
import {
  extractRecords,
  aggregateEvents,
  cleanIp,
  addIoc,
  mergeRowIocs,
  firstStr,
  str,
  isObject,
  getCI,
  getPath,
  normalizeTime,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";

type Row = Record<string, unknown>;

export interface NetworkImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  // Zeek exported as per-stream JSON has no `_path`; the filename names the stream (conn.json,
  // dns.json, …). When provided, it's the authoritative stream for records that carry no `_path`.
  filename?: string;
  debug?: ImportDebugRecorder; // this attempt's debug recorder (#1736): decisions and counts only
}

const ZEEK_STREAMS = [
  "conn",
  "dns",
  "http",
  "ssl",
  "x509",
  "files",
  "notice",
  "weird",
  "dhcp",
  "smtp",
  "ftp",
  "ssh",
  "dce_rpc",
  "kerberos",
  "ntlm",
  "rdp",
  "snmp",
  "sip",
  "dnp3",
  "modbus",
  "radius",
  "syslog",
  "tunnel",
  "irc",
  "mysql",
  "pe",
  "socks",
  "ntp",
  "ocsp",
];

// Derive the Zeek stream from a (possibly seq-prefixed) filename: "0004_conn.json" → "conn".
export function zeekStreamFromName(name: string): string {
  const base = name
    .toLowerCase()
    .replace(/^.*[\\/]/, "")
    .replace(/\.(json|log|ndjson|jsonl|gz)$/g, "");
  const m = base.match(new RegExp(`(?:^|[._-])(${ZEEK_STREAMS.join("|")})(?:[._-]|$)`));
  return m ? m[1] : "";
}

// Every ssl.log field an export might keep, so a filtered record is still an ssl record.
const SSL_FIELDS = [
  "server_name",
  "cipher",
  "ssl_history",
  "version",
  "resumed",
  "established",
  "validation_status",
  "cert_chain_fuids",
  "cert_chain_fps",
  "client_cert_chain_fuids",
  "ja3",
  "ja3s",
  "sni_matches_cert",
  "subject",
  "issuer",
  "curve",
  "next_protocol",
  "last_alert",
  "client_subject",
  "client_issuer",
  "client_cert_chain_fps",
];

// Infer the Zeek stream from a record's own fields when there's no filename hint and no `_path`.
export function inferZeekStream(row: Row): string {
  if (getCI(row, "query") != null || getCI(row, "qtype_name") != null) return "dns";
  if (getCI(row, "uri") != null || getCI(row, "method") != null) return "http";
  if (SSL_FIELDS.some((k) => getCI(row, k) != null)) return "ssl";
  if (
    getCI(row, "san.dns") != null ||
    getCI(row, "fingerprint") != null ||
    isObject(getCI(row, "certificate")) ||
    isObject(getCI(row, "san")) ||
    Object.keys(row).some((k) => k.startsWith("certificate."))
  )
    return "x509";
  if (getCI(row, "fuid") != null || getCI(row, "mime_type") != null) return "files";
  if (getCI(row, "note") != null) return "notice";
  // conn only when the record carries a connection: a record with none of its fields is unknown,
  // never a fictitious zero-byte flow.
  if (getCI(row, "id.orig_h") != null || getCI(row, "conn_state") != null || getCI(row, "proto") != null)
    return "conn";
  return "";
}

export interface NetworkParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number; // records found
  kept: number; // events emitted (after aggregation + cap)
  dropped: number; // records not turned into events (telemetry / below floor / capped)
  groups: number; // distinct event groups before the cap
  alerts: number; // detection records (Suricata alert + Zeek notice) seen
  format: string; // "suricata" | "zeek" | "mixed" | "empty"
  hostname: string;
}

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const HEX_HASH = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;

// ───────────────────────────── small helpers ─────────────────────────────

// Suricata signature priority: 1 = most severe. (ET/Talos rulesets use 1–3 mostly.)
function suricataSeverity(sev: number | undefined): Severity {
  if (sev === 1) return "High";
  if (sev === 2) return "Medium";
  if (sev === 3) return "Low";
  if (sev != null && sev >= 4) return "Info";
  return "Medium";
}

// Suricata times carry an offset ("2017-12-01T00:00:00.123456+0000"); Zeek `ts` is epoch
// seconds (float). Normalize either to UTC ISO.
function netTime(v: unknown): string {
  if (typeof v === "number") {
    if (!Number.isFinite(v) || v <= 0) return "";
    const d = new Date(v > 1e12 ? v : v * 1000);
    return Number.isNaN(d.getTime()) ? "" : d.toISOString();
  }
  return normalizeTime(str(v));
}

function mitreFromText(...parts: string[]): string[] {
  const out = new Set<string>();
  for (const p of parts) for (const m of p.matchAll(/\bt\d{4}(?:\.\d{3})?\b/gi)) out.add(m[0].toUpperCase());
  return [...out];
}
function flatStr(v: unknown): string {
  if (v == null) return "";
  if (Array.isArray(v)) return v.map(flatStr).join(" ");
  if (isObject(v)) return Object.values(v).map(flatStr).join(" ");
  return String(v);
}

function addIp(sink: Map<string, SiemIoc>, v: unknown): void {
  const ip = cleanIp(str(v));
  if (ip) addIoc(sink, "ip", ip);
}
function addDomain(sink: Map<string, SiemIoc>, v: unknown): void {
  const d = str(v).trim().replace(/\.$/, "").toLowerCase();
  if (d && !IPV4.test(d) && DOMAIN.test(d)) addIoc(sink, "domain", d);
}
function addQueryName(sink: Map<string, SiemIoc>, name: string): void {
  if (isIndicatorName(name)) addIoc(sink, "domain", asciiName(name).toLowerCase());
}
function addUrl(sink: Map<string, SiemIoc>, v: unknown): void {
  const u = str(v).trim();
  if (/^https?:\/\//i.test(u)) addIoc(sink, "url", u.slice(0, 300));
}
function addHash(sink: Map<string, SiemIoc>, v: unknown): void {
  const h = str(v).trim().toLowerCase();
  if (HEX_HASH.test(h)) addIoc(sink, "hash", h);
}

// ───────────────────────────── Suricata ─────────────────────────────

// Extract IOCs from a Suricata record (any event_type): the flow IPs (alerts only — telemetry
// IPs are too voluminous), plus any app-layer domain/URL/hash carried in the record.
function suricataIocs(row: Row, etype: string, sink: Map<string, SiemIoc>): void {
  if (etype === "alert") {
    addIp(sink, getCI(row, "src_ip"));
    addIp(sink, getCI(row, "dest_ip"));
  }

  // The queried name, by the one indicator rule every DNS record uses (dnsRecord.ts); v3 keeps it
  // in `queries[]`. Minted here keyless for every record, and again against its row key when the
  // record becomes a row, so a record past the retained bound loses no indicator.
  const dns = getCI(row, "dns");
  if (isObject(dns)) for (const name of suricataQueryNames(dns)) addQueryName(sink, name);
  // `http` and `fileinfo` events are request and transfer rows (webChainRows.ts) and mint their
  // own indicators; the `http` object an ALERT carries still names the host it fired on.
  const http = getCI(row, "http");
  if (isObject(http) && etype !== "http" && etype !== "fileinfo") {
    addDomain(sink, getCI(http, "hostname"));
    addUrl(sink, getCI(http, "url"));
  }
  const tls = getCI(row, "tls");
  if (isObject(tls)) addDomain(sink, getCI(tls, "sni"));
}

function mapSuricataAlert(row: Row, host: string, sink: Map<string, SiemIoc>, recordIndex = 0): MappedEvent {
  const sig = str(getPath(row, "alert.signature")) || "alert";
  const category = str(getPath(row, "alert.category"));
  const sigId = str(getPath(row, "alert.signature_id"));
  const severity = suricataSeverity(Number(getPath(row, "alert.severity")) || undefined);
  const mitre = mitreFromText(flatStr(getPath(row, "alert.metadata")));

  const src = str(getCI(row, "src_ip")),
    sp = str(getCI(row, "src_port"));
  const dst = str(getCI(row, "dest_ip")),
    dp = str(getCI(row, "dest_port"));
  const proto = str(getCI(row, "proto"));

  let description = `Suricata alert: ${sig}`;
  if (category) description += ` [${category}]`;
  if (src && dst)
    description += ` - ${src}${sp ? `:${sp}` : ""} → ${dst}${dp ? `:${dp}` : ""}${proto ? ` ${proto}` : ""}`;
  if (host) description += ` @ ${host}`;
  description = description.slice(0, 600);
  const sourcePort = Number(sp);
  const destinationPort = Number(dp);
  const observedTimestamp = str(getCI(row, "timestamp"));
  const normalizedTimestamp = netTime(getCI(row, "timestamp"));
  const canonical = createCanonicalEvent({
    event: { category: "network", type: "alert", action: sig },
    ...(src ? { actor: { kind: "network", address: src } } : {}),
    ...(dst
      ? {
          target: {
            kind: "network",
            address: dst,
            ...(Number.isInteger(destinationPort) && destinationPort > 0 ? { port: destinationPort } : {}),
          },
        }
      : {}),
    network: {
      ...(src
        ? {
            source: {
              address: src,
              provenance: "edge-observed",
              ...(Number.isInteger(sourcePort) && sourcePort > 0 ? { port: sourcePort } : {}),
            },
          }
        : {}),
      ...(dst
        ? {
            destination: {
              address: dst,
              ...(Number.isInteger(destinationPort) && destinationPort > 0 ? { port: destinationPort } : {}),
            },
          }
        : {}),
      ...(proto ? { protocol: proto } : {}),
    },
    time: { observed: observedTimestamp, normalized: normalizedTimestamp },
    evidence: {
      rawRecords: [
        {
          source: "suricata-eve",
          locator: `record:${recordIndex}`,
          ...(str(getCI(row, "flow_id")).trim() ? { recordId: str(getCI(row, "flow_id")).trim() } : {}),
        },
      ],
    },
    producer: {
      importer: "network",
      parserVersion: "1",
      mappingVersion: "suricata-alert-v1",
      ruleVersions: ["suricata-severity-v1"],
    },
    rawFieldMap: {
      "event.action": ["alert.signature"],
      "time.observed": ["timestamp"],
      ...(src ? { "actor.address": ["src_ip"], "network.source.address": ["src_ip"] } : {}),
      ...(dst ? { "target.address": ["dest_ip"], "network.destination.address": ["dest_ip"] } : {}),
      ...(Number.isInteger(sourcePort) && sourcePort > 0 ? { "network.source.port": ["src_port"] } : {}),
      ...(Number.isInteger(destinationPort) && destinationPort > 0
        ? {
            "target.port": ["dest_port"],
            "network.destination.port": ["dest_port"],
          }
        : {}),
      ...(proto ? { "network.protocol": ["proto"] } : {}),
    },
  });

  return {
    timestamp: normalizedTimestamp,
    description,
    severity,
    mitre,
    canonical,
    aggKey: `suricata|${sigId || sig.toLowerCase()}|${src}|${dst}|${dp}`.slice(0, 400),
    sources: ["Suricata"],
    ...(host ? { asset: host } : {}),
    ...(src ? { srcIp: src } : {}),
    ...(dst ? { dstIp: dst } : {}),
    ...(dp && Number.isFinite(Number(dp)) ? { port: Number(dp) } : {}),
  };
}

// ───────────────────────────── Zeek ─────────────────────────────

function zeekIocs(row: Row, path: string, sink: Map<string, SiemIoc>): void {
  switch (path) {
    case "dns":
      addQueryName(sink, str(getCI(row, "query")));
      break;
    case "http":
    case "files":
      // Request and transfer rows mint their own indicators against their row key
      // (webChainRows.ts): the host by the whole-authority rule, a hash only when the sensor's
      // counters say the digest covers the whole object.
      break;
    case "ssl":
      // The SNI is the client's stated destination — intent, like a DNS query.
      addDomain(sink, getCI(row, "server_name"));
      break;
    case "x509":
      // A certificate covering a name is not a contact: SAN names are facts about the certificate
      // (kept on its row, tlsSession.ts), never domain indicators (#933 item 6).
      break;
    case "notice":
      addIp(sink, getCI(row, "src"));
      addIp(sink, getCI(row, "dst"));
      addDomain(sink, getCI(row, "host"));
      addHash(sink, getCI(row, "sha256"));
      break;
    default:
      break; // conn / weird / dhcp / … → no IOCs (pure telemetry)
  }
}

function mapZeekNotice(row: Row, host: string, sink: Map<string, SiemIoc>, recordIndex = 0): MappedEvent {
  const note = str(getCI(row, "note")) || "notice";
  const msg = str(getCI(row, "msg"));
  const sub = str(getCI(row, "sub"));
  const src = str(getCI(row, "src")),
    dst = str(getCI(row, "dst"));

  let description = `Zeek notice: ${note}`;
  if (msg) description += ` - ${msg}`;
  if (sub) description += ` (${sub})`;
  if (src && dst) description += ` [${src} → ${dst}]`;
  if (host) description += ` @ ${host}`;
  description = description.slice(0, 600);
  const observedTimestamp = str(getCI(row, "ts"));
  const normalizedTimestamp = netTime(getCI(row, "ts"));
  const canonical = createCanonicalEvent({
    event: { category: "network", type: "notice", action: note },
    ...(src ? { actor: { kind: "network", address: src } } : {}),
    ...(dst ? { target: { kind: "network", address: dst } } : {}),
    network: {
      ...(src ? { source: { address: src, provenance: "edge-observed" } } : {}),
      ...(dst ? { destination: { address: dst } } : {}),
    },
    time: { observed: observedTimestamp, normalized: normalizedTimestamp },
    evidence: {
      rawRecords: [
        {
          source: "zeek-notice",
          locator: `record:${recordIndex}`,
          ...(str(getCI(row, "uid")).trim() ? { recordId: str(getCI(row, "uid")).trim() } : {}),
        },
      ],
    },
    producer: { importer: "network", parserVersion: "1", mappingVersion: "zeek-notice-v1" },
    rawFieldMap: {
      "event.action": ["note"],
      "time.observed": ["ts"],
      ...(src ? { "actor.address": ["src"], "network.source.address": ["src"] } : {}),
      ...(dst ? { "target.address": ["dst"], "network.destination.address": ["dst"] } : {}),
    },
  });

  return {
    timestamp: normalizedTimestamp,
    description,
    severity: "Medium", // a Zeek notice is, by definition, worth surfacing
    mitre: mitreFromText(note, msg),
    canonical,
    aggKey: `zeek|${note.toLowerCase()}|${src}|${dst}`.slice(0, 400),
    sources: ["Zeek"],
    ...(host ? { asset: host } : {}),
    ...(src ? { srcIp: src } : {}),
    ...(dst ? { dstIp: dst } : {}),
  };
}

// ───────────────────────── Zeek conn: flow aggregation ─────────────────────────
// A conn record is one TCP/UDP flow, and a busy sensor emits them by the hundred thousand — far too
// many to carry one event each, which is why they used to be dropped outright. Dropping them also
// threw away the one thing only flow telemetry knows: HOW MUCH data moved. On the
// northpeak-insider-codetheft benchmark the bulk repo clone and the NFS design-doc grab left no
// trace anywhere else — they are visible only as 1.5 GB pulled from the git server and a single
// 412 MB NFS read. Folding conn by (src → dst:port/proto) collapses 75,951 rows to ~7,000 and keeps
// exactly that: peers, connection count, byte totals.

interface FlowAgg {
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

// Fold one conn record into the running per-flow tally.
function tallyFlow(row: Row, sink: Map<string, FlowAgg>): void {
  const key = flowKey(row);
  const ts = netTime(getCI(row, "ts"));
  const existing = sink.get(key);
  const orig = byteCounter(getCI(row, "orig_bytes"));
  const resp = byteCounter(getCI(row, "resp_bytes"));
  // The same conn record read twice (a concatenated or re-exported log) adds nothing (#3235).
  const uidRaw = str(getCI(row, "uid"));
  const uid = uidRaw ? `${uidRaw}|${ts}|${orig ?? ""}|${resp ?? ""}` : "";
  if (existing && uid && existing.uids.has(uid)) return;
  if (existing) {
    if (uid) existing.uids.add(uid);
    existing.count += 1;
    existing.origBytes = addCounter(existing.origBytes, orig);
    existing.respBytes = addCounter(existing.respBytes, resp);
    if (ts && ts < existing.firstTs) existing.firstTs = ts;
    if (ts && ts > existing.lastTs) existing.lastTs = ts;
    if (!existing.service) existing.service = str(getCI(row, "service"));
    return;
  }
  sink.set(key, {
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
  });
}

function mapFlow(f: FlowAgg, host: string): MappedEvent {
  const peer = `${f.src} → ${f.dst}${f.port ? `:${f.port}` : ""}`;
  const proto = [f.proto, f.service].filter(Boolean).join("/");
  let description =
    `Flow: ${peer}${proto ? ` (${proto})` : ""}` +
    ` — ${f.count} connection${f.count === 1 ? "" : "s"},` +
    ` ${humanBytes(f.origBytes ?? 0)} sent, ${humanBytes(f.respBytes ?? 0)} received`;
  if (host) description += ` @ ${host}`;
  const destinationPort = Number(f.port);
  const canonical = createCanonicalEvent({
    event: { category: "network", type: "flow", action: "connect" },
    ...(f.src ? { actor: { kind: "network", address: f.src } } : {}),
    ...(f.dst
      ? {
          target: {
            kind: "network",
            address: f.dst,
            ...(Number.isInteger(destinationPort) && destinationPort > 0 ? { port: destinationPort } : {}),
          },
        }
      : {}),
    network: {
      ...(f.src ? { source: { address: f.src, provenance: "edge-observed" } } : {}),
      ...(f.dst
        ? {
            destination: {
              address: f.dst,
              ...(Number.isInteger(destinationPort) && destinationPort > 0 ? { port: destinationPort } : {}),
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
    canonical,
    // Already unique per flow: the aggregator passes these through; the description, not `count`, carries the tally.
    aggKey: `zeek|conn|${f.src}|${f.dst}|${f.port}|${f.proto}`.slice(0, 400),
    sources: ["Zeek"],
    ...(host ? { asset: host } : {}),
    ...(f.src ? { srcIp: f.src } : {}),
    ...(f.dst ? { dstIp: f.dst } : {}),
    ...(Number.isFinite(Number(f.port)) && f.port ? { port: Number(f.port) } : {}),
    ...flowTransfer(f.origBytes, f.respBytes, f.lastTs !== f.firstTs ? { last: f.lastTs } : {}),
  };
}

// ───────────────────────────── host ─────────────────────────────

function pickHost(row: Row): string {
  const h = getCI(row, "host");
  if (isObject(h)) return str(getCI(h, "name")).trim();
  return firstStr(row, ["hostname", "agent.hostname", "agent.name", "observer.name"]) || str(h).trim();
}

// ───────────────────────────── top-level parse ─────────────────────────────

export function parseNetworkLogs(text: string, opts: NetworkImportOptions = {}): NetworkParseResult {
  const maxIocs = opts.maxIocs ?? 5000;
  const records = looksLikeZeekTsv(text) ? parseZeekTsv(text) : extractRecords(text).records;
  const total = records.length;
  if (total === 0) {
    return {
      events: [],
      iocs: [],
      total: 0,
      kept: 0,
      dropped: 0,
      groups: 0,
      alerts: 0,
      format: "empty",
      hostname: "",
    };
  }

  const iocSink = new Map<string, SiemIoc>();
  const hostTally = new Map<string, number>();
  const mapped: MappedEvent[] = [];
  const flowSink = new Map<string, FlowAgg>();
  const tlsObs = emptyTlsObservations();
  const webObs = emptyWebObservations();
  const dnsObs = emptyDnsObservations();
  const smbOps = emptySmbOperations();
  let flowHost = "";
  let alerts = 0;
  let sawSuricata = false,
    sawZeek = false;
  // Per-stream Zeek JSON (no `_path`): the filename is the authoritative stream for the whole file.
  const fileStream = opts.filename ? zeekStreamFromName(opts.filename) : "";

  for (const [recordIndex, row] of records.entries()) {
    const etype = str(getCI(row, "event_type")).toLowerCase();
    const zpath = str(getCI(row, "_path")).toLowerCase();
    // A Zeek http row's scalar `host` is the HTTP Host header — the server the CLIENT named, never
    // the sensor. Only a shipper's observer/agent fields name the sensor on such a row (#993).
    const zstream = etype ? "" : zpath || fileStream || inferZeekStream(row);
    noteNetworkStream(opts.debug, etype, zpath, fileStream);
    const host = zstream === "http" ? (sensorOf(row)?.name ?? "") : pickHost(row);
    if (host) hostTally.set(host, (hostTally.get(host) ?? 0) + 1);
    const rowSink = new Map<string, SiemIoc>();

    if (etype) {
      sawSuricata = true;
      suricataIocs(row, etype, rowSink);
      if (etype === "alert") {
        const m = mapSuricataAlert(row, host, rowSink, recordIndex);
        mergeRowIocs(iocSink, rowSink, m.aggKey);
        mapped.push(m);
        alerts++;
      } else {
        if (etype === "tls") {
          addTls(tlsObs, readSuricataTls(row, ""));
          for (const c of readSuricataCertificates(row, "")) addTls(tlsObs, c);
        }
        if (etype === "http") addRequest(webObs, readSuricataHttp(row, recordIndex));
        if (etype === "fileinfo") addTransfer(webObs, readSuricataFileinfo(row, recordIndex));
        // A dns answer/response is an exchange row; a query event establishes only its indicator
        // (and, #996, a candidate paired against a v1 answer's missing question, below the loop).
        // flow / netflow records are indexed for the join and are never rows of their own.
        if (etype === "dns") {
          const dns = getCI(row, "dns");
          if (isObject(dns) && isSuricataDnsAnswer(dns)) {
            const o = readSuricataDns(row, recordIndex);
            if (o) addDns(dnsObs, o);
          }
          const c = readSuricataDnsQueryCandidate(row, recordIndex);
          if (c) addSuricataQuery(dnsObs, c);
        }
        if (etype === "flow" || etype === "netflow") {
          const c = readSuricataFlow(row, etype, recordIndex);
          if (c) addConn(dnsObs, c);
        }
        if (etype === "smb") addSmb(smbOps, readSuricataSmb(row, recordIndex));
        mergeRowIocs(iocSink, rowSink);
      }
    } else {
      // Zeek: either `_path`-tagged (combined JSON) or per-stream (filename / field-inferred).
      sawZeek = true;
      zeekIocs(row, zstream, rowSink);
      if (zstream === "notice") {
        const m = mapZeekNotice(row, host, rowSink, recordIndex);
        mergeRowIocs(iocSink, rowSink, m.aggKey);
        mapped.push(m);
        alerts++;
      } else {
        // conn is folded per-flow (see tallyFlow) and emitted once after the loop, so the byte
        // totals can be summed across every record in the group.
        if (zstream === "conn") {
          tallyFlow(row, flowSink);
          if (!flowHost && host) flowHost = host;
          const c = readZeekConn(row, recordIndex);
          if (c) addConn(dnsObs, c);
        }
        // dns is joined after the loop (a conn record may come later in the file) and folded into
        // exchange rows (dnsWireRows.ts).
        if (zstream === "dns") {
          const o = readZeekDns(row, recordIndex);
          if (o) addDns(dnsObs, o);
        }
        // ssl / x509 are joined after the loop (an x509 record may come later in the file) and
        // folded into TLS session, certificate and relationship rows (tlsSession.ts, tlsGraph*.ts).
        if (zstream === "ssl") addTls(tlsObs, readZeekSsl(row, ""));
        if (zstream === "x509") addTls(tlsObs, readZeekX509(row, ""));
        // http / files are joined after the loop (a body's files record may come later in the
        // file) and folded into request and transfer rows (webChainRows.ts).
        if (zstream === "http") addRequest(webObs, readZeekHttp(row, recordIndex));
        if (zstream === "files") addTransfer(webObs, readZeekFiles(row, recordIndex));
        mergeRowIocs(iocSink, rowSink);
      }
    }
  }

  // Select the flows biggest-first and truncate HERE, before handing them to the shared aggregator.
  // That aggregator caps by "most-severe, then noisiest, then earliest" — and every flow is Info, so
  // flows sort last and its cut would fall on them in an order that has nothing to do with volume.
  // On the benchmark that silently discarded the 1.5 GB bulk-clone flow while keeping a 292 KB one
  // to the same server. Pre-selecting means whatever survives is the high-volume traffic, which is
  // the entire reason to carry flow rows at all.
  const flowBudget = opts.maxEvents ?? maxEventsDefault();
  const flows = [...flowSink.values()]
    .sort((a, b) => (b.origBytes ?? 0) + (b.respBytes ?? 0) - ((a.origBytes ?? 0) + (a.respBytes ?? 0)))
    .slice(0, flowBudget);
  if (flowSink.size > flows.length) opts.debug?.omitted("over_flow_budget", flowSink.size - flows.length);
  // Every telemetry family is pre-selected in its own order (flows by bytes, TLS most-seen, TLS
  // graph leads first, web file-identity first, DNS in-window leads first) and the families share ONE budget round-robin
  // — the event budget less the detection rows already mapped, which outrank telemetry at the
  // shared aggregator's cut — so the largest family (a day of dns.log) cannot evict the biggest
  // flow at that cut, which orders Info rows by time alone.
  const telemetryBudget = Math.max(0, flowBudget - mapped.length);
  // TLS session rows (the retained sessions joined to their x509 records first) and the
  // relationship rows one upload establishes (#997) are two families.
  const [tlsRows, tlsGraphRows] = tlsFamilies(tlsObs, flowBudget);
  pairSuricataQueries(dnsObs.dns, dnsObs.suricataQueries); // #996 — before the join reads dnsObs.dns
  mapped.push(
    ...interleave(
      [
        flows.map((f) => mapFlow(f, flowHost)),
        tlsRows,
        tlsGraphRows,
        // Request and transfer rows: joined through the identifiers both records carry, each chain's
        // indicators minted against its row key so the hash IOC's provenance names the transfer row.
        mapWebRows(tallyWebChains(webObs, joinWebChain(webObs), iocSink), flowBudget),
        // DNS exchange rows with the leads the upload's connection records establish (#996).
        mapDnsRows(tallyDnsChains(dnsObs, joinDnsLeads(dnsObs), iocSink), flowBudget),
        // SMB operation rows, joined by file identity (not share context) and to a matching
        // fileinfo transfer where one exists (#1085, importer half of #933 item 4).
        mapSmbRows(tallySmbChains(joinSmbChains(smbOps), flowBudget), webObs.transfers, smbOps.overflow),
      ],
      telemetryBudget,
    ),
  );

  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
  });
  const finalEvents = stampSourceArtifactHash(events, text);

  const represented = finalEvents.reduce((n, e) => n + (e.count ?? 1), 0);
  const hostname = [...hostTally.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "";
  const format = sawSuricata && sawZeek ? "mixed" : sawSuricata ? "suricata" : sawZeek ? "zeek" : "empty";

  return {
    events: finalEvents,
    iocs: [...iocSink.values()].slice(0, maxIocs),
    total,
    kept: finalEvents.length,
    dropped: Math.max(0, total - represented),
    groups,
    alerts,
    format,
    hostname,
  };
}
