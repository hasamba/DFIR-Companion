// Shared half of the FortiGate and PAN-OS / GlobalProtect importers (#3237): the VPN log-in row
// (with its canonical logon envelope, so the Login Graph, session segmentation and host binding read
// it the same way they read a 4624), the device-severity words, a quote-aware CSV line splitter, and
// the streaming accumulator that both parsers feed one line at a time.
//
// GRADING. A firewall's own traffic log is telemetry: allowed traffic is Info (it reaches the
// super-timeline, not the forensic timeline), an explicit block is Low (Cisco ASA parity). A VPN
// log-in — failed or successful — is Low: a remote-access session from outside is an access event an
// investigator always wants to see, and as Info a single successful log-in would lose the event cap
// to thousands of counted traffic groups. A success that follows a burst of failures from the same
// address is the existing brute-force-then-success rule (sshBruteForce.ts, the one the syslog sshd
// path uses): Medium + T1110.001, kept a distinct row. Threat/IPS rows keep the device's severity.
// Nothing here gates Info out — the floor, tagger and demote run afterwards as for every importer.
//
// The remote address of a VPN log-in is the address the gateway itself saw on the connection, so it
// is stamped edge-observed (ARCHITECTURE.md, "The network.source.provenance trust flag"). It is never
// bound to a client host name: no `session.terminal` is written, so hostBinding indexes no IP for it.

import { isIP } from "node:net";
import { SEVERITY_RANK, type Severity } from "./stateTypes.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { createEventAggregator, maxEventsDefault } from "./eventAggregate.js";
import { createSiemDebugTally } from "./siemImportDebug.js";
import {
  addIoc,
  cleanIp,
  isInternalIpv4,
  mergeRowIocs,
  oneLine,
  type MappedEvent,
  type SiemIoc,
  type SiemParseResult,
} from "./siemImport.js";
import { markSshBruteForce, type SshAuthEvent } from "./sshBruteForce.js";
import { throwIfImportAborted } from "./siemBuildProgress.js";
import { mapSyslogLine } from "./syslogImport.js";
import { isInternalIpv6 } from "./anonymize.js";

// A private address of either family (RFC 1918 / CGNAT / loopback, or fc00::/7 / fe80::/10 / ::1) is
// kept on the event but is never an IOC (#3296).
const isPrivateEndpoint = (ip: string): boolean =>
  isInternalIpv4(ip) || (isIP(ip) === 6 && isInternalIpv6(ip));

export interface FirewallImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  debug?: ImportDebugRecorder;
}

export type FirewallImporterId = "fortigate" | "panos";

// The producer ids are spelled out as `importer:` literals here so the provenance sweep
// (tests/architecture/networkSourceProvenanceSweep.test.ts) pins them to EDGE_OBSERVED_IMPORTERS.
const PRODUCERS = {
  fortigate: { importer: "fortigate", parserVersion: "1", mappingVersion: "fortigate-vpn-1" },
  panos: { importer: "panos", parserVersion: "1", mappingVersion: "panos-globalprotect-1" },
} as const;

export interface VpnLogon {
  importer: FirewallImporterId;
  source: string; // tool label stamped on `sources` and the raw-record pointer
  timestamp: string; // ISO UTC, "" when the line had no readable time
  user: string;
  remoteIp: string; // cleaned; "" when absent
  gateway: string;
  outcome: "success" | "failed";
  mechanism: string; // e.g. "ssl-tunnel", "gateway-auth", "admin https"
  detail: string; // short vendor wording for the description (logdesc / reason / error)
  locator: string; // "line:<n>"
}

const OUTCOME_WORD = { success: "Successful", failed: "Failed" } as const;

// One VPN / admin log-in → a logon row with a canonical authentication envelope. Low either way.
export function vpnLogonEvent(l: VpnLogon, sink: Map<string, SiemIoc>): MappedEvent {
  if (l.remoteIp && !isPrivateEndpoint(l.remoteIp)) addIoc(sink, "ip", l.remoteIp);
  const from = l.remoteIp ? ` from ${l.remoteIp}` : "";
  const detail = l.detail ? ` (${l.detail})` : "";
  const description =
    `${l.source} ${l.mechanism}: ${OUTCOME_WORD[l.outcome]} login for ${l.user}${from} @ ${l.gateway}${detail}`.slice(
      0,
      600,
    );
  const canonical = l.timestamp
    ? createCanonicalEvent({
        event: { category: "authentication", type: "logon", action: l.mechanism, outcome: l.outcome },
        actor: { kind: "account", name: l.user },
        target: { kind: "host", name: l.gateway },
        authentication: { protocol: "vpn", mechanism: l.mechanism },
        ...(l.remoteIp
          ? { network: { source: { address: l.remoteIp, provenance: "edge-observed" as const } } }
          : {}),
        time: { observed: l.timestamp, normalized: l.timestamp },
        evidence: { rawRecords: [{ source: l.source, locator: l.locator }] },
        producer: { ...PRODUCERS[l.importer] },
      })
    : undefined;
  return {
    timestamp: l.timestamp,
    description,
    severity: "Low",
    mitre: [],
    aggKey: `${l.importer}|logon|${l.gateway}|${l.user}|${l.remoteIp}|${l.mechanism}|${l.outcome}`
      .toLowerCase()
      .slice(0, 400),
    sources: [l.source],
    asset: l.gateway,
    ...(l.remoteIp ? { srcIp: l.remoteIp } : {}),
    ...(canonical ? { canonical } : {}),
  };
}

// Device severity words → our scale. Covers the threat-log scale (critical/high/medium/low/
// informational) and the syslog level words FortiOS writes in `level=`.
const SEVERITY_WORDS: Record<string, Severity> = {
  critical: "Critical",
  emergency: "High",
  alert: "High",
  high: "High",
  error: "Medium",
  medium: "Medium",
  warning: "Medium",
  low: "Low",
  notice: "Low",
  informational: "Info",
  information: "Info",
  info: "Info",
  debug: "Info",
};
export function deviceSeverity(word: string | undefined, fallback: Severity = "Low"): Severity {
  return SEVERITY_WORDS[(word ?? "").trim().toLowerCase()] ?? fallback;
}

// Split one CSV line (RFC 4180 quoting: "a,b" and "" for a literal quote). No embedded newlines —
// both PAN-OS syslog and the WebUI export keep each record on one line.
export function splitCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (c === '"') quoted = false;
      else cur += c;
    } else if (c === '"' && cur === "") quoted = true;
    else if (c === ",") {
      out.push(cur);
      cur = "";
    } else cur += c;
  }
  out.push(cur);
  return out;
}

export interface NetworkFlow {
  srcIp: string;
  srcPort?: number;
  dstIp: string;
  dstPort?: number;
}

export function toPort(raw: string | undefined): number | undefined {
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 && n <= 65535 ? n : undefined;
}

// "a:1 → b:2" for a description, and each public endpoint as an IOC when given a sink. Callers pass
// `null` for allowed (Info) TRAFFIC rows (#3296): on a real export they outnumber every other row by
// orders of magnitude, and their benign destinations (DNS resolvers, CDNs, update servers) would
// bury — and at the cap, evict — the addresses that matter. Those addresses stay on the event.
// Denied traffic and every UTM / THREAT row (whatever the device grade) still contribute.
export function flowText(f: NetworkFlow, sink: Map<string, SiemIoc> | null): string {
  // Either family: a private IPv6 endpoint (fc00::/7, fe80::/10) is no more an indicator than 10/8.
  if (sink && f.dstIp && !isPrivateEndpoint(f.dstIp)) addIoc(sink, "ip", f.dstIp);
  if (sink && f.srcIp && !isPrivateEndpoint(f.srcIp)) addIoc(sink, "ip", f.srcIp);
  const end = (ip: string, port?: number) => (ip ? `${ip}${port ? `:${port}` : ""}` : "?");
  return `${end(f.srcIp, f.srcPort)} → ${end(f.dstIp, f.dstPort)}`;
}

export const ipOrEmpty = (raw: string | undefined): string => (raw ? cleanIp(raw) : "");

// What a line mapper returns: the row, plus the auth fact the brute-force correlation needs, plus
// `threat` for a UTM / THREAT detection row (its IOCs outrank routine rows of equal severity at the cap).
export interface MappedLine {
  event: MappedEvent;
  auth?: { result: "accepted" | "failed"; ip: string };
  threat?: true;
}

// IOC rank (#3296): lower is kept first when the IOC list overflows maxIocs. Severity of the most
// severe row that observed the value, a threat-detection observation ahead of a routine one.
const iocRank = (severity: Severity, threat: boolean): number =>
  SEVERITY_RANK[severity] * 2 + (threat ? 0 : 1);
const UNRANKED = iocRank("Info", false);

// The capped IOC list. While everything fits, first-seen order (and so the import's IOC ids) is
// unchanged. On overflow, walk the deduplicated entries rank bucket by rank bucket — first-seen
// order within a bucket — so the addresses seen on threat rows survive and allowed noise goes last.
function capIocs(sink: Map<string, SiemIoc>, rank: Map<string, number>, max: number): SiemIoc[] {
  if (sink.size <= max) return [...sink.values()];
  const buckets: SiemIoc[][] = Array.from({ length: UNRANKED + 1 }, () => []);
  for (const [key, ioc] of sink) buckets[rank.get(key) ?? UNRANKED].push(ioc);
  return buckets.flat().slice(0, max);
}

// A line of the file that is not in the device's format — a syslog server's file often mixes devices.
// It is never dropped: a syslog-framed line gets the plain syslog importer's own mapping (auth
// failures and spilled secrets graded as there), anything else an undated Info row with its text.
function unrecognisedLine(line: string, source: string, sink: Map<string, SiemIoc>): MappedEvent {
  const syslog = mapSyslogLine(line, new Date().getUTCFullYear(), sink);
  if (syslog) return syslog;
  const text = oneLine(line).slice(0, 400);
  return {
    timestamp: "",
    description: `${source} import, line not in the device format: ${text}`.slice(0, 600),
    severity: "Info",
    mitre: [],
    aggKey: `${source}|unrecognised|${text.replace(/\d+/g, "#")}`.toLowerCase().slice(0, 400),
    sources: [source],
  };
}

export interface FirewallAccumulator {
  line(raw: string): void;
  finish(): SiemParseResult;
}

// Streaming accumulator (mirrors syslogImport.ts's): every row streams into the shared aggregator
// except successful log-ins, which are held until the whole file is read because the brute-force
// correlation may rewrite them. A failure contributes only {ms, ip}. Memory is the distinct-key set
// plus the success buffer — never the row count.
export function createFirewallAccumulator(
  opts: FirewallImportOptions,
  format: string,
  mapLine: (line: string, lineNo: number, sink: Map<string, SiemIoc>) => MappedLine | null | "skip",
  bruteForceNote: string,
  source: string,
): FirewallAccumulator {
  const sink = new Map<string, SiemIoc>();
  // Each line maps into one reusable scratch sink, then merges into `sink` while the row's severity
  // ranks the keys it produced (#3296). `rank` holds one number per distinct IOC, never per row.
  const scratch = new Map<string, SiemIoc>();
  const rank = new Map<string, number>();
  const observe = (keys: readonly string[], r: number): void => {
    for (const k of keys) if (r < (rank.get(k) ?? UNRANKED + 1)) rank.set(k, r);
  };
  const absorb = (severity: Severity, threat: boolean): string[] => {
    if (scratch.size === 0) return [];
    const keys = [...scratch.keys()];
    mergeRowIocs(sink, scratch);
    scratch.clear();
    observe(keys, iocRank(severity, threat));
    return keys;
  };
  const tally = createSiemDebugTally(opts.debug, opts.minSeverity);
  const agg = tally.watch(
    createEventAggregator({
      aggregate: opts.aggregate,
      minSeverity: opts.minSeverity,
      maxEvents: opts.maxEvents ?? maxEventsDefault(),
    }),
  );
  const held: MappedEvent[] = [];
  const heldKeys: string[][] = [];
  const auth: SshAuthEvent<number>[] = [];
  let [total, unparsed, lineNo] = [0, 0, 0];

  return {
    line(raw: string): void {
      lineNo++;
      const line = raw.trim();
      if (!line) return;
      const m = mapLine(line, lineNo, scratch);
      if (m === "skip") {
        scratch.clear(); // a header row
        return;
      }
      if (!m) {
        unparsed++;
        total++;
        const ev = unrecognisedLine(line, source, scratch);
        absorb(ev.severity, false);
        agg.add(ev);
        return;
      }
      total++;
      const keys = absorb(m.event.severity, m.threat === true);
      const ms = Date.parse(m.event.timestamp) || 0;
      if (m.auth?.result === "accepted" && m.auth.ip) {
        heldKeys.push(keys);
        auth.push({ key: held.push(m.event) - 1, ms, ip: m.auth.ip, result: "accepted" });
        return;
      }
      if (m.auth?.ip) auth.push({ key: -1, ms, ip: m.auth.ip, result: "failed" });
      agg.add(m.event);
    },
    finish(): SiemParseResult {
      for (const hit of markSshBruteForce(auth)) {
        const e = held[hit.key];
        e.severity = "Medium";
        if (!e.mitre.includes("T1110.001")) e.mitre.push("T1110.001");
        e.description =
          `${e.description} — ${bruteForceNote} login succeeded after ${hit.failures} failed attempts from ${hit.ip} (possible brute-force success)`.slice(
            0,
            600,
          );
        e.aggKey = `${e.aggKey}|bruteforce|${hit.ip}`.slice(0, 400);
        observe(heldKeys[hit.key], iocRank("Medium", false));
      }
      for (const e of held) agg.add(e);
      const { events, groups } = agg.finish();
      const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
      const dropped = Math.max(0, total - represented);
      opts.debug?.observed("line_not_in_device_format", unparsed);
      tally.flush({ total, kept: events.length, groups, dropped });
      return {
        events,
        iocs: capIocs(sink, rank, opts.maxIocs ?? 5000),
        total,
        kept: events.length,
        dropped,
        groups,
        format,
        hostname: "",
      };
    },
  };
}

// Walk text line by line with an indexOf cursor (never an all-lines array).
export function feedLines(text: string, acc: FirewallAccumulator): SiemParseResult {
  let cursor = 0;
  while (cursor <= text.length) {
    const nl = text.indexOf("\n", cursor);
    const end = nl === -1 ? text.length : nl;
    acc.line(text.slice(cursor, end));
    cursor = end + 1;
  }
  return acc.finish();
}

const CHUNK_LINES = 5000;

// feedLines for the import route: yields to the event loop every CHUNK_LINES lines, reports
// progress, and honours the job's AbortSignal (same contract as parseSyslogProgress).
export async function feedLinesProgress(
  text: string,
  acc: FirewallAccumulator,
  onProgress?: (done: number, total: number) => void | Promise<void>,
  signal?: AbortSignal,
): Promise<SiemParseResult> {
  throwIfImportAborted(signal);
  const approxTotal = Math.max(1, Math.round(text.length / 300));
  let [scanned, cursor] = [0, 0];
  while (cursor <= text.length) {
    const nl = text.indexOf("\n", cursor);
    const end = nl === -1 ? text.length : nl;
    acc.line(text.slice(cursor, end));
    cursor = end + 1;
    if (++scanned % CHUNK_LINES === 0) {
      await onProgress?.(scanned, Math.max(scanned, approxTotal));
      await new Promise<void>((resolve) => setImmediate(resolve));
      throwIfImportAborted(signal);
    }
  }
  await onProgress?.(scanned, scanned);
  throwIfImportAborted(signal);
  return acc.finish();
}
