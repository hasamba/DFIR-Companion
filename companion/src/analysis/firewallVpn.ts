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

import { boundedAggKey } from "./aggKey.js";
import { isIP } from "node:net";
import type { Severity } from "./stateTypes.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { addIoc, cleanIp, isInternalIpv4, type MappedEvent, type SiemIoc } from "./siemImport.js";
import { isInternalIpv6 } from "./anonymize.js";
import type { LineRecordLedger } from "./lineRecordGate.js";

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
  recordLedger?: LineRecordLedger; // the case's record ledger (#3294); absent → ungated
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
    aggKey: boundedAggKey(
      `${l.importer}|logon|${l.gateway}|${l.user}|${l.remoteIp}|${l.mechanism}|${l.outcome}`.toLowerCase(),
    ),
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
