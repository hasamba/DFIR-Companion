// Deterministic importer for Palo Alto Networks PAN-OS logs (#3237): the syslog CSV a firewall or
// Panorama forwards (bare, or behind an RFC 3164 / RFC 5424 header) and the WebUI / Panorama CSV
// export with a header row. Field order per panosFields.ts (PAN-OS 11.1 "Syslog Field Descriptions").
//
// Mapping (grading rules in firewallVpn.ts):
//   - TRAFFIC → network row: src:sport → dst:dport, application, action, rule, user, bytes sent /
//     received. allow → Info; deny / drop / reset-* → Low.
//   - THREAT → the device's own severity (informational/low/medium/high/critical), threat name,
//     subtype, action and URL/file name.
//   - GLOBALPROTECT → portal-auth / gateway-auth are log-ins (status success|failure) for the source
//     user from the public IP; the host is the gateway (portal for portal-auth), else the device. Only
//     the two auth steps count: one successful connection writes prelogin, auth, getconfig, register
//     and connected rows, and counting them all would turn one log-in into several. Every other GP
//     event is an Info row.
//   - any other PAN-OS log type, or a record whose columns do not check out (addresses that are not
//     addresses, ports that are not numbers), → a generic Info row: never silently dropped, never a
//     structured field read from the wrong column.
// Times are device local without an offset; read as UTC like every naive time in this codebase.
// GlobalProtect's high-resolution timestamp (which carries its offset) wins when present. Pure, no AI.

import { boundedAggKey } from "./aggKey.js";
import type { Severity } from "./stateTypes.js";
import { oneLine, type MappedEvent, type SiemIoc, type SiemParseResult } from "./siemImport.js";
import { PANOS_FIELDS, PANOS_HEADER_ALIASES, normalizeHeader } from "./panosFields.js";
import {
  deviceSeverity,
  flowText,
  ipOrEmpty,
  splitCsvLine,
  toPort,
  vpnLogonEvent,
  type FirewallImportOptions,
  type MappedLine,
} from "./firewallVpn.js";
import { createFirewallAccumulator, feedLines, feedLinesProgress } from "./firewallAccumulator.js";
import { protocolName, viewFieldsOf } from "./viewFields.js";

export const PANOS_SOURCE = "PAN-OS";
export type PanosImportOptions = FirewallImportOptions;

const LOG_TYPES =
  "TRAFFIC|THREAT|GLOBALPROTECT|SYSTEM|CONFIG|HIPMATCH|USERID|AUTH|DECRYPTION|TUNNEL|CORRELATION|GTP|SCTP|IPTAG|URL|DATA|WILDFIRE";
// The record starts at FUTURE_USE, receive time, serial, type — after an optional syslog header.
const RECORD_START = new RegExp(
  String.raw`(?:^|[\s>])(\d*,\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2},[^,\s]*,(?:${LOG_TYPES}),)`,
);
const KNOWN_TYPE = new RegExp(`^(?:${LOG_TYPES})$`);

function headerKeys(line: string): string[] | null {
  const keys = splitCsvLine(line).map((h) => PANOS_HEADER_ALIASES[normalizeHeader(h)] ?? normalizeHeader(h));
  const has = (k: string) => keys.includes(k);
  const panos = has("receivetime") && has("type") && (has("serial") || has("devicename"));
  return panos && (has("src") || has("publicip") || has("eventid")) ? keys : null;
}

// Is this text a PAN-OS log? Syslog CSV: at least half of the first 50 non-blank lines carry the
// record prefix. Export: a PAN-OS header row and a known log type in the first data row.
export function looksLikePanos(text: string): boolean {
  const lines = text
    .split(/\r?\n/, 200)
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 50);
  if (!lines.length) return false;
  const keys = headerKeys(lines[0]);
  if (keys && lines[1]) {
    const type = splitCsvLine(lines[1])[keys.indexOf("type")] ?? "";
    return KNOWN_TYPE.test(type.trim().toUpperCase());
  }
  const hits = lines.filter((l) => RECORD_START.test(l)).length;
  return hits >= 1 && hits >= lines.length * 0.5;
}

type Rec = Record<string, string>;

const RFC5424_HOST = /^(?:<\d+>)\d+\s+\S+\s+(\S+)/;
const RFC3164_HOST = /^(?:<\d+>)?[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(\S+)/;
function headerHost(header: string): string {
  const h = RFC5424_HOST.exec(header)?.[1] ?? RFC3164_HOST.exec(header)?.[1] ?? "";
  return h === "-" ? "" : h;
}

function panosTime(r: Rec): string {
  const hi = Date.parse(r.highrestimestamp ?? "");
  if (r.highrestimestamp && !Number.isNaN(hi)) return new Date(hi).toISOString();
  for (const raw of [r.generatedtime, r.receivetime]) {
    const m = /^(\d{4})\/(\d{2})\/(\d{2}) (\d{2}:\d{2}:\d{2})$/.exec((raw ?? "").trim());
    if (!m) continue;
    const t = Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}Z`);
    if (!Number.isNaN(t)) return new Date(t).toISOString();
  }
  return "";
}

const BLOCKED =
  /^(?:deny|drop|drop icmp|drop-icmp|reset-both|reset-client|reset-server|reset both|reset client|reset server|block-url|block-ip|sinkhole)$/i;

const base = (r: Rec, gateway: string, ts: string) => ({
  timestamp: ts,
  mitre: [] as string[],
  sources: [PANOS_SOURCE],
  asset: gateway,
});

// A record whose address / port columns do not hold addresses / ports was read against the wrong
// layout; the caller then emits the generic row instead.
function columnsCheckOut(r: Rec): boolean {
  const ipOk = (v: string | undefined) => !v || /^[0-9a-f.:]+$/i.test(v);
  const portOk = (v: string | undefined) => !v || /^\d{1,5}$/.test(v);
  const actionOk = /^[a-z][a-z -]*$/i.test(r.action ?? ""); // allow, deny, reset-both, drop ICMP …
  return (
    ipOk(r.src) && ipOk(r.dst) && portOk(r.sport) && portOk(r.dport) && Boolean(r.src || r.dst) && actionOk
  );
}

// The fewest columns a record must carry for its documented layout to be read positionally: up to
// bytes received (TRAFFIC), severity (THREAT) and status (GLOBALPROTECT).
const MIN_COLUMNS: Record<string, number> = { TRAFFIC: 34, THREAT: 35, GLOBALPROTECT: 29 };
const COMMON_HEAD = ["futureuse0", "receivetime", "serial", "type", "subtype", "futureuse1", "generatedtime"];

function flowOf(r: Rec) {
  return {
    srcIp: ipOrEmpty(r.src),
    srcPort: toPort(r.sport),
    dstIp: ipOrEmpty(r.dst),
    dstPort: toPort(r.dport),
  };
}

function trafficRow(r: Rec, gw: string, ts: string, sink: Map<string, SiemIoc>): MappedEvent {
  const flow = flowOf(r);
  const action = r.action || r.subtype || "unknown";
  const app = r.app ? ` ${r.app}` : "";
  const rule = r.rule ? ` rule ${r.rule}` : "";
  const user = r.srcuser ? ` user ${r.srcuser}` : "";
  const bytes =
    r.bytessent || r.bytesreceived ? ` (sent ${r.bytessent || 0}b, received ${r.bytesreceived || 0}b)` : "";
  // A session threat prevention ended is logged `action=allow sessionendreason=threat`: a block.
  // Anything else outside the block list (allow, unknown) is Info and adds no IOC (#3296).
  const threatEnd = (r.sessionendreason ?? "").toLowerCase() === "threat";
  const severity: Severity = BLOCKED.test(action) || threatEnd ? "Low" : "Info";
  const ended = threatEnd ? " (session ended: threat)" : "";
  return {
    ...base(r, gw, ts),
    description: oneLine(
      `PAN-OS traffic${app} ${flowText(flow, severity === "Info" ? null : sink)} ${action}${ended}${rule}${user}${bytes} @ ${gw}`,
    ).slice(0, 600),
    severity,
    aggKey: boundedAggKey(
      `panos|traffic|${gw}|${flow.srcIp}|${flow.dstIp}|${flow.dstPort ?? ""}|${r.proto}|${r.app}|${action}${threatEnd ? "|threat-end" : ""}`.toLowerCase(),
    ),
    ...(flow.srcIp ? { srcIp: flow.srcIp } : {}),
    ...(flow.dstIp ? { dstIp: flow.dstIp } : {}),
    ...(flow.dstPort ? { port: flow.dstPort } : {}),
    ...viewFieldsOf({ protocol: protocolName(r.proto), action: r.action }),
  };
}

function threatRow(r: Rec, gw: string, ts: string, sink: Map<string, SiemIoc>): MappedEvent {
  const flow = flowOf(r);
  const misc = r.misc ? ` (${r.misc})` : "";
  return {
    ...base(r, gw, ts),
    description: oneLine(
      `PAN-OS threat ${r.subtype || "-"}: ${r.threatid || "?"} ${flowText(flow, sink)} action ${r.action || "?"}${misc} @ ${gw}`,
    ).slice(0, 600),
    severity: deviceSeverity(r.severity, "Low"),
    aggKey: boundedAggKey(
      `panos|threat|${gw}|${r.subtype}|${r.threatid}|${flow.srcIp}|${flow.dstIp}|${r.action}|${r.misc}`.toLowerCase(),
    ),
    ...(flow.srcIp ? { srcIp: flow.srcIp } : {}),
    ...(flow.dstIp ? { dstIp: flow.dstIp } : {}),
    ...(flow.dstPort ? { port: flow.dstPort } : {}),
    ...viewFieldsOf({ protocol: protocolName(r.proto), action: r.action }),
  };
}

const GP_AUTH = new Set(["portal-auth", "gateway-auth"]);

function globalProtectRow(
  r: Rec,
  gw: string,
  ts: string,
  lineNo: number,
  sink: Map<string, SiemIoc>,
): MappedLine {
  const eventid = (r.eventid ?? "").trim().toLowerCase();
  const status = (r.status ?? "").trim().toLowerCase();
  const outcome = status === "success" ? "success" : status === "failure" ? "failed" : null;
  const user = (r.srcuser ?? "").trim();
  const ip = ipOrEmpty(r.publicip);
  if (GP_AUTH.has(eventid) && outcome && user) {
    const host = (eventid === "portal-auth" ? r.portal : r.gateway)?.trim() || gw;
    const event = vpnLogonEvent(
      {
        importer: "panos",
        source: "GlobalProtect",
        timestamp: ts,
        user,
        remoteIp: ip,
        gateway: host,
        outcome,
        mechanism: eventid,
        detail: oneLine(r.error || r.reason || r.description || r.authmethod || "").slice(0, 80),
        locator: `line:${lineNo}`,
      },
      sink,
    );
    return { event, ...(ip ? { auth: { result: outcome === "success" ? "accepted" : "failed", ip } } : {}) };
  }
  const who = user ? ` ${user}` : "";
  const from = ip ? ` from ${ip}` : "";
  const why = r.error || r.reason || r.description;
  return {
    event: {
      ...base(r, gw, ts),
      description: oneLine(
        `GlobalProtect ${eventid || "event"}${status ? ` ${status}` : ""}:${who}${from}${why ? ` (${why})` : ""} @ ${r.gateway || r.portal || gw}`,
      ).slice(0, 600),
      severity: "Info",
      aggKey: boundedAggKey(`panos|gp|${gw}|${eventid}|${status}|${user}|${ip}`.toLowerCase()),
      ...(ip ? { srcIp: ip } : {}),
    },
  };
}

function genericRow(r: Rec, rest: string, gw: string, ts: string): MappedEvent {
  const text = oneLine(rest).slice(0, 400);
  return {
    ...base(r, gw, ts),
    description: `PAN-OS ${r.type || "log"}/${r.subtype || "-"}: ${text} @ ${gw}`.slice(0, 600),
    severity: "Info",
    aggKey: boundedAggKey(
      `panos|other|${gw}|${r.type}|${r.subtype}|${text.replace(/\d+/g, "#")}`.toLowerCase(),
    ),
  };
}

function mapRecord(r: Rec, raw: string, gw: string, lineNo: number, sink: Map<string, SiemIoc>): MappedLine {
  const ts = panosTime(r);
  const type = (r.type ?? "").toUpperCase();
  if ((type === "TRAFFIC" || type === "THREAT") && columnsCheckOut(r))
    return type === "TRAFFIC"
      ? { event: trafficRow(r, gw, ts, sink) }
      : { event: threatRow(r, gw, ts, sink), threat: true };
  if (type === "GLOBALPROTECT" && r.eventid !== undefined) return globalProtectRow(r, gw, ts, lineNo, sink);
  return { event: genericRow(r, raw, gw, ts) };
}

function zip(names: readonly string[], values: string[]): Rec {
  const r: Rec = {};
  names.forEach((n, i) => {
    if (values[i] !== undefined) r[n] = values[i].trim();
  });
  return r;
}

// A line mapper with the export header (if any) as its state.
function createPanosMapper(): (
  line: string,
  lineNo: number,
  sink: Map<string, SiemIoc>,
) => MappedLine | null | "skip" {
  let header: string[] | null = null;
  return (line, lineNo, sink) => {
    if (!header && lineNo <= 5) {
      const keys = headerKeys(line);
      if (keys) {
        header = keys;
        return "skip";
      }
    }
    if (header) {
      const r = zip(header, splitCsvLine(line));
      if (!KNOWN_TYPE.test((r.type ?? "").toUpperCase())) return null;
      return mapRecord(r, line, r.devicename || r.serial || "PAN-OS", lineNo, sink);
    }
    const m = RECORD_START.exec(line);
    if (!m) return null;
    const start = m.index + (m[0].length - m[1].length);
    const values = splitCsvLine(line.slice(start));
    const type = (values[3] ?? "").toUpperCase();
    // Too few columns for the documented layout: read only the common head, never a shifted tail.
    const full = PANOS_FIELDS[type];
    const names = full && values.length >= MIN_COLUMNS[type] ? full : COMMON_HEAD;
    const r = zip(names, values);
    const gw = r.devicename || headerHost(line.slice(0, start).trim()) || r.serial || "PAN-OS";
    return mapRecord(r, values.slice(7).join(","), gw, lineNo, sink);
  };
}

const accumulator = (opts: PanosImportOptions) =>
  createFirewallAccumulator(opts, "panos", createPanosMapper(), "GlobalProtect", PANOS_SOURCE);

// Parse a PAN-OS syslog CSV or CSV export into the shared SIEM result shape. Pure, no AI.
export function parsePanosLog(text: string, opts: PanosImportOptions = {}): SiemParseResult {
  return feedLines(text, accumulator(opts));
}

// parsePanosLog for the import route: yields, reports progress, honours cancellation.
export function parsePanosLogProgress(
  text: string,
  opts: PanosImportOptions = {},
  onProgress?: (done: number, total: number) => void | Promise<void>,
  signal?: AbortSignal,
): Promise<SiemParseResult> {
  return feedLinesProgress(text, accumulator(opts), onProgress, signal);
}
