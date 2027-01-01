// Deterministic importer for FortiGate (FortiOS) logs in the device's key=value shape (#3237):
//
//   date=2026-11-30 time=10:00:01 devname="FGT-EDGE-01" devid="FG100F…" eventtime=17644968010…
//     logid="0101039426" type="event" subtype="vpn" level="alert" logdesc="SSL VPN login fail"
//     action="ssl-login-fail" tunneltype="ssl-web" remip=198.51.100.7 user="alice" …
//
// as written to a syslog server or a FortiAnalyzer/disk export — bare, behind a `<PRI>`, or behind an
// RFC 3164 / RFC 5424 header (the header carries no `=` and is ignored). Field names and log ids per
// the FortiOS Log Message Reference (7.x/8.0: 39426 "SSL VPN login fail", 39947 "SSL VPN tunnel up",
// 32001/32002 admin login success/failed, 0000000013 forward traffic, 0419016384 IPS signature).
//
// Mapping (grading rules in firewallVpn.ts):
//   - event/vpn ssl-login-fail → failed logon; tunnel-up / ssl-login-success → successful logon
//     (user, remip, devname as the gateway). Admin/user auth (action login|authentication with a
//     status) → logon from srcip.
//   - traffic → network row: srcip:srcport → dstip:dstport, service, action, sentbyte/rcvdbyte. Allowed
//     (accept/close/timeout/*-rst/…) Info, deny/block Low.
//   - utm (ips, anomaly, virus, webfilter, app-ctrl, …) → the device's own `severity=` (IPS) or `level=`.
//   - any other event → an Info row with its logdesc/msg, so nothing in the file is silently dropped.
// Time: `eventtime` (UTC epoch, s/ms/µs/ns by digit count) first, else date+time with `tz`, else
// date+time read as UTC. Pure, no AI.

import { boundedAggKey } from "./aggKey.js";
import type { Severity } from "./stateTypes.js";
import { protocolName, viewFieldsOf } from "./viewFields.js";
import { oneLine, type MappedEvent, type SiemIoc, type SiemParseResult } from "./siemImport.js";
import {
  deviceSeverity,
  flowText,
  ipOrEmpty,
  toPort,
  vpnLogonEvent,
  type FirewallImportOptions,
  type MappedLine,
} from "./firewallVpn.js";
import { createFirewallAccumulator, feedLines, feedLinesProgress } from "./firewallAccumulator.js";

export const FORTIGATE_SOURCE = "FortiGate";
export type FortigateImportOptions = FirewallImportOptions;

const SIGNATURE = /\blogid="?\d{10}"?/;
const HAS_TYPE = /\btype="?[a-z-]+"?/;
const HAS_DEVICE = /\b(?:devname|devid)=/;

// A FortiGate line carries a 10-digit logid, a type and a device name/id — together unique to FortiOS.
export function looksLikeFortigateLine(line: string): boolean {
  return SIGNATURE.test(line) && HAS_TYPE.test(line) && HAS_DEVICE.test(line);
}

// True when at least half of the first 50 non-blank lines are FortiGate lines (min 1 for a tiny excerpt).
export function looksLikeFortigate(text: string): boolean {
  const lines = text
    .split(/\r?\n/, 200)
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 50);
  if (!lines.length) return false;
  const hits = lines.filter(looksLikeFortigateLine).length;
  return hits >= 1 && hits >= lines.length * 0.5;
}

const KV_RE = /([A-Za-z_][\w-]*)=("((?:[^"\\]|\\.)*)"|[^\s"]*)/g;

// key=value pairs of one line. Quoted values may hold spaces and \" escapes.
export function parseFortigateKv(line: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of line.matchAll(KV_RE)) {
    out[m[1]] = m[3] !== undefined ? m[3].replace(/\\(.)/g, "$1") : m[2];
  }
  return out;
}

function epochMs(raw: string | undefined): number | undefined {
  if (!raw || !/^\d{10,19}$/.test(raw)) return undefined;
  // Scale by digit count on the STRING: a nanosecond value exceeds Number's exact range.
  const ms = raw.length >= 13 ? Number(raw.slice(0, 13)) : Number(raw) * 1000;
  return Number.isFinite(ms) ? ms : undefined;
}

function fortigateTime(kv: Record<string, string>): string {
  const ms = epochMs(kv.eventtime);
  if (ms !== undefined) return new Date(ms).toISOString();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(kv.date ?? "") || !/^\d{2}:\d{2}:\d{2}$/.test(kv.time ?? "")) return "";
  const tz = /^([+-])(\d{2}):?(\d{2})$/.exec(kv.tz ?? "");
  const offset = tz ? `${tz[1]}${tz[2]}:${tz[3]}` : "Z";
  const t = Date.parse(`${kv.date}T${kv.time}${offset}`);
  return Number.isNaN(t) ? "" : new Date(t).toISOString();
}

const VPN_FAIL = new Set(["ssl-login-fail"]);
const VPN_SUCCESS = new Set(["tunnel-up", "ssl-login-success"]);
const DENY_ACTIONS = /^(?:deny|blocked|block|drop|dropped|reject)$/i;

interface Ctx {
  kv: Record<string, string>;
  ts: string;
  gateway: string;
  lineNo: number;
  sink: Map<string, SiemIoc>;
}

function logon(c: Ctx, outcome: "success" | "failed", ip: string, mechanism: string): MappedLine | null {
  const user = (c.kv.user ?? "").trim();
  if (!user || user === "N/A") return null;
  const event = vpnLogonEvent(
    {
      importer: "fortigate",
      source: FORTIGATE_SOURCE,
      timestamp: c.ts,
      user,
      remoteIp: ip,
      gateway: c.gateway,
      outcome,
      mechanism,
      detail: oneLine(c.kv.reason || c.kv.logdesc || "").slice(0, 80),
      locator: `line:${c.lineNo}`,
    },
    c.sink,
  );
  return { event, ...(ip ? { auth: { result: outcome === "success" ? "accepted" : "failed", ip } } : {}) };
}

function authRow(c: Ctx): MappedLine | null {
  const { kv } = c;
  const action = (kv.action ?? "").toLowerCase();
  if (kv.subtype === "vpn" && VPN_FAIL.has(action))
    return logon(c, "failed", ipOrEmpty(kv.remip), kv.tunneltype || "ssl-vpn");
  if (kv.subtype === "vpn" && VPN_SUCCESS.has(action))
    return logon(c, "success", ipOrEmpty(kv.remip), kv.tunneltype || "ssl-vpn");
  if ((action === "login" || action === "authentication") && kv.status) {
    const status = kv.status.toLowerCase();
    const outcome = status === "success" ? "success" : /fail/.test(status) ? "failed" : null;
    if (!outcome) return null;
    const mech = kv.subtype === "system" ? `admin ${kv.method || "login"}` : `${kv.subtype || "user"} auth`;
    return logon(c, outcome, ipOrEmpty(kv.srcip || kv.remip), mech);
  }
  return null;
}

function trafficRow(c: Ctx): MappedEvent {
  const { kv } = c;
  const flow = {
    srcIp: ipOrEmpty(kv.srcip),
    srcPort: toPort(kv.srcport),
    dstIp: ipOrEmpty(kv.dstip),
    dstPort: toPort(kv.dstport),
  };
  const action = kv.action || "unknown";
  const svc = kv.service ? ` ${kv.service}` : kv.proto ? ` proto ${kv.proto}` : "";
  const bytes =
    kv.sentbyte || kv.rcvdbyte ? ` (sent ${kv.sentbyte || 0}b, received ${kv.rcvdbyte || 0}b)` : "";
  const policy = kv.policyid ? ` policy ${kv.policyid}` : "";
  const user = kv.user ? ` user ${kv.user}` : "";
  // A session a UTM profile blocked is logged `action=close utmaction=block`: a block, like a deny.
  // Anything else outside the deny list (allowed, closed, unknown) is Info and adds no IOC (#3296).
  const utmBlock = /^block$/i.test(kv.utmaction ?? "");
  const severity: Severity = DENY_ACTIONS.test(action) || utmBlock ? "Low" : "Info";
  const sink = severity === "Info" ? null : c.sink;
  const blockNote = utmBlock ? " (UTM block)" : "";
  const description =
    `FortiGate traffic${svc} ${flowText(flow, sink)} ${action}${blockNote}${policy}${user}${bytes} @ ${c.gateway}`.slice(
      0,
      600,
    );
  return {
    timestamp: c.ts,
    description,
    severity,
    mitre: [],
    aggKey: boundedAggKey(
      `fortigate|traffic|${c.gateway}|${flow.srcIp}|${flow.dstIp}|${flow.dstPort ?? ""}|${kv.proto ?? ""}|${action}${utmBlock ? "|utm-block" : ""}`.toLowerCase(),
    ),
    sources: [FORTIGATE_SOURCE],
    asset: c.gateway,
    ...(flow.srcIp ? { srcIp: flow.srcIp } : {}),
    ...(flow.dstIp ? { dstIp: flow.dstIp } : {}),
    ...(flow.dstPort ? { port: flow.dstPort } : {}),
    ...viewFieldsOf({ protocol: protocolName(kv.proto), action: kv.action }),
  };
}

// A web-filter row for a category the profile allows (`eventtype=ftgd_allow`, action passthrough) is
// permitted browsing, not a detection — the same as allowed traffic, so it adds no IOC (#3296).
const isPermittedWebfilter = (kv: Record<string, string>): boolean =>
  (kv.subtype ?? "").toLowerCase() === "webfilter" && (kv.eventtype ?? "").toLowerCase() === "ftgd_allow";

function utmRow(c: Ctx): MappedEvent {
  const { kv } = c;
  const severity = kv.severity ? deviceSeverity(kv.severity) : deviceSeverity(kv.level, "Low");
  const { attack, virus, url, app: application, msg, logdesc } = kv;
  const what = attack || virus || url || application || msg || logdesc || "";
  const flow = {
    srcIp: ipOrEmpty(kv.srcip),
    srcPort: toPort(kv.srcport),
    dstIp: ipOrEmpty(kv.dstip),
    dstPort: toPort(kv.dstport),
  };
  const description = oneLine(
    `FortiGate ${kv.subtype || "utm"}: ${what} ${flowText(flow, isPermittedWebfilter(kv) ? null : c.sink)} action ${kv.action || "?"} @ ${c.gateway}`,
  ).slice(0, 600);
  return {
    timestamp: c.ts,
    description,
    severity,
    mitre: [],
    aggKey: boundedAggKey(
      `fortigate|utm|${c.gateway}|${kv.subtype}|${what}|${flow.srcIp}|${flow.dstIp}|${kv.action}`.toLowerCase(),
    ),
    sources: [FORTIGATE_SOURCE],
    asset: c.gateway,
    ...(flow.srcIp ? { srcIp: flow.srcIp } : {}),
    ...(flow.dstIp ? { dstIp: flow.dstIp } : {}),
    ...(flow.dstPort ? { port: flow.dstPort } : {}),
    ...viewFieldsOf({ protocol: protocolName(kv.proto), action: kv.action }),
  };
}

function otherEventRow(c: Ctx): MappedEvent {
  const { kv } = c;
  const text = oneLine(`${kv.logdesc || ""}${kv.msg ? `: ${kv.msg}` : ""}`).slice(0, 400);
  return {
    timestamp: c.ts,
    description: `FortiGate ${kv.type || "event"}/${kv.subtype || "-"}: ${text} @ ${c.gateway}`.slice(0, 600),
    severity: "Info",
    mitre: [],
    aggKey: boundedAggKey(
      `fortigate|event|${c.gateway}|${kv.logid}|${text.replace(/\d+/g, "#")}`.toLowerCase(),
    ),
    sources: [FORTIGATE_SOURCE],
    asset: c.gateway,
  };
}

// Map one FortiGate line, or null when it is not one.
export function mapFortigateLine(
  line: string,
  lineNo: number,
  sink: Map<string, SiemIoc>,
): MappedLine | null {
  if (!looksLikeFortigateLine(line)) return null;
  const kv = parseFortigateKv(line);
  const c: Ctx = { kv, ts: fortigateTime(kv), gateway: kv.devname || kv.devid || "FortiGate", lineNo, sink };
  const type = (kv.type ?? "").toLowerCase();
  if (type === "traffic") return { event: trafficRow(c) };
  if (type === "utm")
    return isPermittedWebfilter(kv) ? { event: utmRow(c) } : { event: utmRow(c), threat: true };
  return authRow(c) ?? { event: otherEventRow(c) };
}

const accumulator = (opts: FortigateImportOptions) =>
  createFirewallAccumulator(opts, "fortigate", mapFortigateLine, "FortiGate", FORTIGATE_SOURCE);

// Parse a FortiGate export into the shared SIEM result shape (aggregated + capped). Pure, no AI.
export function parseFortigateLog(text: string, opts: FortigateImportOptions = {}): SiemParseResult {
  return feedLines(text, accumulator(opts));
}

// parseFortigateLog for the import route: yields, reports progress, honours cancellation.
export function parseFortigateLogProgress(
  text: string,
  opts: FortigateImportOptions = {},
  onProgress?: (done: number, total: number) => void | Promise<void>,
  signal?: AbortSignal,
): Promise<SiemParseResult> {
  return feedLinesProgress(text, accumulator(opts), onProgress, signal);
}
