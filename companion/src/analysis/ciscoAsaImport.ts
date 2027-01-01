// Deterministic importer for Cisco ASA firewall syslog — the classic BSD-syslog-framed
// `%ASA-<level>-<msgid>` message format:
//
//   <166>May 14 19:00:02 fw01 %ASA-6-302013: Built outbound TCP connection 1182983 for
//     inside:10.30.20.30/42449 (45.62.114.1/34951) to outside:13.107.6.157/443 (13.107.6.157/443)
//   <164>May 14 19:02:58 fw01 %ASA-4-106023: Deny tcp src inside:10.30.10.27/60228
//     dst outside:42.5.45.223/23 by access-group "inside_access_in" [0xa9d4, 0xa8e5]
//
// A firewall's Built/Teardown log is telemetry, not a detection feed (mirrors Zeek conn.json /
// the ECAR FLOW/CONNECT events) — so severity is Info by default. The one message ASA itself
// grades as noteworthy, an explicit Deny, is bumped to Low: a block is prevention, not confirmed
// compromise, but still worth surfacing — see the branch-office benchmark, where blanket-demoting
// denies would have hidden a real lateral port-scan that manifested AS denied connections.
// Dynamic-NAT-translation messages (305011/305012) carry NO destination IP — only the NAT
// mapping — so they're dropped as pure noise; their paired Built/Teardown already carries the
// same source AND the real destination.
//
// The classic header carries NO YEAR (`MMM DD HH:MM:SS`); an assumed year is stamped and the
// `mergeDelta` year-clamp re-anchors it once dated evidence lands (see the branch-office benchmark's
// ASA-no-year gotcha). A header that states its year keeps it (ciscoAsaHeader.ts, #4433). PUBLIC destination IPs become IOCs (RFC1918/loopback/CGNAT
// skipped, like the Snort/ECAR importers, to keep the list tight). Pure, no AI. Reuses
// siemImport's aggregation + IOC sink.

import type { Severity } from "./stateTypes.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { recordMappedAggregation } from "./siemImportDebug.js";
import { mergeRowIocs } from "./iocSink.js";
import { createLineIdentifier } from "./logRecordIdentity.js";
import { LINE_GATE_BATCH, stampLineRow, type LineRecordLedger } from "./lineRecordGate.js";
import type { CloudRecordIdentity } from "./cloudRecordIdentity.js";
import type { RecordVerdict } from "./cloudRecordStore.js";
import {
  aggregateEvents,
  addIoc,
  cleanIp,
  isInternalIpv4,
  oneLine,
  type MappedEvent,
  type SiemIoc,
  type SiemParseResult,
  maxEventsDefault,
} from "./siemImport.js";
import { viewFieldsOf } from "./viewFields.js";
import { readAsaHeader } from "./ciscoAsaHeader.js";

export interface CiscoAsaImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  assumeYear?: number; // year stamped onto the year-less timestamps (default: current UTC year)
  debug?: ImportDebugRecorder; // #1736 — this attempt's import debug recorder
  recordLedger?: LineRecordLedger; // the case's record ledger (#3294); parseCiscoAsaLogGated only
}

export interface CiscoAsaParseResult extends SiemParseResult {
  unreadLines: number; // ASA lines whose header could not be read (not the NAT lines dropped on purpose)
  undatedLines: number; // lines kept without a time: the written date does not exist
}

export const CISCO_ASA_SOURCE = "Cisco ASA";

// "<PRI>MMM DD HH:MM:SS host %ASA-LEVEL-MSGID: message" — the PRI/host are optional-ish in
// practice (a raw `logging host` export may omit the `<PRI>` framing), but the "%ASA-#-######:"
// tag is unique enough on its own to anchor the line.
const ASA_LINE = /%ASA-\d-\d{6}:/;

// EMBLEM puts the facility in the tag. Not read; counted as unread in a file that is detected.
const ASA_EMBLEM_LINE = /%ASA-[a-z][\w-]*-\d-\d{6}:/;

// Is this text a Cisco ASA syslog export? True when a meaningful share of the first non-blank
// lines carry the `%ASA-#-######:` tag.
export function looksLikeCiscoAsa(text: string): boolean {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 50);
  if (!lines.length) return false;
  // At least one readable tag. EMBLEM lines count toward the share: a file of mostly those would
  // otherwise go to another detector, which reads its lines as something else (#4433).
  const hits = lines.filter((l) => ASA_LINE.test(l)).length;
  const emblem = lines.filter((l) => ASA_EMBLEM_LINE.test(l)).length;
  return hits >= 1 && hits + emblem >= lines.length * 0.5;
}

// The header (read by readAsaHeader), then the ASA tag and message body.
const LINE_RE = /^(.*?)%ASA-\d-(\d{6}):\s*(.*)$/;

// Any `<zone>:<ip>/<port>` token — the shared shape across "for inside:X/Y to outside:A/B",
// "src inside:X/Y dst outside:A/B", regardless of the exact phrasing per message id. The FIRST
// match is the source (always logged first by ASA), the SECOND is the destination.
const ZONE_IP_PORT = /\b[a-zA-Z][\w-]*:(\d{1,3}(?:\.\d{1,3}){3})\/(\d+)\b/g;

const DURATION_BYTES = /duration\s+(\d+:\d+:\d+)(?:\s+bytes\s+(\d+))?/i;
const PROTO_RE = /\b(TCP|UDP|ICMP)\b/i;

interface Flow {
  srcIp: string;
  srcPort?: number;
  dstIp: string;
  dstPort?: number;
}

function extractFlow(body: string): Flow | null {
  const matches = [...body.matchAll(ZONE_IP_PORT)];
  if (matches.length < 2) return null;
  const [src, dst] = matches;
  const srcIp = cleanIp(src[1]);
  const dstIp = cleanIp(dst[1]);
  if (!srcIp || !dstIp) return null;
  return {
    srcIp,
    srcPort: Number(src[2]) || undefined,
    dstIp,
    dstPort: Number(dst[2]) || undefined,
  };
}

type Action = "built" | "teardown" | "deny" | "other";

function classifyAction(body: string): Action {
  if (/^Built\b/i.test(body)) return "built";
  if (/^Teardown\b/i.test(body)) return "teardown";
  if (/^Deny\b/i.test(body)) return "deny";
  return "other";
}

// One ASA line: its event; "noise" for a NAT translation, which is dropped on purpose; "unread" for a
// line that is not ASA or whose header cannot be read.
function readAsaLine(
  line: string,
  year: number,
  sink: Map<string, SiemIoc>,
): MappedEvent | "noise" | "unread" {
  const m = LINE_RE.exec(line.trim());
  const header = m && readAsaHeader(m[1], year);
  if (!m || !header) return "unread";
  const [, , msgId, body] = m;
  const { timestamp, host, yearInferred } = header;

  // Dynamic NAT translation (305011/305012 and friends) carries only the NAT mapping, never the
  // real remote destination — its paired Built/Teardown message already has both. Pure noise.
  if (/dynamic\s+(?:TCP|UDP)\s+translation/i.test(body)) return "noise";

  const action = classifyAction(body);
  const flow = extractFlow(body);
  const proto = PROTO_RE.exec(body)?.[1]?.toUpperCase() ?? "";
  const durMatch = DURATION_BYTES.exec(body);

  if (flow?.dstIp && !isInternalIpv4(flow.dstIp)) addIoc(sink, "ip", flow.dstIp);

  const flowStr = flow
    ? ` ${flow.srcIp}${flow.srcPort ? `:${flow.srcPort}` : ""} → ${flow.dstIp}${flow.dstPort ? `:${flow.dstPort}` : ""}`
    : "";
  const verb =
    action === "built"
      ? "Built"
      : action === "teardown"
        ? "Teardown"
        : action === "deny"
          ? "Denied"
          : oneLine(body).slice(0, 60);
  const detail = durMatch ? ` (duration ${durMatch[1]}${durMatch[2] ? `, ${durMatch[2]}b` : ""})` : "";
  const at = host ? ` @ ${host}` : "";
  const description = `ASA: ${verb}${proto ? ` ${proto}` : ""} connection${flowStr}${detail}${at}`.slice(
    0,
    600,
  );
  const port = flow?.dstPort && flow.dstPort > 0 && flow.dstPort <= 65535 ? flow.dstPort : undefined;

  // A row with an assumed year is clamp-eligible, and one collapsed group shares that flag: rows with a
  // stated year, or none, are keyed apart. The yearless key is unchanged.
  const dating = !timestamp ? "|undated" : yearInferred ? "" : "|dated";

  return {
    timestamp,
    ...(yearInferred ? { yearInferred: true } : {}),
    description,
    severity: action === "deny" ? "Low" : "Info",
    mitre: [],
    // The firewall first: two of them denying the same flow are two facts.
    aggKey:
      `asa|${host}|${msgId}|${flow?.srcIp ?? ""}|${flow?.dstIp ?? ""}|${port ?? ""}${dating}`.toLowerCase(),
    sources: [CISCO_ASA_SOURCE],
    ...(flow?.srcIp ? { srcIp: flow.srcIp } : {}),
    ...(flow?.dstIp ? { dstIp: flow.dstIp } : {}),
    ...(port ? { port } : {}),
    ...viewFieldsOf({ protocol: proto, action: action === "other" ? undefined : action }),
  };
}

// Map one ASA syslog line to a forensic event (collecting IOCs), or null if it cannot be read or is
// pure NAT-translation noise with no destination IP.
export function mapCiscoAsaLine(line: string, year: number, sink: Map<string, SiemIoc>): MappedEvent | null {
  const read = readAsaLine(line, year, sink);
  return typeof read === "string" ? null : read;
}

// One ASA line, mapped, with its own IOCs (merged only if the record is kept, #3294).
interface AsaLine {
  line: string;
  event: MappedEvent;
  iocs: Map<string, SiemIoc>;
}

interface AsaLines {
  lines: AsaLine[];
  total: number;
  notAsa: number;
  noise: number;
  unread: number;
}

function mapAsaLines(text: string, year: number): AsaLines {
  const lines: AsaLine[] = [];
  let [total, notAsa, noise, unread] = [0, 0, 0, 0];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const tagged = ASA_LINE.test(line);
    if (!tagged && !ASA_EMBLEM_LINE.test(line)) {
      notAsa++;
      continue;
    }
    total++;
    const iocs = new Map<string, SiemIoc>();
    const event = tagged ? readAsaLine(line, year, iocs) : "unread";
    if (event === "noise") noise++;
    else if (event === "unread") unread++;
    else lines.push({ line, event, iocs });
  }
  return { lines, total, notAsa, noise, unread };
}

// The ledger's verdict per mapped line (#3294), classified LINE_GATE_BATCH records at a time.
async function asaVerdicts(
  lines: readonly AsaLine[],
  ledger: LineRecordLedger,
): Promise<{ identities: CloudRecordIdentity[]; verdicts: RecordVerdict[] }> {
  const identify = createLineIdentifier("asa");
  const identities = lines.map((l) => identify(l.line, l.event.timestamp));
  const verdicts: RecordVerdict[] = [];
  for (let i = 0; i < identities.length; i += LINE_GATE_BATCH)
    verdicts.push(...(await ledger.classify(identities.slice(i, i + LINE_GATE_BATCH))));
  return { identities, verdicts };
}

function finishAsa(
  mappedLines: AsaLines,
  opts: CiscoAsaImportOptions,
  gate?: { identities: CloudRecordIdentity[]; verdicts: RecordVerdict[] },
): CiscoAsaParseResult {
  const sink = new Map<string, SiemIoc>();
  const mapped: MappedEvent[] = [];
  let duplicates = 0;
  mappedLines.lines.forEach((l, i) => {
    const verdict = gate?.verdicts[i];
    if (verdict === "duplicate") return void duplicates++; // already in the case: no count, no IOC
    mergeRowIocs(sink, l.iocs);
    mapped.push(stampLineRow(l.event, verdict, gate?.identities[i]));
  });
  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(opts.recordLedger ? { provenance: opts.recordLedger.provenance } : {}),
  });
  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  opts.debug?.skipped("not_asa_line", mappedLines.notAsa);
  opts.debug?.skipped("unmapped_message", mappedLines.noise);
  opts.debug?.skipped("unreadable_line", mappedLines.unread);
  recordMappedAggregation(opts.debug, mapped, opts.minSeverity, { groups, kept: events.length });

  return {
    // The case merge folds two rows with the same time and text, and keeps the first. A row with a stated
    // year goes first, so its year is not then marked as assumed.
    events: [...events].sort((a, b) => Number(a.yearInferred ?? false) - Number(b.yearInferred ?? false)),
    iocs: [...sink.values()].slice(0, opts.maxIocs ?? 5000),
    total: mappedLines.total,
    kept: events.length,
    dropped: Math.max(0, mappedLines.total - duplicates - represented),
    groups,
    format: "cisco-asa",
    hostname: "",
    unreadLines: mappedLines.unread,
    undatedLines: mapped.filter((e) => !e.timestamp).length,
  };
}

// Parse a Cisco ASA syslog export into the shared SIEM result shape (aggregated + capped). Pure.
// Ungated: the import route uses parseCiscoAsaLogGated, which consults the case's record ledger.
export function parseCiscoAsaLog(text: string, opts: CiscoAsaImportOptions = {}): CiscoAsaParseResult {
  const { recordLedger: _ledger, ...ungated } = opts;
  return finishAsa(mapAsaLines(text, opts.assumeYear ?? new Date().getUTCFullYear()), ungated);
}

// parseCiscoAsaLog with the case's record ledger (#3294): a record an earlier import already holds
// is skipped before aggregation. Without a ledger the result is parseCiscoAsaLog's.
export async function parseCiscoAsaLogGated(
  text: string,
  opts: CiscoAsaImportOptions = {},
): Promise<CiscoAsaParseResult> {
  const mappedLines = mapAsaLines(text, opts.assumeYear ?? new Date().getUTCFullYear());
  if (!opts.recordLedger) return finishAsa(mappedLines, opts);
  return finishAsa(mappedLines, opts, await asaVerdicts(mappedLines.lines, opts.recordLedger));
}
