// The streaming accumulator both firewall parsers (FortiGate, PAN-OS / GlobalProtect, #3237) feed one
// line at a time, and the line walkers that drive it. Lifted out of firewallVpn.ts, which holds the
// row shapes, when the record ledger gate (#3294) was added here.
//
// Every row streams into the shared aggregator except successful log-ins, which are held until the
// whole file is read because the brute-force correlation may rewrite them. A failure contributes only
// {ms, ip}. Memory is the distinct-key set plus the success buffer — never the row count.
//
// RECORD LEDGER (#3294). With a ledger, each line is mapped, then buffered with its identity
// (logRecordIdentity.ts) until a batch is classified (lineRecordGate.ts), and folded in file order.
// A duplicate — a record the case already holds from an earlier import — adds nothing to any group's
// count, times or IOCs. It still feeds the brute-force correlation, so a success in this file that
// follows failures known only from an earlier one is still promoted; a held success that is itself a
// duplicate is never emitted again.

import { boundedAggKey } from "./aggKey.js";
import { SEVERITY_RANK, type Severity } from "./stateTypes.js";
import { createEventAggregator, maxEventsDefault } from "./eventAggregate.js";
import { createSiemDebugTally } from "./siemImportDebug.js";
import { mergeRowIocs, oneLine, type MappedEvent, type SiemIoc, type SiemParseResult } from "./siemImport.js";
import { markSshBruteForce, type SshAuthEvent } from "./sshBruteForce.js";
import { throwIfImportAborted } from "./siemBuildProgress.js";
import { HELD_SIGN_INS_MAX, withCallerRows } from "./signInCallerRows.js";
import { mapSyslogLine } from "./syslogImport.js";
import { withSourceArtifactHash } from "./canonicalArtifactHash.js";
import { createLineIdentifier } from "./logRecordIdentity.js";
import { createLineGate, stampLineRow } from "./lineRecordGate.js";
import type { CloudRecordIdentity } from "./cloudRecordIdentity.js";
import type { RecordVerdict } from "./cloudRecordStore.js";
import type { FirewallImporterId, FirewallImportOptions, MappedLine } from "./firewallVpn.js";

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
    aggKey: boundedAggKey(`${source}|unrecognised|${text.replace(/\d+/g, "#")}`.toLowerCase()),
    sources: [source],
  };
}

export interface FirewallAccumulator {
  line(raw: string): void;
  /** A full batch of lines waits for the ledger: await drain() before the next line. */
  readonly full: boolean;
  drain(): Promise<void>;
  finish(): SiemParseResult;
}

// One mapped line, waiting for its ledger verdict. `iocs` are its own, merged only if it is kept.
interface PendingLine {
  event: MappedEvent;
  iocs: Map<string, SiemIoc>;
  threat: boolean;
  auth?: MappedLine["auth"];
}

interface HeldSuccess {
  event: MappedEvent;
  duplicate: boolean;
}

// The IOC sink with its per-key rank (#3296). `rank` holds one number per distinct IOC, never per row.
function createRankedSink() {
  const sink = new Map<string, SiemIoc>();
  const rank = new Map<string, number>();
  const observe = (keys: readonly string[], r: number): void => {
    for (const k of keys) if (r < (rank.get(k) ?? UNRANKED + 1)) rank.set(k, r);
  };
  return {
    observe,
    absorb(iocs: Map<string, SiemIoc>, severity: Severity, threat: boolean): string[] {
      if (iocs.size === 0) return [];
      const keys = [...iocs.keys()];
      mergeRowIocs(sink, iocs);
      observe(keys, iocRank(severity, threat));
      return keys;
    },
    capped: (max: number): SiemIoc[] => capIocs(sink, rank, max),
  };
}

type LineMapper = (line: string, lineNo: number, sink: Map<string, SiemIoc>) => MappedLine | null | "skip";

export function createFirewallAccumulator(
  opts: FirewallImportOptions,
  format: FirewallImporterId,
  mapLine: LineMapper,
  bruteForceNote: string,
  source: string,
): FirewallAccumulator {
  const iocs = createRankedSink();
  const tally = createSiemDebugTally(opts.debug, opts.minSeverity);
  // Another host's ssh lines in the file follow the syslog importer's address rule (#4204).
  const agg = withCallerRows(
    tally.watch(
      createEventAggregator({
        aggregate: opts.aggregate,
        minSeverity: opts.minSeverity,
        maxEvents: opts.maxEvents ?? maxEventsDefault(),
        ...(opts.recordLedger ? { provenance: opts.recordLedger.provenance } : {}),
      }),
    ),
    { aggregate: opts.aggregate, heldRowsMax: HELD_SIGN_INS_MAX },
  );
  const held: HeldSuccess[] = [];
  const heldKeys: string[][] = [];
  const auth: SshAuthEvent<number>[] = [];
  let [total, unparsed, lineNo, duplicates] = [0, 0, 0, 0];

  const fold = (p: PendingLine, verdict?: RecordVerdict, identity?: CloudRecordIdentity): void => {
    const duplicate = verdict === "duplicate";
    if (duplicate) duplicates++;
    const event = stampLineRow(p.event, verdict, identity);
    const keys = duplicate ? [] : iocs.absorb(p.iocs, p.event.severity, p.threat);
    const ms = Date.parse(p.event.timestamp) || 0;
    if (p.auth?.result === "accepted" && p.auth.ip) {
      heldKeys.push(keys);
      auth.push({ key: held.push({ event, duplicate }) - 1, ms, ip: p.auth.ip, result: "accepted" });
      return;
    }
    if (p.auth?.ip) auth.push({ key: -1, ms, ip: p.auth.ip, result: "failed" });
    if (!duplicate) agg.add(event);
  };
  const gate = createLineGate(opts.recordLedger, fold);
  const identify = createLineIdentifier(format);

  const promoteBruteForce = (): void => {
    for (const hit of markSshBruteForce(auth)) {
      const e = held[hit.key].event;
      e.severity = "Medium";
      if (!e.mitre.includes("T1110.001")) e.mitre.push("T1110.001");
      e.description =
        `${e.description} — ${bruteForceNote} login succeeded after ${hit.failures} failed attempts from ${hit.ip} (possible brute-force success)`.slice(
          0,
          600,
        );
      e.aggKey = `${e.aggKey}|bruteforce|${hit.ip}`.slice(0, 400);
      iocs.observe(heldKeys[hit.key], iocRank("Medium", false));
    }
  };

  return {
    line(raw: string): void {
      lineNo++;
      const line = raw.trim();
      if (!line) return;
      const lineIocs = new Map<string, SiemIoc>();
      const m = mapLine(line, lineNo, lineIocs);
      if (m === "skip") return; // a header row
      total++;
      if (!m) unparsed++;
      const pending: PendingLine = m
        ? { event: m.event, iocs: lineIocs, threat: m.threat === true, ...(m.auth ? { auth: m.auth } : {}) }
        : { event: unrecognisedLine(line, source, lineIocs), iocs: lineIocs, threat: false };
      gate.push(pending, () => identify(line, pending.event.timestamp));
    },
    get full() {
      return gate.full;
    },
    drain: () => gate.drain(),
    finish(): SiemParseResult {
      promoteBruteForce();
      for (const h of held) if (!h.duplicate) agg.add(h.event);
      const { events, groups } = agg.finish();
      const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
      const dropped = Math.max(0, total - duplicates - represented);
      opts.debug?.observed("line_not_in_device_format", unparsed);
      tally.flush({ total: total - duplicates, kept: events.length, groups, dropped });
      return {
        events,
        iocs: iocs.capped(opts.maxIocs ?? 5000),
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

// Walk text line by line with an indexOf cursor (never an all-lines array). Ungated callers only:
// a ledger needs the async walker below.
export function feedLines(text: string, acc: FirewallAccumulator): SiemParseResult {
  let cursor = 0;
  while (cursor <= text.length) {
    const nl = text.indexOf("\n", cursor);
    const end = nl === -1 ? text.length : nl;
    acc.line(text.slice(cursor, end));
    cursor = end + 1;
  }
  return withSourceArtifactHash(acc.finish(), text);
}

const CHUNK_LINES = 5000;

// feedLines for the import route: yields to the event loop every CHUNK_LINES lines, reports
// progress, honours the job's AbortSignal (same contract as parseSyslogProgress), and lets the
// record ledger classify each full batch before the next line.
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
    if (acc.full) await acc.drain();
    if (++scanned % CHUNK_LINES === 0) {
      await onProgress?.(scanned, Math.max(scanned, approxTotal));
      await new Promise<void>((resolve) => setImmediate(resolve));
      throwIfImportAborted(signal);
    }
  }
  await acc.drain();
  await onProgress?.(scanned, scanned);
  throwIfImportAborted(signal);
  return withSourceArtifactHash(acc.finish(), text);
}
