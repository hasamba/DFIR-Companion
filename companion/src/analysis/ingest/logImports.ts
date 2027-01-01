import { overCapNote } from "./overCapNote.js";
import { sigmaImportNote } from "../sigmaImportGrade.js";
import { parseAuditdLogGated, type AuditdImportOptions } from "../auditdImport.js";
import { parseShellHistoryFile, userFromHistoryFilename } from "../bashHistoryImport.js";
import { isPsHistoryFile } from "../psConsoleHistory.js";
import { CISCO_ASA_SOURCE, parseCiscoAsaLogGated, type CiscoAsaImportOptions } from "../ciscoAsaImport.js";
import {
  COMBINED_LOG_SOURCE,
  parseCombinedLogGated,
  type CombinedLogImportOptions,
} from "../combinedLogImport.js";
import { parseDiskImageLog } from "../diskImageAcquisitionLog.js";
import { stampLabelAddresses } from "../labelAddressStamp.js";
import { parseJournaldGated, type JournaldImportOptions } from "../journaldImport.js";
import { deltaSchema } from "../responseSchema.js";
import { applySeverityFloor } from "../severityFloor.js";
import { resolveExtractedFrom } from "../siemImport.js";

import { type InvestigationState, type Severity } from "../stateTypes.js";
import { parseSysdigGated, type SysdigImportOptions } from "../sysdigImport.js";
import {
  SENTINEL_SYSLOG_SOURCE,
  parseSentinelLinux,
  type SentinelLinuxImportOptions,
} from "../sentinelLinuxImport.js";
import { SYSLOG_SOURCE, parseSyslogProgress, type SyslogImportOptions } from "../syslogImport.js";
import { pickImportYear } from "../timeYearClamp.js";
import { describeFloor } from "./floorNote.js";
import { stampKapeHost } from "../kapeHost.js";
import { noteEmptyImport, noteParsed, abortIfCancelled, mergeAndSaveDelta } from "./importState.js";
import type { ImportContext } from "./importContext.js";
import { cloudRecordNote, recordCloudRecordDebug, settleCloudRecords } from "./cloudRecordIngest.js";
import {
  finishLedgerPlan,
  ledgerClauses,
  ledgerOpt,
  planLogRecords,
  saveAndSettle,
} from "./logRecordIngest.js";
import { legacyOverlapNote } from "./logOverlapNotice.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import { commitAndSettle } from "./siemLedgerIngest.js";
import { hostNote } from "../importHosts.js";

/**
 * Line-oriented host and appliance logs, where each record is one line of text.
 *
 * Moved from AnalysisPipeline (#384). Each of these was a method; each is now a free function
 * taking an ImportContext, which is the small set of collaborators an importer is allowed to use.
 * The pipeline keeps a one-line delegation per importer, so callers are unchanged.
 */

// Import a shell history file (.bash_history / .zsh_history / … / PowerShell ConsoleHost_history.txt,
// whose lines are graded like transcript commands too, #4220). Deterministic host-triage: one forensic event per command at the artifact's own time (bash HISTTIMEFORMAT
// `#<epoch>` / zsh extended history), Info by default with a conservative tradecraft bump. The
// account is derived from the filename and shown in each event.
export async function importBashHistory(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "b3") so ids never collide
    importedAt: string;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
  },
): Promise<InvestigationState> {
  const user = userFromHistoryFilename(opts.label);
  const parsedRaw = parseShellHistoryFile(text, {
    user,
    powershell: isPsHistoryFile(opts.label),
    debug: opts.debug,
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Shell history", parsed.total);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["Shell history"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Shell history import${user ? ` (${user})` : ""}: ${parsed.events.length} command(s) from ${parsed.total} line(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug),
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return ctx.withStateLock(caseId, async () => {
    const state = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return state;
  });
}

const shortName = (host: string): string => host.toLowerCase().split(".")[0];

/**
 * An IIS log names its server by the short name only. When the analyst declared that same server by its
 * full name, the declared name is the better one: the rows give up theirs, and take it. A log that names
 * any other machine keeps every name it wrote.
 */
function withoutShortNameOf<T extends { asset?: string }>(events: readonly T[], declared: string): T[] {
  const named = events.filter((e) => e.asset);
  const same = named.every((e) => shortName(e.asset ?? "") === shortName(declared));
  return named.length && same ? events.map((e) => ({ ...e, asset: undefined })) : [...events];
}

// Import a web access log: Apache/Nginx/Squid combined (web server or forward-proxy) or IIS W3C. Deterministic
// (no AI): raw web/proxy telemetry, Info by default with a conservative bump only for an
// access-denied response; git smart-HTTP clone/push tagged T1213. See combinedLogImport.ts.
export async function importCombinedLog(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    combinedLog?: CombinedLogImportOptions;
    minSeverity?: Severity;
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
    assetHost?: string; // the analyst-declared web server (#3921): an access log never names its own
  },
): Promise<InvestigationState> {
  // One Sigma snapshot for this whole import, taken before parsing (#2203).
  const sigma = ctx.opts.sigmaGrader?.snapshot();
  // #3361: requests are classified against the case's record ledger before they are aggregated.
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseCombinedLogGated(text, {
    ...opts.combinedLog,
    debug: opts.debug,
    sigma,
    ...ledgerOpt(ledgerPlan),
  });
  // A combined-log line names no server, so the declared host is the only host these rows have
  // (#3921): without it the Web Data Exposure panel, which reads requests per web-server host,
  // sees none of them. The row says the host was declared, the same note a KAPE row carries.
  const floored = applySeverityFloor(parsedRaw.events, opts.minSeverity);
  const hosted = opts.assetHost
    ? stampKapeHost(withoutShortNameOf(floored, opts.assetHost), { host: opts.assetHost, basis: "declared" })
    : floored;
  const parsed = { ...parsedRaw, events: hosted };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  const { result: plan, dedupNote } = finishLedgerPlan(ledgerPlan, opts.debug);
  const unreadNote = parsedRaw.unreadLines ? `${parsedRaw.unreadLines} line(s) could not be read` : "";
  if (parsed.events.length === 0 && parsed.iocs.length === 0) {
    const detail = [unreadNote, dedupNote].filter(Boolean).join("; ") || undefined;
    return noteEmptyImport(ctx, caseId, opts, "Web/proxy access-log", parsed.total, detail);
  }
  const clauses = await ledgerClauses(ctx, caseId, "combined-log", dedupNote, parsed.events);

  const eventIdByAggKey = new Map<string, string>();
  const forensicEvents = parsed.events.map((e, i) => {
    const { aggKey, ...rest } = e;
    const id = `${opts.idPrefix}e${i + 1}`;
    if (aggKey) eventIdByAggKey.set(aggKey, id);
    return { ...rest, id, sources: rest.sources?.length ? rest.sources : [COMBINED_LOG_SOURCE] };
  });
  const raw = {
    findings: [],
    iocs: resolveExtractedFrom(parsed.iocs, eventIdByAggKey).map((c, i) => ({
      id: `${opts.idPrefix}i${i + 1}`,
      type: c.type,
      value: c.value,
      ...(c.extractedFrom ? { extractedFrom: c.extractedFrom } : {}),
    })),
    mitreTechniques: [],
    forensicEvents,
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Web/proxy access-log import (${parsed.format}): ${parsed.events.length} request(s) from ${parsed.total} line(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      sigmaImportNote(sigma, parsedRaw.sigmaRowsMatched) +
      (parsedRaw.sigmaPack
        ? ` (${parsedRaw.sigmaPack.sourceId === "web-proxy" ? "proxy" : "web server"} rules — ${parsedRaw.sigmaPack.reason})`
        : "") +
      (unreadNote ? `, ${unreadNote}` : "") +
      clauses,
    summary: "",
  };
  return saveAndSettle(ctx, caseId, deltaSchema.parse(raw), plan, parsed.events, opts);
}

// Import a Cisco ASA firewall syslog export. Deterministic (no AI): Built/Teardown telemetry
// stays Info, an explicit Deny bumps to Low, dynamic-NAT-translation noise is dropped,
// year-less timestamps are re-anchored by the mergeDelta year-clamp (a stated year is kept).
// See ciscoAsaImport.ts.
export async function importCiscoAsa(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    ciscoAsa?: CiscoAsaImportOptions;
    minSeverity?: Severity;
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
  },
): Promise<InvestigationState> {
  // Year-less BSD-style timestamps default to the CURRENT calendar year unless the case already has
  // an established dominant year to anchor onto — see pickImportYear (a big year-less import can
  // outweigh clampOutlierYears' post-hoc ≥90% minority-outlier guard).
  const priorState = await ctx.opts.stateStore.load(caseId).catch(() => null);
  const assumeYear = opts.ciscoAsa?.assumeYear ?? pickImportYear(priorState?.forensicTimeline ?? []);
  // Dedup against the case's record ledger before aggregation (#3294); settled after the save.
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseCiscoAsaLogGated(text, {
    ...opts.ciscoAsa,
    debug: opts.debug,
    ...(assumeYear !== undefined ? { assumeYear } : {}),
    ...(ledgerPlan.ledger ? { recordLedger: ledgerPlan.ledger } : {}),
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  const plan = ledgerPlan.result();
  recordCloudRecordDebug(plan, opts.debug);
  const dedupNote = cloudRecordNote(plan);
  const unreadNote = [
    parsedRaw.unreadLines ? `${parsedRaw.unreadLines} line(s) could not be read` : "",
    parsedRaw.undatedLines ? `${parsedRaw.undatedLines} line(s) have no readable date` : "",
  ]
    .filter(Boolean)
    .join(", ");
  if (parsed.events.length === 0 && parsed.iocs.length === 0) {
    const gap = [unreadNote, dedupNote].filter(Boolean).join("; ") || undefined;
    return noteEmptyImport(ctx, caseId, opts, "Cisco ASA", parsed.total, gap);
  }
  const overlapNote = await legacyOverlapNote(ctx, caseId, "asa", parsed.events);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [CISCO_ASA_SOURCE],
      // Per line, from the parser: only a line with no year of its own got `assumeYear`, and only such
      // an event may be moved by the merge's year-clamp (#739, #4433).
      ...yearStatement(e),
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Cisco ASA import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} line(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      (unreadNote ? `, ${unreadNote}` : "") +
      (dedupNote ? `, ${dedupNote}` : "") +
      (overlapNote ? `; ${overlapNote}` : ""),
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  const state = await ctx.withStateLock(caseId, async () => {
    const saved = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return saved;
  });
  await settleCloudRecords(ctx, caseId, plan, opts, parsed.events, opts.debug);
  return state;
}

// What these parsers say about a row's year. A dated line STATES it (false), which the merge keeps apart
// from a source that says nothing (#4440). An undated row states none.
const yearStatement = (e: { yearInferred?: boolean; timestamp: string }): { yearInferred?: boolean } =>
  e.yearInferred ? { yearInferred: true } : e.timestamp ? { yearInferred: false } : {};

// Import a plain Linux/Unix syslog export (RFC 5424 / RFC 3164). Deterministic (no AI): host
// telemetry stays Info, an auth-failure or crit/alert/emerg PRI bumps to Low, the host is carried
// as the event's asset, RFC-3164 year-less timestamps are re-anchored by the mergeDelta year-clamp.
// See syslogImport.ts.
export async function importSyslog(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    syslog?: SyslogImportOptions;
    minSeverity?: Severity;
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
    onParseProgress?: (done: number, total: number, detail?: string) => void | Promise<void>;
    signal?: AbortSignal;
  },
): Promise<InvestigationState> {
  // Year-less BSD-style timestamps default to the CURRENT calendar year unless the case already has
  // an established dominant year to anchor onto — see pickImportYear (a big year-less import can
  // outweigh clampOutlierYears' post-hoc ≥90% minority-outlier guard).
  const priorState = await ctx.opts.stateStore.load(caseId).catch(() => null);
  const assumeYear = opts.syslog?.assumeYear ?? pickImportYear(priorState?.forensicTimeline ?? []);
  // Dedup against the case's record ledger as the lines stream (#3294); settled after the save.
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseSyslogProgress(
    text,
    {
      ...opts.syslog,
      ...(assumeYear !== undefined ? { assumeYear } : {}),
      debug: opts.debug,
      ...(ledgerPlan.ledger ? { recordLedger: ledgerPlan.ledger } : {}),
    },
    (done, total) => opts.onParseProgress?.(done, total, "reading syslog lines"),
    opts.signal,
  );
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  const plan = ledgerPlan.result();
  recordCloudRecordDebug(plan, opts.debug);
  const dedupNote = cloudRecordNote(plan);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Syslog", parsed.total, dedupNote || undefined);
  const overlapNote = await legacyOverlapNote(ctx, caseId, "syslog", parsed.events, opts.signal);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) =>
      stampLabelAddresses({
        ...e,
        id: `${opts.idPrefix}e${i + 1}`,
        sources: e.sources?.length ? e.sources : [SYSLOG_SOURCE],
        // Per PARSED LINE, carried up from syslogImport: RFC 3164 is year-less and its year came from
        // `assumeYear` above, while RFC 5424 carries a full RFC 3339 stamp and is recorded evidence.
        // One export mixes both framings, so marking the whole file would hand the merge's year-clamp
        // permission to rewrite real timestamps — the #739 defect, in a second place.
        ...yearStatement(e),
      }),
    ),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Syslog import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} line(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      (dedupNote ? `, ${dedupNote}` : "") +
      (overlapNote ? `; ${overlapNote}` : ""),
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  const state = await ctx.withStateLock(caseId, async () => {
    const saved = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return saved;
  });
  await settleCloudRecords(ctx, caseId, plan, opts, parsed.events, opts.debug);
  return state;
}

// Import Linux telemetry exported from Microsoft Sentinel / Log Analytics (#2098): `Syslog` rows are
// unwrapped and routed to the Sysmon XML, auditd (AUOMS) or syslog parser; `VMConnection` rows become
// Low network-flow events. Deterministic (no AI call).
export async function importSentinelLinux(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    sentinellinux?: SentinelLinuxImportOptions;
    minSeverity?: Severity;
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder;
  },
): Promise<InvestigationState> {
  const parsedRaw = parseSentinelLinux(text, { ...opts.sentinellinux, debug: opts.debug });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Sentinel Linux", parsed.total);

  const delta = deltaSchema.parse({
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) =>
      stampLabelAddresses({
        ...e,
        id: `${opts.idPrefix}e${i + 1}`,
        sources: e.sources?.length ? e.sources : [SENTINEL_SYSLOG_SOURCE],
        ...yearStatement(e), // every time here comes from the export, with its year (#4440)
      }),
    ),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Sentinel Linux import: ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      `, ${parsed.iocs.length} IOC(s)` +
      hostNote(parsed),
    summary: "",
  });

  return ctx.withStateLock(caseId, async () => {
    const state = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return state;
  });
}

/** What the import note says about the local times of `ausearch -i` and `aureport` (#4237, #4255). */
function auditClockNote({ localClock, untimed }: { localClock: boolean; untimed: number }): string {
  return (
    (localClock
      ? "; record times are the local clock of the computer that printed the export, read as UTC"
      : "") +
    (untimed
      ? `; ${untimed} record(s) have no time: the date could not be read, or the file does not show ` +
        "whether the day or the month comes first. " +
        "Export with `ausearch --raw` for exact times"
      : "")
  );
}

// Import a Linux auditd log (raw audit.log / `ausearch` record format, or an `aureport` table).
// Deterministic (no AI call): records sharing a serial collapse into one logical event, mapped
// to severity/MITRE by record type (logins, account/group mgmt, sudo, SELinux denials, audit-config
// tampering), bumped on a failed auth or a suspicious command. Read at the audit() epoch. Tagged auditd.
export async function importAuditd(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "ad3") so ids never collide
    importedAt: string;
    auditd?: AuditdImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseAuditdLogGated(text, {
    ...opts.auditd,
    debug: opts.debug,
    ...ledgerOpt(ledgerPlan),
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  const { result: plan, dedupNote } = finishLedgerPlan(ledgerPlan, opts.debug);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "auditd", parsed.total, dedupNote || undefined);
  const clauses = await ledgerClauses(ctx, caseId, "auditd", dedupNote, parsed.events);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    // A refused sign-in of an aureport table has its addresses on the row, with no envelope (#4194).
    forensicEvents: parsed.events.map((e, i) =>
      stampLabelAddresses({
        ...e,
        id: `${opts.idPrefix}e${i + 1}`,
        sources: e.sources?.length ? e.sources : ["auditd"],
      }),
    ),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `auditd import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      `, ${parsed.iocs.length} IOC(s)` +
      hostNote(parsed) +
      auditClockNote(parsed) +
      clauses,
    summary: "",
  };
  return commitAndSettle(ctx, caseId, deltaSchema.parse(raw), plan, parsed.events, opts);
}

// Import a systemd-journald structured log (`journalctl -o json` / `-o json-pretty`). Deterministic
// (no AI call): each entry is read at its own time (_SOURCE/__REALTIME µs epoch), severity derived
// from PRIORITY then bumped from the message (sshd auth, sudo, useradd, kernel), with IOCs scraped
// from _EXE/_COMM and the MESSAGE. Tagged journald.
export async function importJournald(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "jd3") so ids never collide
    importedAt: string;
    journald?: JournaldImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseJournaldGated(text, {
    ...opts.journald,
    debug: opts.debug,
    ...ledgerOpt(ledgerPlan),
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  const { result: plan, dedupNote } = finishLedgerPlan(ledgerPlan, opts.debug);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "journald", parsed.total, dedupNote || undefined);
  const clauses = await ledgerClauses(ctx, caseId, "journald", dedupNote, parsed.events);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) =>
      stampLabelAddresses({
        ...e,
        id: `${opts.idPrefix}e${i + 1}`,
        sources: e.sources?.length ? e.sources : ["journald"],
      }),
    ),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `journald import: ${parsed.events.length} event(s) from ${parsed.total} entr(y/ies)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      `, ${parsed.iocs.length} IOC(s)` +
      hostNote(parsed) +
      clauses,
    summary: "",
  };
  return commitAndSettle(ctx, caseId, deltaSchema.parse(raw), plan, parsed.events, opts);
}

// Import a sysdig / Falco export (Falco alert JSON and/or sysdig `-j` event JSON). Deterministic
// (no AI call): Falco rule hits are the DETECTIONS (verdict-first: priority → severity, tags →
// MITRE) and surface on the timeline; raw sysdig syscall events are telemetry → Info evidence;
// both contribute proc/file/network IOCs. Tagged Falco / sysdig.
export async function importSysdig(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "sd3") so ids never collide
    importedAt: string;
    sysdig?: SysdigImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  // #3361: Falco hits and syscall events are classified against the case's record ledger first.
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseSysdigGated(text, {
    ...opts.sysdig,
    debug: opts.debug,
    ...ledgerOpt(ledgerPlan),
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  const { result: plan, dedupNote } = finishLedgerPlan(ledgerPlan, opts.debug);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "sysdig/Falco", parsed.total, dedupNote || undefined);
  // Falco and sysdig rows carry different source labels, so the old-import notice asks for each.
  const clauses =
    (await ledgerClauses(ctx, caseId, "sysdig", dedupNote, parsed.events)) +
    (await ledgerClauses(ctx, caseId, "falco", "", parsed.events));

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["sysdig"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `sysdig/Falco import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      (parsed.alerts > 0 ? `, ${parsed.alerts} Falco alert(s)` : "") +
      overCapNote(parsed, opts.debug) +
      `, ${parsed.iocs.length} IOC(s)` +
      hostNote(parsed) +
      clauses,
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  const state = await ctx.withStateLock(caseId, async () => {
    abortIfCancelled(opts.signal);
    const saved = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return saved;
  });
  await settleCloudRecords(ctx, caseId, plan, opts, parsed.events, opts.debug);
  return state;
}

// Import a full-disk-imaging tool's own acquisition/verification log (FTK Imager's `.txt`
// sidecar, or dc3dd's own `log=`/`hlog=` output, #1102). Deterministic (no AI call): one Info/
// Medium/High summary event per log, disclosing the tool's own hash-verification outcome and any
// detected read errors — never wired into refutationGate.ts (canonicalDiskImage.ts's own basis).
export async function importDiskImageLog(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    minSeverity?: Severity;
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
  },
): Promise<InvestigationState> {
  const parsedRaw = parseDiskImageLog(text);
  if (!parsedRaw) {
    opts.debug?.fallback("layout_not_recognized");
    return noteEmptyImport(ctx, caseId, opts, "disk-image-log", 0);
  }
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0) return noteEmptyImport(ctx, caseId, opts, parsed.artifact, parsed.total);

  const raw = {
    findings: [],
    iocs: [],
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [parsed.artifact],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: `${parsed.artifact} import: ${parsed.kept} event(s) from ${parsed.total} log(s)`,
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return ctx.withStateLock(caseId, async () => {
    const state = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return state;
  });
}
