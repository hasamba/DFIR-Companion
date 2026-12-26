import { overCapNote } from "./overCapNote.js";
import { type ExternalImporter } from "../declarativeImporter.js";
import { parseSiemUpload } from "../elasticLinuxImport.js";
import { parseEmail, type EmailImportOptions } from "../emailImport.js";
import { parseEvtxXmlProgress } from "../evtxXmlImport.js";
import { parseIrisCase, type IrisCaseData, type IrisImportOptions } from "../irisImport.js";
import { intactTruncationNote, parseMemoryOrIntact, type MemoryImportOptions } from "../intactImport.js";
import { deltaSchema } from "../responseSchema.js";
import { parseSandboxReport, type SandboxImportOptions } from "../sandboxImport.js";
import { applySeverityFloor } from "../severityFloor.js";
import { resolveExtractedFrom, type SiemImportOptions, type SiemParseResult } from "../siemImport.js";
import { clockDisputeText } from "../siemFieldPick.js";
import { parseSocrates, type SocratesImportOptions } from "../socratesImport.js";
import { ungradedNote } from "../networkImportDecisions.js";

import { type InvestigationState, type Severity } from "../stateTypes.js";
import { parseTheHive, type TheHiveImportOptions } from "../theHiveImport.js";
import { detectTool } from "../toolDetect.js";
import { parseWazuhAlertsGated, type WazuhImportOptions } from "../wazuhImport.js";
import { YARA_SOURCE, parseYaraOutput, type YaraImportOptions } from "../yaraImport.js";
import { describeFloor } from "./floorNote.js";
import { abortIfCancelled, commitDelta, noteEmptyImport, noteParsed } from "./importState.js";
import type { ImportContext } from "./importContext.js";
import { finishLedgerPlan, ledgerClauses, ledgerOpt, planLogRecords } from "./logRecordIngest.js";
import { commitAndSettle } from "./siemLedgerIngest.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import type { ForensicEvent } from "../stateTypes.js";
import { undatedTimeNote } from "../undatedTime.js";

/**
 * Security platforms, case trackers and analysis tooling that already produced findings.
 *
 * Moved from AnalysisPipeline (#384). Each of these was a method; each is now a free function
 * taking an ImportContext, which is the small set of collaborators an importer is allowed to use.
 * The pipeline keeps a one-line delegation per importer, so callers are unchanged.
 */

// Import a SIEM / EDR JSON export (Elastic/Kibana, Splunk, an EDR console, a raw
// winlogbeat dump…). Like THOR, the mapping is DETERMINISTIC (no AI call): the
// container is unwrapped, Windows/Sysmon events get a per-EID mapping, other records
// fall back to field auto-detection, and repetitive events are aggregated. The
// detected tool name (from the filename / source) tags each event's `sources`.
export async function importSiem(
  ctx: ImportContext,
  caseId: string,
  jsonText: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "s3") so ids never collide
    importedAt: string;
    siem?: SiemImportOptions; // filtering overrides (aggregate, minSeverity, maxEvents…)
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  return commitSiemParsed(ctx, caseId, parseSiemUpload(jsonText, { ...opts.siem, debug: opts.debug }), opts);
}

/** importSiem's tail after the parse, shared with the JSON Lines file streamed from disk (#2823). */
export async function commitSiemParsed(
  ctx: ImportContext,
  caseId: string,
  parsedRaw: SiemParseResult,
  opts: Omit<Parameters<typeof importSiem>[3], "siem">,
): Promise<InvestigationState> {
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "SIEM", parsed.total);

  const source = detectTool(opts.label) ?? detectTool(parsed.format) ?? "SIEM import";
  const eventIdByAggKey = new Map<string, string>();
  const forensicEvents = parsed.events.map((e, i) => {
    const { aggKey, ...rest } = e;
    const id = `${opts.idPrefix}e${i + 1}`;
    if (aggKey) eventIdByAggKey.set(aggKey, id);
    return { ...rest, id, sources: rest.sources?.length ? rest.sources : [source] };
  });
  const raw = {
    findings: [],
    iocs: resolveExtractedFrom(parsed.iocs, eventIdByAggKey).map((c, i) => ({
      id: `${opts.idPrefix}i${i + 1}`,
      type: c.type,
      value: c.value,
      ...(c.extractedFrom ? { extractedFrom: c.extractedFrom } : {}),
      ...(c.provenance ? { provenance: c.provenance } : {}), // #1266
    })),
    mitreTechniques: [],
    forensicEvents,
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `SIEM import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      (parsed.hostname ? ` (host ${parsed.hostname})` : "") +
      (parsed.clockDisputed ? `; ${clockDisputeText(parsed.clockDisputed)}` : "") + // #2089
      undatedTimeNote(parsed.undatedTimes), // #3858
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return commitDelta(ctx, caseId, delta, opts);
}

// Run a USER-authored declarative importer (the external plugin path). Mirrors the built-in
// deterministic wrappers exactly: parse -> severity floor -> standard delta (findings/MITRE empty,
// MITRE rides inside each event) -> mergeDelta -> save -> notify. Does NOT depend on any shared-runner
// refactor of the built-ins.
export async function importDeclarative(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    importer: ExternalImporter;
    label: string;
    idPrefix: string;
    importedAt: string;
    minSeverity?: Severity;
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
    // Per-importer health (#84): fired with the raw parse stats (total/kept/dropped/format) right
    // after parsing, BEFORE the zero-events early return, so a run that legitimately produced
    // nothing still counts as a completed (not failed) run in the diagnostics table.
    onParsed?: (result: SiemParseResult) => void;
  },
): Promise<InvestigationState> {
  const parsedRaw = opts.importer.parse(text, { minSeverity: opts.minSeverity, debug: opts.debug });
  opts.onParsed?.(parsedRaw);
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, opts.importer.label, parsed.total);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [opts.importer.label],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `${opts.importer.label} import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      (parsed.hostname ? ` (host ${parsed.hostname})` : ""),
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return commitDelta(ctx, caseId, delta, opts);
}

// Import a malware-sandbox detonation report (CAPEv2 or CrowdStrike Falcon Sandbox).
// Deterministic (no AI call): the sample verdict + each behavioural signature map to events
// (severity from the report's own score/verdict, MITRE from its ATT&CK), and every
// dropped/extracted file hash + network host/domain/URL is harvested as an IOC.
export async function importSandbox(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "sb3") so ids never collide
    importedAt: string;
    sandbox?: SandboxImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  // No severity floor here: the floor gates what reaches the FORENSIC timeline, and nothing from
  // this importer does. Flooring lab rows would only thin the super-timeline copy — and a floor that
  // removed every row would have discarded the sample's registry record with them.
  // Both routes can carry a floor — the unified one as opts.minSeverity, the dedicated one inside
  // opts.sandbox — and neither may reach the parser: a Critical floor would remove every row while
  // the registry record was still written, an annotation with nothing behind it.
  const parsed = parseSandboxReport(text, { ...opts.sandbox, minSeverity: undefined, debug: opts.debug });
  noteParsed(opts.debug, parsed.total, parsed.events, parsed.events);
  if (parsed.events.length === 0 && parsed.labIntel.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Sandbox", parsed.total);

  // LAB EVIDENCE NEVER ENTERS THE FORENSIC TIMELINE (#932 item 5). A sandbox row says what the
  // FILE does in a lab, not what happened on any host. Put into the delta like every other import,
  // it would be merged, correlated by hash into a real host observation — where the more severe
  // row becomes the primary and a KAPE "file created" is suddenly described as an injection — and
  // read by the model as incident chronology at the detonation time. So the rows go straight to
  // the super-timeline (searchable, promotable, out of the model's reach), and the sample's
  // verdict reaches the model as a registry record attached to the events that carry its hash.
  const labRows: ForensicEvent[] = parsed.events.map((e, i) => ({
    ...e,
    id: `${opts.idPrefix}e${i + 1}`,
    origin: "lab",
    // Info, whatever the sandbox scored: severity here means "how serious for the INCIDENT", and a
    // lab row asserts nothing about the incident. The sandbox's own score and signature severity
    // stay in the description. It also means a promoted lab row can never trip the High-severity
    // backfill into minting an incident finding from capability evidence.
    severity: "Info",
    relatedFindingIds: [],
    sourceScreenshots: [opts.label],
    sources: e.sources?.length ? e.sources : ["Sandbox"],
  }));
  // Rows first, then the registry: a crash between the two leaves searchable rows with no tag on
  // the sighting, never a tag pointing at rows that do not exist. (The two-store write is the
  // property of every import path today; a recoverable import run is a separate change.)
  abortIfCancelled(opts.signal); // #2425: before the lab rows, which no rollback would remove
  const labRowsWritten = ctx.opts.superTimelineStore
    ? await ctx.opts.superTimelineStore.append(caseId, labRows)
    : 0;

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: [],
    labIntel: parsed.labIntel.map((r) => ({ ...r, importedAt: opts.importedAt })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Sandbox import (${parsed.format}): ${labRows.length} lab row(s) to the super-timeline` +
      (ctx.opts.superTimelineStore ? "" : " (NOT written — no super-timeline store configured)") +
      (parsed.signatures > 0 ? `, ${parsed.signatures} signature(s)` : "") +
      `, ${parsed.labIntel.length} sample record(s), ${parsed.iocs.length} IOC(s)`,
    summary: "",
  };
  void labRowsWritten;
  const delta = deltaSchema.parse(raw);

  // #2425: the append is the commit point. Rows already in the super-timeline cannot be rolled
  // back, so a Cancel that lands from here on is ignored: the registry merge, import record and
  // undo checkpoint still happen, instead of leaving untracked lab rows behind a "cancelled" note.
  return commitDelta(ctx, caseId, delta, { ...opts, signal: undefined });
}

// Import memory-forensics tool output (Volatility 3 or Rekall). Deterministic (no AI call): each
// plugin table is identified by its columns and mapped — pslist/psscan/pstree → process-tree
// events (with parent→child links), netscan/netstat → network-connection events (+ foreign IP/
// port IOCs), malfind → High injected-code events (ATT&CK T1055), cmdline → command-line events
// (bumped on LOLBin/encoded tradecraft), svcscan/modules → service/driver evidence. Tagged
// "Volatility" / "Rekall" for cross-source correlation; reads the artifact's own time.
export async function importMemory(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "mem3") so ids never collide
    importedAt: string;
    memory?: MemoryImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  const parsedRaw = parseMemoryOrIntact(text, { ...opts.memory, filename: opts.label, debug: opts.debug });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Memory", parsed.total, parsed.note);

  const tool = parsed.tool || "Volatility";
  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    // A parser may mint its OWN id: the Intact adapter derives one from the (Offset, Rule) a YARA hit
    // matched at, so the same hit arriving in both of Intact's files lands on ONE timeline row
    // instead of being double-counted (#776). Everyone else leaves it empty and gets numbered here.
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: e.id || `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [tool],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Memory import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} row(s) across ${parsed.tables} plugin(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      (parsed.injected > 0 ? `, ${parsed.injected} injected-code hit(s)` : "") +
      (parsed.connections > 0 ? `, ${parsed.connections} connection(s)` : "") +
      (parsed.yaraHits ? `, ${parsed.yaraHits} YARA hit(s)` : "") +
      overCapNote(parsed, opts.debug) +
      `, ${parsed.iocs.length} IOC(s)` +
      (parsed.truncated?.length ? ` — ${intactTruncationNote(parsed.truncated)}` : "") +
      // The export's shape — zero rows, an unread layout, diagnostic-looking text — never grades
      // and never claims a plugin completed (#933 item 12).
      (parsed.note ? ` — ${parsed.note}` : ""),
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return commitDelta(ctx, caseId, delta, opts);
}

// Import an email artifact (.eml RFC 2822, or best-effort .msg). Deterministic (no AI call):
// ONE forensic event dated at the message's own Date: header, severity DERIVED from the email's
// SPF/DKIM/DMARC verdict + sender heuristics; URLs, sender/reply-to domains, originating IP and
// attachment names/hashes become IOCs. Covers ATT&CK T1566 (Phishing). Tagged "Email".
export async function importEmail(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "em3") so ids never collide
    importedAt: string;
    email?: EmailImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  const parsedRaw = parseEmail(text, { ...opts.email, debug: opts.debug });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Email", parsed.total);

  const raw = {
    findings: [],
    // #1266: carry the sink's provenance marker — this whitelist is the only seam between
    // emailImport.ts's originatingIp stamp and mergeDelta, and it used to drop it silently.
    iocs: parsed.iocs.map((c, i) => ({
      id: `${opts.idPrefix}i${i + 1}`,
      type: c.type,
      value: c.value,
      ...(c.provenance ? { provenance: c.provenance } : {}),
    })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["Email"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Email import (${parsed.format}): ${parsed.kept} event(s)` +
      (parsed.subject ? ` — "${parsed.subject.slice(0, 80)}"` : "") +
      `, ${parsed.iocs.length} IOC(s)`,
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return commitDelta(ctx, caseId, delta, opts);
}

// Import a TheHive 5 case, alert, or observable export. Deterministic (no AI call):
// case/alert records → forensic events (severity from TheHive's own 1–4 scale, MITRE from
// ATT&CK-tagged tags, TLP/PAP labels prepended); observable records → IOCs by dataType.
export async function importTheHive(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "th3") so ids never collide
    importedAt: string;
    thehive?: TheHiveImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  const parsedRaw = parseTheHive(text, { ...opts.thehive, debug: opts.debug });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "TheHive", parsed.total);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["TheHive"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `TheHive import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      (parsed.observables > 0 ? `, ${parsed.observables} observable(s)` : "") +
      `, ${parsed.iocCount} IOC(s)` +
      undatedTimeNote(parsedRaw.undatedTimes),
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return commitDelta(ctx, caseId, delta, opts);
}

// Import an existing DFIR-IRIS case (issue #88) — the reverse of the IRIS push. Takes the raw
// case rows already fetched from the IRIS API (analysis/irisImport.ts parses them deterministically,
// NO AI call): timeline → forensic events, IOCs → IOCs, assets → evidence events. All feed the
// same forensic timeline via mergeDelta, exactly like the other importers.
export async function importIris(
  ctx: ImportContext,
  caseId: string,
  data: IrisCaseData,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "iris3") so ids never collide
    importedAt: string;
    iris?: IrisImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
  },
): Promise<InvestigationState> {
  const parsedRaw = parseIrisCase(data, { ...opts.iris, debug: opts.debug });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.timelineCount, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "DFIR-IRIS", parsed.timelineCount);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["DFIR-IRIS"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `DFIR-IRIS import (${parsed.caseName ?? `case #${parsed.irisCaseId ?? "?"}`}): ` +
      `${parsed.kept} event(s) from ${parsed.timelineCount} timeline + ${parsed.assetCount} asset(s)` +
      `, ${parsed.iocCount} IOC(s)` +
      undatedTimeNote(parsedRaw.undatedTimes),
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return commitDelta(ctx, caseId, delta, opts);
}

// Import Wazuh SIEM/EDR alert exports (alerts.json / NDJSON / API export). Deterministic
// (no AI call): rule.level drives severity (≥13 Critical, ≥10 High, ≥7 Medium, else Info),
// rule.mitre.technique → MITRE, agent.name → asset, data.srcip/dstip/md5/sha256/url → IOCs.
export async function importWazuh(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "w3") so ids never collide
    importedAt: string;
    wazuh?: WazuhImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseWazuhAlertsGated(text, {
    ...opts.wazuh,
    debug: opts.debug,
    ...ledgerOpt(ledgerPlan),
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  const { result: plan, dedupNote } = finishLedgerPlan(ledgerPlan, opts.debug);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Wazuh", parsed.total, dedupNote || undefined);
  const clauses = await ledgerClauses(ctx, caseId, "wazuh", dedupNote, parsed.events);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["Wazuh"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Wazuh import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      `, ${parsed.iocs.length} IOC(s)` +
      (parsed.hostname ? ` (host ${parsed.hostname})` : "") +
      clauses,
    summary: "",
  };
  return commitAndSettle(ctx, caseId, deltaSchema.parse(raw), plan, parsed.events, opts);
}

// Import YARA CLI scan output (`yara -s -m <rules> <target>`). Deterministic (no AI): each rule
// match becomes a file-match event (default Medium, bumped only on an explicit rule-meta signal),
// matched file + hash meta become IOCs. YARA output is undated, so mergeDelta stamps events at import
// time. Used by the external-tools run path (#211). See yaraImport.ts.
export async function importYara(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    yara?: YaraImportOptions;
    minSeverity?: Severity;
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
  },
): Promise<InvestigationState> {
  const parsedRaw = parseYaraOutput(text, { ...opts.yara, debug: opts.debug });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "YARA", parsed.total);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [YARA_SOURCE],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `YARA import: ${parsed.events.length} match event(s) from ${parsed.total} match(es)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      `, ${parsed.iocs.length} IOC(s)` +
      overCapNote(parsed, opts.debug),
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return commitDelta(ctx, caseId, delta, opts);
}

// Import SO-CRATES (dougburks/so-crates) verdicts — Suricata IDS alerts, YARA file matches, and
// Sigma log detections — as the browser extension pushes them (or a raw export). Deterministic
// (no AI). Events are tagged "SO-CRATES" (+ the underlying engine) for cross-source correlation.
export async function importSocrates(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "s4") so ids never collide
    importedAt: string;
    socrates?: SocratesImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button)
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder; // #1736
  },
): Promise<InvestigationState> {
  const parsedRaw = parseSocrates(text, { ...opts.socrates, debug: opts.debug });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "SO-CRATES", parsed.total);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["SO-CRATES"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `SO-CRATES import (${parsed.format}): ${parsed.events.length} detection event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      ` — ${parsed.alerts} Suricata alert(s), ${parsed.yara} YARA, ${parsed.sigma} Sigma, ${parsed.iocs.length} IOC(s)` +
      (ungradedNote(parsedRaw) ? `; ${ungradedNote(parsedRaw)}` : ""),
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return commitDelta(ctx, caseId, delta, opts);
}

// Import Windows Event XML through the shared deterministic SIEM/EVTX mapping.
export async function importEvtxXml(
  ctx: ImportContext,
  caseId: string,
  xmlText: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "s3") so ids never collide
    importedAt: string;
    siem?: SiemImportOptions; // filtering overrides (aggregate, minSeverity, maxEvents…)
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    onProgress?: (done: number, total: number) => void | Promise<void>;
    debug?: ImportDebugRecorder; // #1736
    onParseProgress?: (done: number, total: number, detail?: string) => void | Promise<void>;
    signal?: AbortSignal;
    startBatch?: number;
  },
): Promise<InvestigationState> {
  if ((opts.startBatch ?? 0) >= 1) {
    await opts.onProgress?.(1, 1);
    return ctx.opts.stateStore.load(caseId);
  }
  const progress = evtxXmlParseProgress(opts.onParseProgress);
  const siem = { ...opts.siem, debug: opts.debug };
  const parsedRaw = await parseEvtxXmlProgress(xmlText, siem, progress.read, progress.process, opts.signal);
  return commitEvtxXmlParsed(ctx, caseId, parsedRaw, opts);
}

type ParseProgress = (done: number, total: number, detail?: string) => void | Promise<void>;

/** The two parse phases of a Windows Event XML import, reported as one job's progress. */
export function evtxXmlParseProgress(onParseProgress?: ParseProgress): {
  read: (done: number, total: number) => void | Promise<void>;
  process: (done: number, total: number) => void | Promise<void>;
} {
  let parseTotal = 0;
  return {
    read: (done, total) => {
      parseTotal = total;
      return onParseProgress?.(done, total * 2, "reading Windows events");
    },
    process: (done, total) =>
      onParseProgress?.(parseTotal + done, parseTotal + total, "processing Windows events"),
  };
}

/** importEvtxXml's tail after the parse, shared with the export streamed from disk (#2823). */
export async function commitEvtxXmlParsed(
  ctx: ImportContext,
  caseId: string,
  parsedRaw: SiemParseResult,
  opts: Omit<Parameters<typeof importEvtxXml>[3], "siem">,
): Promise<InvestigationState> {
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Windows Event Log (XML)", parsed.total);

  const source = detectTool(opts.label) ?? "Windows Event Log";
  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [source],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Windows Event Log (XML) import: ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      (parsed.hostname ? ` (host ${parsed.hostname})` : "") +
      (parsed.clockDisputed ? `; ${clockDisputeText(parsed.clockDisputed)}` : "") + // #2089
      undatedTimeNote(parsed.undatedTimes), // #3858
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  // awaitProgress: this importer's callback checkpoints the job, and the import is not finished
  // until that lands — it is the one wrapper whose tail awaited it before the tails were shared.
  return commitDelta(ctx, caseId, delta, { ...opts, awaitProgress: true });
}
