import { overCapNote } from "./overCapNote.js";
import { parseExporterFlowNdjson, type ExporterFlowOptions } from "../exporterFlowImport.js";
import { extractNetworkRecords, parseNetworkLogs, type NetworkImportOptions } from "../networkImport.js";
import { ungradedNote } from "../networkImportDecisions.js";
import { deltaSchema } from "../responseSchema.js";
import { parseSecurityOnionGated, type SecurityOnionImportOptions } from "../securityOnionImport.js";
import { applySeverityFloor } from "../severityFloor.js";
import { resolveExtractedFrom } from "../siemImport.js";
import { SNORT_SOURCE, parseSnortLogGated, type SnortImportOptions } from "../snortImport.js";

import { type InvestigationState, type Severity } from "../stateTypes.js";
import { pickImportYear } from "../timeYearClamp.js";
import { describeFloor } from "./floorNote.js";
import { noteEmptyImport, abortIfCancelled, mergeAndSaveDelta } from "./importState.js";
import type { ImportContext } from "./importContext.js";
import { cloudRecordNote, recordCloudRecordDebug, settleCloudRecords } from "./cloudRecordIngest.js";
import { planZeekConnRecords } from "./zeekConnLedger.js";
import { legacyOverlapNote } from "./logOverlapNotice.js";
import { recordParsedImport } from "./parsedDebug.js";
import {
  finishLedgerPlan,
  ledgerClauses,
  ledgerOpt,
  planLogRecords,
  saveAndSettle,
} from "./logRecordIngest.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import { commitAndSettle } from "./siemLedgerIngest.js";
import { undatedTimeNote } from "../undatedTime.js";

/**
 * Network sensors and captures.
 *
 * Moved from AnalysisPipeline (#384). Each of these was a method; each is now a free function
 * taking an ImportContext, which is the small set of collaborators an importer is allowed to use.
 * The pipeline keeps a one-line delegation per importer, so callers are unchanged.
 */

// Import a Snort / Suricata "fast" alert log — a real IDS verdict feed. Deterministic (no AI):
// severity is the rule's Priority verdict, public src/dst IPs become IOCs, year-less timestamps are
// re-anchored by the mergeDelta year-clamp. See snortImport.ts.
export async function importSnort(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    snort?: SnortImportOptions;
    minSeverity?: Severity;
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  // Year-less BSD-style timestamps default to the CURRENT calendar year unless the case already has
  // an established dominant year to anchor onto — see pickImportYear (a big year-less import can
  // outweigh clampOutlierYears' post-hoc ≥90% minority-outlier guard).
  const priorState = await ctx.opts.stateStore.load(caseId).catch(() => null);
  const assumeYear = opts.snort?.assumeYear ?? pickImportYear(priorState?.forensicTimeline ?? []);
  // #3361: alerts are classified against the case's record ledger before they are aggregated.
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseSnortLogGated(text, {
    ...opts.snort,
    ...(assumeYear !== undefined ? { assumeYear } : {}),
    debug: opts.debug,
    ...ledgerOpt(ledgerPlan),
  });
  // Every Snort row is year-less: the year comes from the caller, the case's dominant year, or now.
  opts.debug?.fallback(
    opts.snort?.assumeYear !== undefined
      ? "caller_year"
      : assumeYear !== undefined
        ? "case_dominant_year"
        : "current_year",
  );
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  if (parsed.events.length > 0) opts.debug?.observed("timestamp_inferred", parsed.events.length);
  const { result: plan, dedupNote } = finishLedgerPlan(ledgerPlan, opts.debug);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Snort", parsed.total, dedupNote || undefined);
  const clauses = await ledgerClauses(ctx, caseId, "snort", dedupNote, parsed.events);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [SNORT_SOURCE],
      // A Snort fast-alert line carries no year, so `assumeYear` above supplied one — mark it a
      // guess so the merge's year-clamp may re-anchor it (#739).
      yearInferred: true,
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Snort import (${parsed.format}): ${parsed.events.length} alert(s) from ${parsed.total} line(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      clauses,
    summary: "",
  };
  return saveAndSettle(ctx, caseId, deltaSchema.parse(raw), plan, parsed.events, opts);
}

// Import network-monitor logs — Suricata `eve.json` and Zeek JSON (Security Onion's
// network side). Deterministic (no AI call): the timeline is built from the detections
// (Suricata alerts + Zeek notices); surrounding telemetry (dns/http/tls/files/conn)
// contributes IOCs only. Events are tagged Suricata / Zeek.
export async function importNetwork(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "n3") so ids never collide
    importedAt: string;
    network?: NetworkImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  // Pass the import filename so per-stream Zeek JSON (conn.json / dns.json / … with no `_path`)
  // routes to the right stream (#197).
  const filename = opts.network?.filename ?? opts.label;
  // Zeek conn records are classified against the case's record ledger before they fold into flows
  // (#3294), so a connection imported in two overlapping files counts its bytes once.
  const records = extractNetworkRecords(text);
  const zeek = await planZeekConnRecords(ctx, caseId, opts.idPrefix, records, filename);
  const parsedRaw = parseNetworkLogs(text, {
    ...opts.network,
    filename,
    debug: opts.debug,
    records,
    ...(zeek.connGate ? { connGate: zeek.connGate, provenance: zeek.plan.provenance } : {}),
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  recordCloudRecordDebug(zeek.plan, opts.debug);
  const dedupNote = cloudRecordNote(zeek.plan);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Network", parsed.total, dedupNote || undefined);
  const overlapNote = zeek.hasConn
    ? await legacyOverlapNote(ctx, caseId, "zeek-conn", parsed.events, opts.signal)
    : "";

  const eventIdByAggKey = new Map<string, string>();
  const forensicEvents = parsed.events.map((e, i) => {
    const { aggKey, ...rest } = e;
    const id = `${opts.idPrefix}e${i + 1}`;
    if (aggKey) eventIdByAggKey.set(aggKey, id);
    return { ...rest, id, sources: rest.sources?.length ? rest.sources : ["Suricata"] };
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
      `Network import (${parsed.format}): ${parsed.events.length} detection event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      (parsed.alerts > 0 ? `, ${parsed.alerts} alert/notice(s)` : "") +
      `, ${parsed.iocs.length} IOC(s)` +
      (parsed.hostname ? ` (host ${parsed.hostname})` : "") +
      (dedupNote ? `, ${dedupNote}` : "") +
      (ungradedNote(parsedRaw) ? `; ${ungradedNote(parsedRaw)}` : "") +
      (overlapNote ? `; ${overlapNote}` : ""),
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
  await settleCloudRecords(ctx, caseId, zeek.plan, opts, parsed.events, opts.debug);
  return state;
}

// Import Security Onion Console (SOC) events — the Alerts / Hunt views the browser extension
// pushes. Deterministic (no AI call), verdict-first per the post-detection principle: the
// event's own `event.severity_label` drives severity, `rule.name` leads the description, ECS
// threat fields become MITRE, and source/destination IPs + app-layer fields become IOCs.
// Events are tagged "Security Onion".
export async function importSecurityOnion(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "so3") so ids never collide
    importedAt: string;
    securityOnion?: SecurityOnionImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseSecurityOnionGated(text, {
    ...opts.securityOnion,
    debug: opts.debug,
    ...ledgerOpt(ledgerPlan),
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  const { result: plan, dedupNote } = finishLedgerPlan(ledgerPlan, opts.debug);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Security Onion", parsed.total, dedupNote || undefined);
  const clauses = await ledgerClauses(ctx, caseId, "security-onion", dedupNote, parsed.events);

  const eventIdByAggKey = new Map<string, string>();
  const forensicEvents = parsed.events.map((e, i) => {
    const { aggKey, ...rest } = e;
    const id = `${opts.idPrefix}e${i + 1}`;
    if (aggKey) eventIdByAggKey.set(aggKey, id);
    return { ...rest, id, sources: rest.sources?.length ? rest.sources : ["Security Onion"] };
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
      `Security Onion import: ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      `, ${parsed.iocs.length} IOC(s)` +
      (parsed.hostname ? ` (host ${parsed.hostname})` : "") +
      clauses +
      undatedTimeNote(parsedRaw.undatedTimes),
    summary: "",
  };
  return commitAndSettle(ctx, caseId, deltaSchema.parse(raw), plan, parsed.events, opts);
}

// Import nfdump's -o ndjson exporter flow records: interim/duplicate normalization, then an
// in-memory beaconDetect.ts call over the normalized set (see exporterFlowImport.ts's own header
// for why raw flow events alone can never reach the default forensic timeline). Deterministic (no
// AI call).
export async function importExporterFlow(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    exporterFlow?: ExporterFlowOptions;
    minSeverity?: Severity;
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  const parsedRaw = parseExporterFlowNdjson(text, { ...opts.exporterFlow, debug: opts.debug });
  if (!parsedRaw) {
    opts.debug?.failedAt("parse");
    throw new Error("not an nfdump exporter flow ndjson document");
  }
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  if (parsed.events.length === 0 && parsed.iocs.length === 0) {
    const gapDetail = [
      parsed.malformedRecords ? `${parsed.malformedRecords} malformed record(s)` : "",
      parsed.recordsTruncated ? "record scan stopped at the upload size cap" : "",
    ]
      .filter(Boolean)
      .join(", ");
    return noteEmptyImport(ctx, caseId, opts, "nfdump exporter flow", parsed.total, gapDetail || undefined);
  }

  const eventIdByAggKey = new Map<string, string>();
  const forensicEvents = parsed.events.map((e, i) => {
    const { aggKey, ...rest } = e;
    const id = `${opts.idPrefix}e${i + 1}`;
    if (aggKey) eventIdByAggKey.set(aggKey, id);
    return { ...rest, id, sources: rest.sources?.length ? rest.sources : ["nfdump"] };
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
      `nfdump exporter flow import: ${parsed.flowCount} normalized flow(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      (parsed.beaconLeadCount ? `, ${parsed.beaconLeadCount} periodicity lead(s)` : "") +
      (parsed.malformedRecords ? `, ${parsed.malformedRecords} malformed record(s)` : "") +
      (parsed.recordsTruncated ? ", record scan stopped at the upload size cap" : "") +
      `, ${parsed.iocs.length} IOC(s)`,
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
