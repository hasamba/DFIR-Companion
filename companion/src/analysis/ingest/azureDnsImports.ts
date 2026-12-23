import { deltaSchema } from "../responseSchema.js";
import { applySeverityFloor } from "../severityFloor.js";
import type { InvestigationState, Severity } from "../stateTypes.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import { resolveExtractedFrom } from "../iocSink.js";
import {
  AZURE_DNS_SOURCE,
  parseAzureDns,
  parseAzureDnsFile,
  type AzureDnsParseResult,
} from "../azureDnsImport.js";
import { describeFloor } from "./floorNote.js";
import { commitDelta, noteEmptyImport, noteParsed } from "./importState.js";
import type { ImportContext } from "./importContext.js";

/**
 * Azure DNS query logs (#3691): ASimDnsActivityLogs and DNSQueryLogs, deterministic (no AI call).
 * Repeated identical lookups are aggregated by the parser; the merge → tagger → demote order is the
 * shared one, so an ordinary (Info) lookup lands in the super-timeline only and a blocked, alerted,
 * threat-tagged or tunnelling-shaped one reaches the forensic timeline. A file over the streaming
 * threshold is read from disk line by line (importAzureDnsFile, routes/importWindowsLogStream.ts).
 */
export interface AzureDnsImportOptions {
  label: string;
  idPrefix: string; // unique per import so ids never collide
  importedAt: string;
  minSeverity?: Severity; // gate-aware import floor — see applySeverityFloor
  onProgress?: (done: number, total: number) => void | Promise<void>;
  debug?: ImportDebugRecorder;
  signal?: AbortSignal; // the import job's Cancel — checked per chunk read and right before the merge
}

export async function importAzureDns(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: AzureDnsImportOptions,
): Promise<InvestigationState> {
  return commitAzureDnsParsed(ctx, caseId, parseAzureDns(text), opts);
}

export async function importAzureDnsFile(
  ctx: ImportContext,
  caseId: string,
  path: string,
  opts: AzureDnsImportOptions,
): Promise<InvestigationState> {
  return commitAzureDnsParsed(ctx, caseId, await parseAzureDnsFile(path, { signal: opts.signal }), opts);
}

const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

/** The import note's disclosures: everything read but not shown, each named. */
export function azureDnsOmissions(p: AzureDnsParseResult): string[] {
  return [
    p.skipped ? `${plural(p.skipped, "record")} skipped (not a usable Azure DNS record)` : "",
    p.malformed ? `${plural(p.malformed, "line")} not readable as JSON` : "",
    p.overflowInfo
      ? `${plural(p.overflowInfo, "ordinary lookup record")} past the ${"group"} bound, not kept` +
        (p.overflowUngraded ? ` (${p.overflowUngraded} of them not checked against the tagger rules)` : "")
      : "",
    p.overflowGraded ? `${plural(p.overflowGraded, "graded record")} past the group bound, not kept` : "",
    p.overCap ? `${plural(p.overCap, "group")} over the event cap` : "",
    p.uncitedDomains
      ? `${plural(p.uncitedDomains, "queried domain")} kept as IOCs whose rows were cut by the cap`
      : "",
    p.domainsOverCap ? `${plural(p.domainsOverCap, "queried domain")} over the IOC cap` : "",
  ].filter(Boolean);
}

async function commitAzureDnsParsed(
  ctx: ImportContext,
  caseId: string,
  parsedRaw: AzureDnsParseResult,
  opts: AzureDnsImportOptions,
): Promise<InvestigationState> {
  const events = applySeverityFloor(parsedRaw.events, opts.minSeverity);
  noteParsed(opts.debug, parsedRaw.total, parsedRaw.events, events);
  if (parsedRaw.overCap) opts.debug?.omitted("over_event_cap", parsedRaw.overCap);
  const omissions = azureDnsOmissions(parsedRaw);
  if (events.length === 0 && parsedRaw.iocs.length === 0)
    return noteEmptyImport(
      ctx,
      caseId,
      opts,
      "Azure DNS",
      parsedRaw.total,
      omissions.length ? omissions.join(", ") : undefined,
    );

  const eventIdByAggKey = new Map<string, string>();
  const forensicEvents = events.map((e, i) => {
    const { aggKey, ...rest } = e;
    const id = `${opts.idPrefix}e${i + 1}`;
    if (aggKey) eventIdByAggKey.set(aggKey, id);
    return { ...rest, id, sources: rest.sources?.length ? rest.sources : [AZURE_DNS_SOURCE] };
  });
  const delta = deltaSchema.parse({
    findings: [],
    iocs: resolveExtractedFrom(parsedRaw.iocs, eventIdByAggKey).map((c, i) => ({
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
      `Azure DNS import (${parsedRaw.format}): ${plural(events.length, "aggregated lookup row")} ` +
      `from ${plural(parsedRaw.total, "record")}` +
      describeFloor(parsedRaw.events.length, events.length) +
      `, ${plural(parsedRaw.iocs.length, "queried-domain IOC")}` +
      (omissions.length ? `; ${omissions.join(", ")}` : ""),
    summary: "",
  });
  return commitDelta(ctx, caseId, delta, opts);
}
