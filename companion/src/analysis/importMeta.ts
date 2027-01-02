import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import type { CaseStore } from "../storage/caseStore.js";
import { atomicWrite } from "../storage/atomicWrite.js";
import {
  StateFileCorruptError,
  corruptNotice,
  parseStateObject,
  type StateFileCorruptNotice,
} from "../storage/stateFileCorrupt.js";
import type { TimelineDiff } from "./timelineDiff.js";
import type { IocsDiff } from "./iocsDiff.js";
import type { ImportDebugRecorder } from "./importDebug.js";

// Lightweight per-case record of the LAST import: when it ran, the detected kind/file, and what it
// added to (or merged in) the forensic timeline and how many rows actually reached the super-timeline.
// Kept in a side file (`state/import-meta.json`) so the dashboard can show both destinations and a
// what-was-added view above the timeline. This is the timeline analog of synth-meta.json.
// NOT part of InvestigationState; written by the unified /import route after the importer completes.

const diffEventSchema = z.object({
  timestamp: z.string().catch(""),
  description: z.string().catch(""),
  severity: z.string().catch("Info"),
  asset: z.string().optional().catch(undefined), // #3951: the host is part of the dashboard's NEW-row key
});

const diffIocSchema = z.object({
  value: z.string().catch(""),
  type: z.string().catch("other"),
});

export const importMetaSchema = z.object({
  lastImportedAt: z.string().catch(""),
  lastImportKind: z.string().catch(""),
  lastImportFile: z.string().catch(""),
  // What the analyst actually launched, when that is not the same thing as one file: a Velociraptor
  // hunt writes one evidence file per artifact, so `lastImportFile` names only whichever artifact the
  // import loop finished on. Labelling a 39-artifact "Super-Timeline Triage" with its last EVTX file
  // made it unrecognisable — read as an unrelated event-log import. Empty for single-file imports,
  // where the filename IS the honest answer.
  lastImportSource: z.string().catch(""),
  // Forensic-timeline diff (events the import added / correlation absorbed).
  addedCount: z.number().catch(0), // true total added (the detail list may be capped)
  // Actual rows appended to the super-timeline after its own id/content deduplication.
  // Keep this optional: older metadata cannot truthfully reconstruct the historical count.
  superTimelineAddedCount: z.number().optional().catch(undefined),
  // What the super-timeline's CAP dropped to make room for this import (#1535). An Info row lives
  // only in that store, so a row it evicts leaves the case; the analyst is told rather than left to
  // discover it. `from`/`to` are the evicted rows' event-time span and are "" when all were undated
  // — a span, not a window: nothing says every row between them went. Optional/lenient: older
  // import-meta.json files predate it and load as "not recorded".
  superTimelineEvicted: z
    .object({
      count: z.number().catch(0),
      setAside: z.number().catch(0),
      from: z.string().catch(""),
      to: z.string().catch(""),
    })
    .nullable()
    .optional()
    .catch(undefined),
  removedCount: z.number().catch(0), // true total absorbed/merged by correlation
  lastDiff: z
    .object({
      added: z.array(diffEventSchema).catch([]),
      removed: z.array(diffEventSchema).catch([]),
    })
    .nullable()
    .catch(null),
  // IOC diff (indicators the import added). Older import-meta.json files predate these — the
  // .catch defaults make them load cleanly as "no IOC change".
  iocsAddedCount: z.number().catch(0),
  iocsRemovedCount: z.number().catch(0),
  iocsDiff: z
    .object({
      added: z.array(diffIocSchema).catch([]),
      removed: z.array(diffIocSchema).catch([]),
    })
    .nullable()
    .catch(null),
  // Source-yield instrumentation (investigation-guidance #10): the RAW input size and which extraction
  // path ran, so a big file that produced ZERO events via AI triage (northpeak's 27,290-line proxy log,
  // silently read as "clean") can be flagged instead of shown as a bland "+0 events". Optional/lenient —
  // older import-meta.json files load with linesIn 0 / path "" and simply never trip the check.
  linesIn: z.number().catch(0), // raw input lines/rows the import read
  path: z.enum(["deterministic", "ai", ""]).catch(""), // "ai" = the log/CSV AI-triage path; "" = unknown/legacy
  // Cap-hit truncation (investigation-guidance #10, trigger b): the log-aggregation cap dropped distinct
  // patterns the AI never saw — a coverage blind spot, not a clean import. Optional/lenient; absent when
  // nothing was truncated. keptTemplates of distinctTemplates were triaged.
  truncation: z
    .object({
      distinctTemplates: z.number().catch(0),
      keptTemplates: z.number().catch(0),
    })
    .nullable()
    .optional()
    .catch(undefined),
  // The AI extraction's own count (#2460): rows it read and events it kept, before merge dedup and
  // demote. `addedCount` 0 cannot tell "the AI kept nothing" (a provider failure, at any file size)
  // from "every event was already in the timeline" (a re-import); this can. Banner-only — it does not
  // feed classifyImportYield or any prompt. Optional/lenient; absent for older files and non-AI paths.
  aiExtraction: z.object({ rowsIn: z.number(), kept: z.number() }).optional().catch(undefined),
  // Rows (grouped) the import row limit, DFIR_MAX_EVENTS, cut: they are in neither timeline, only in the
  // stored file. Optional/lenient; absent when nothing was cut and on older files.
  cutAtLimit: z.number().optional().catch(undefined),
  // A streamed cloud import's own account of itself (#2303): what it aggregated, capped, skipped or
  // repaired, as sentences (cloudStreamDisclosure.ts). Optional/lenient; absent for other imports.
  streamDisclosure: z.array(z.string()).optional().catch(undefined),
  // Proactive FP-pattern propagation (investigation-guidance #15b): new events from THIS import that
  // reproduce a known false-positive pattern, surfaced as a one-click "review & bulk-mark" banner
  // suggestion (never auto-applied). Optional/lenient; absent on older files and imports with no match.
  fpPropagation: z
    .array(
      z.object({
        markerId: z.string().catch(""),
        ref: z.string().catch(""),
        note: z.string().catch(""),
        patternFingerprint: z.string().catch(""),
        count: z.number().catch(0),
        matchedEventIds: z.array(z.string()).catch([]),
        sampleLabel: z.string().catch(""),
      }),
    )
    .catch([]),
});

// `corrupt` is set only on a read of a damaged file (#2760); record() and clear() never write it.
export type ImportMeta = z.infer<typeof importMetaSchema> & { corrupt?: StateFileCorruptNotice };

const IMPORT_META_FILE = "import-meta.json";
const IMPORT_META_CONSEQUENCE =
  "The last-import banner shows no import until the next import rewrites the file; the evidence is unaffected.";

const EMPTY: ImportMeta = {
  lastImportedAt: "",
  lastImportKind: "",
  lastImportFile: "",
  lastImportSource: "",
  addedCount: 0,
  superTimelineAddedCount: 0,
  superTimelineEvicted: null,
  removedCount: 0,
  lastDiff: null,
  iocsAddedCount: 0,
  iocsRemovedCount: 0,
  iocsDiff: null,
  linesIn: 0,
  path: "",
  fpPropagation: [],
  truncation: null,
};

// Cap how many added/removed events we store in the detail list — a single import can add
// hundreds of events. The banner shows the true total (addedCount); the list (and the dashboard's
// per-row "new" highlight that reads it) covers the first N to keep the side file small.
const MAX_LISTED = 500;

export interface ImportRecord {
  kind: string; // detected import kind: "thor" | "siem" | "chainsaw" | ...
  file: string; // stored filename of the imported evidence
  source?: string; // human label for what produced the import (hunt/bundle) when it spans many files
  diff: TimelineDiff; // forensic-timeline diff
  superTimelineAddedCount?: number; // rows actually appended to the super-timeline
  superTimelineAvailable?: boolean; // false: no super-timeline store, so no count is recorded (#3045)
  superTimelineEvicted?: ImportMeta["superTimelineEvicted"]; // rows the cap dropped (#1535)
  iocsDiff: IocsDiff; // IOC diff
  linesIn?: number; // raw input lines/rows the import read (#10)
  path?: "deterministic" | "ai"; // which extraction path ran (#10)
  fpPropagation?: ImportMeta["fpPropagation"]; // FP-pattern propagation suggestions (#15b)
  truncation?: ImportMeta["truncation"]; // cap-hit template truncation (#10 trigger b)
  streamDisclosure?: string[]; // a streamed cloud import's disclosure (#2303)
  aiExtraction?: ImportMeta["aiExtraction"]; // rows the AI read / events it kept (#2460)
  cutAtLimit?: number; // rows the import row limit cut (cutAtLimitFromDebug)
}

/** The observation a streamed reader stamps with the rows it wrote to the super-timeline itself. */
export const SUPER_WRITTEN_DIRECT = "super_written_direct";

/**
 * A settled import with its super-timeline count complete: the settle counts the rows it wrote, and a
 * streamed reader's rows were already there when it ran.
 */
export function withDirectSuperRows<T extends { superTimelineAddedCount: number }>(
  settled: T,
  debug: Pick<ImportDebugRecorder, "summary"> | undefined,
): T {
  const direct = debug?.summary().observations[SUPER_WRITTEN_DIRECT] ?? 0;
  return direct ? { ...settled, superTimelineAddedCount: settled.superTimelineAddedCount + direct } : settled;
}

/**
 * Rows the import row limit cut and NEITHER timeline holds; undefined when none were. An importer that
 * still wrote some of its cut rows to the super-timeline observes them as `over_cap_in_super`.
 */
export function cutAtLimitFromDebug(
  debug: Pick<ImportDebugRecorder, "summary"> | undefined,
): number | undefined {
  if (!debug) return undefined;
  const { omitted, observations } = debug.summary();
  return Math.max(0, (omitted.over_event_cap ?? 0) - (observations.over_cap_in_super ?? 0)) || undefined;
}

/**
 * The AI extraction's count for import-meta (#2460), read from the import's debug recorder: the CSV
 * and log extractors stamp `total` (rows read) up front and `kept` after every batch. Undefined when
 * the path is not AI or the extractor never counted, so the banner stays silent rather than guess.
 */
export function aiExtractionFromDebug(
  path: ImportRecord["path"],
  debug: Pick<ImportDebugRecorder, "summary"> | undefined,
): ImportMeta["aiExtraction"] {
  if (path !== "ai" || !debug) return undefined;
  const s = debug.summary();
  const { total, kept } = s.counts;
  if (total === undefined || kept === undefined) return undefined;
  // kept 0 is then not "the AI produced nothing": the analyst's severity floor removed what it
  // returned, or a cancel stopped it before a batch ran. Both would make the warning false.
  if (kept === 0 && (s.omitted.below_severity_floor || s.observations.cancelled_between_batches))
    return undefined;
  return { rowsIn: total, kept };
}

/**
 * Human label for an import that spans MANY evidence files — a Velociraptor hunt writes one file per
 * artifact, so the filename records only whichever artifact the import loop finished on. A
 * 39-artifact "Super-Timeline Triage" stamped with its last Windows.EventLogs.Evtx file reads as an
 * ordinary event-log import, and gets attributed to whichever hunt collects event logs.
 *
 * Returns "" when nothing identifies the import better than its filename already does — callers pass
 * that straight through, and every consumer falls back to the filename.
 *
 * Callers must source both halves from the JOB, snapshotted when the hunt was launched:
 *   • the bundle NAME as launched, not the bundle store read back at collect time. A bundle stays
 *     editable while its hunt runs, and a fleet hunt (/deploy-hunt) has no bundle-store entry at
 *     all — so re-reading renames or unnames the very collection this label exists to identify.
 *   • the artifacts LAUNCHED, not the files the collect wrote. An artifact that collects fine but
 *     reports nothing produces no file, and in a host sweep most artifacts are quiet; counting
 *     files labelled a 40-artifact triage "1 artifact", which is the impression this label is
 *     meant to prevent.
 */
export function describeImportSource(parts: {
  bundleName?: string;
  huntId?: string;
  artifactCount?: number;
}): string {
  const count = Math.max(0, Math.floor(parts.artifactCount ?? 0));
  return [
    parts.bundleName?.trim(),
    parts.huntId ? `hunt ${parts.huntId}` : "",
    count > 0 ? `${count} artifact${count === 1 ? "" : "s"}` : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

export class ImportMetaStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), IMPORT_META_FILE);
  }

  // #2760 (SYS-102): a damaged file is derived data, so it reads as "no import" plus a notice that
  // names the case and the file — it used to throw, which took the cockpit and the banner down.
  async load(caseId: string): Promise<ImportMeta> {
    let text: string;
    try {
      text = await readFile(this.path(caseId), "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return { ...EMPTY };
      throw err;
    }
    try {
      return importMetaSchema.parse(
        parseStateObject(text, caseId, IMPORT_META_FILE, IMPORT_META_CONSEQUENCE),
      );
    } catch (err) {
      const damage =
        err instanceof StateFileCorruptError
          ? err
          : new StateFileCorruptError(
              caseId,
              IMPORT_META_FILE,
              IMPORT_META_CONSEQUENCE,
              (err as Error).message,
            );
      console.warn(`[import-meta] ${damage.message}`);
      return { ...EMPTY, corrupt: corruptNotice(damage) };
    }
  }

  // Record a completed import: stamp the time, the kind/file, and the (capped) timeline diff.
  async record(
    caseId: string,
    rec: ImportRecord,
    at: string = new Date().toISOString(),
  ): Promise<ImportMeta> {
    const meta: ImportMeta = {
      lastImportedAt: at,
      lastImportKind: rec.kind,
      lastImportFile: rec.file,
      lastImportSource: rec.source ?? "",
      addedCount: rec.diff.added.length,
      // #3045: with no store there is no count — leaving it out makes the cockpit say "unavailable"
      // instead of a real-looking 0. A case with a store keeps a real 0.
      ...(rec.superTimelineAvailable === false
        ? {}
        : { superTimelineAddedCount: Math.max(0, Math.floor(rec.superTimelineAddedCount ?? 0)) }),
      superTimelineEvicted: rec.superTimelineEvicted?.count ? rec.superTimelineEvicted : null,
      removedCount: rec.diff.removed.length,
      lastDiff: {
        added: rec.diff.added.slice(0, MAX_LISTED),
        removed: rec.diff.removed.slice(0, MAX_LISTED),
      },
      iocsAddedCount: rec.iocsDiff.added.length,
      iocsRemovedCount: rec.iocsDiff.removed.length,
      iocsDiff: {
        added: rec.iocsDiff.added.slice(0, MAX_LISTED),
        removed: rec.iocsDiff.removed.slice(0, MAX_LISTED),
      },
      linesIn: Math.max(0, Math.floor(rec.linesIn ?? 0)),
      path: rec.path ?? "",
      fpPropagation: rec.fpPropagation ?? [],
      truncation: rec.truncation ?? null,
      ...(rec.streamDisclosure?.length ? { streamDisclosure: rec.streamDisclosure } : {}),
      ...(rec.aiExtraction ? { aiExtraction: rec.aiExtraction } : {}),
      ...(rec.cutAtLimit ? { cutAtLimit: rec.cutAtLimit } : {}),
    };
    await atomicWrite(this.path(caseId), JSON.stringify(meta, null, 2));
    return meta;
  }

  // Reset the record to "no import" — used when an import is UNDONE (#76), so the dashboard's
  // "📥 last import - +N new events" banner and the per-row NEW highlights no longer describe a
  // change that has been rolled back. Writes EMPTY rather than deleting the file (no ENOENT race).
  async clear(caseId: string): Promise<ImportMeta> {
    const meta: ImportMeta = { ...EMPTY };
    await atomicWrite(this.path(caseId), JSON.stringify(meta, null, 2));
    return meta;
  }
}

// Source-yield anomaly (investigation-guidance #10). Trigger (a): a large file run through the AI-triage
// path (log/CSV) that produced ZERO graded events — the northpeak failure, where a 27,290-line proxy
// log contributed nothing and read as "source clean". Deterministic + pure over the persisted meta.
export interface ImportYieldWarning {
  reason: "zero_yield_ai" | "cap_hit";
  file: string;
  kind: string;
  linesIn: number;
  message: string; // directive next-action for the analyst
  inferredPhases: string[]; // ATT&CK phases this source type would have evidenced (for the gap panel)
}

export const ZERO_YIELD_MIN_LINES_DEFAULT = 500;

// The ATT&CK phases a dropped source type would most likely have evidenced — so a zero-yield proxy log
// becomes "you may be missing Discovery / C2 / Exfiltration", not just "0 events". Best-effort by name.
function inferPhasesFromSource(kind: string, file: string): string[] {
  const t = `${kind} ${file}`.toLowerCase();
  if (/proxy|squid|bluecoat|web[_-]?access|http/.test(t))
    return ["Discovery", "Command and Control", "Exfiltration"];
  if (/\bdns\b/.test(t)) return ["Command and Control", "Exfiltration"];
  if (/firewall|fw|netflow|flow|zeek|bro|conn/.test(t)) return ["Command and Control", "Exfiltration"];
  if (/vpn|auth|radius|okta|sso/.test(t)) return ["Initial Access", "Lateral Movement"];
  if (/mail|smtp|exchange|o365|m365/.test(t)) return ["Initial Access"];
  return [];
}

export function classifyImportYield(
  meta: Pick<
    ImportMeta,
    "path" | "addedCount" | "linesIn" | "lastImportKind" | "lastImportFile" | "truncation"
  >,
  opts: { minLines?: number } = {},
): ImportYieldWarning | null {
  const minLines = opts.minLines ?? ZERO_YIELD_MIN_LINES_DEFAULT;
  const label = meta.lastImportFile || meta.lastImportKind || "an imported file";
  // Trigger (a): the AI-triage path produced ZERO events from a large file — the northpeak blind spot.
  if (meta.path === "ai" && (meta.addedCount ?? 0) === 0 && (meta.linesIn ?? 0) >= minLines) {
    const linesIn = meta.linesIn ?? 0;
    return {
      reason: "zero_yield_ai",
      file: meta.lastImportFile,
      kind: meta.lastImportKind,
      linesIn,
      message: `${label}: ${linesIn.toLocaleString()} lines → 0 events via AI triage — re-run triage or grep the raw file for the case's IOCs/hosts before treating this source as clean`,
      inferredPhases: inferPhasesFromSource(meta.lastImportKind, meta.lastImportFile),
    };
  }
  // Trigger (b): the log-aggregation cap dropped distinct patterns the AI never saw — a coverage blind
  // spot even when events WERE produced (the rare, one-off patterns are the least likely to survive a
  // frequency cap, and exactly where a lone attack line hides).
  const t = meta.truncation;
  if (t && t.distinctTemplates > t.keptTemplates) {
    const dropped = t.distinctTemplates - t.keptTemplates;
    return {
      reason: "cap_hit",
      file: meta.lastImportFile,
      kind: meta.lastImportKind,
      linesIn: meta.linesIn ?? 0,
      message: `${label}: ${dropped.toLocaleString()} of ${t.distinctTemplates.toLocaleString()} distinct log patterns were NOT triaged (cap ${t.keptTemplates.toLocaleString()}) — a one-off attack line can hide in the dropped rare patterns; raise DFIR_LOG_MAX_TEMPLATES or split the file and re-import`,
      inferredPhases: inferPhasesFromSource(meta.lastImportKind, meta.lastImportFile),
    };
  }
  return null;
}
