import { join } from "node:path";
import { z } from "zod";
import type { CaseStore } from "../storage/caseStore.js";
import { StateFileCorruptError } from "../storage/stateFileCorrupt.js";
import { isCaseWriteRefused } from "../storage/caseIncarnation.js";
import { getServerLogger } from "../logging/serverLogger.js";
import { StateLock } from "./stateLock.js";
import type { FindingsDiff } from "./findingsDiff.js";
import { writeFailedAnswer, type FailedAnswer } from "./ai/failedAnswerLog.js";
import { collectionLeadDetailSchema, leadOriginSchema } from "./collectionLead.js";
import {
  busyPeriodSplit,
  duplicateCopiesFolded,
  periodMediumLeftOut,
  promptSizeText,
  refusedRowsLeftOut,
  type PeriodMediumCut,
} from "./synthCoverageText.js";
import { isPlainObject, replaceStateFile, readStateKeeping } from "../storage/lenientRows.js";

export { busyPeriodSplit, duplicateCopiesFolded };

// Lightweight per-case record of the LAST synthesis run: when it actually ran (the AI call, not a
// skipped no-op) and what changed in the findings. Kept in a side file (`state/synth-meta.json`)
// so the dashboard can show "last synthesized 3 min ago" and a what-changed diff. NOT part of
// InvestigationState (which synthesis rewrites); written by pipeline.synthesize only on a real run.

const severityChangeSchema = z.object({
  title: z.string(),
  from: z.string(),
  to: z.string(),
});

// Second-look sweep result (investigation-guidance #11): what the post-synthesis re-query of the raw
// record promoted, and which requests came back empty (each an actionable collection lead). Surfaced on
// the synth-meta card. Optional/lenient — absent on a run where the sweep didn't run or found nothing.
const secondLookSchema = z.object({
  promoted: z.number().catch(0), // events pulled up from the raw record and re-synthesized
  requests: z.number().catch(0), // total search requests issued this sweep
  matched: z.number().catch(0), // requests that hit at least one event
  leads: z.array(z.string()).catch([]), // reasons of requests that matched nothing (collection leads)
  summary: z.string().catch(""), // one-line human summary for the card
  at: z.string().catch(""), // when the sweep ran
  // #3212: the leads again, with an id each, so one can be tracked as a playbook task. Parsed row by
  // row — one damaged row is dropped, not the list. Absent on sweeps recorded before this existed.
  leadDetails: z
    .array(z.unknown())
    .transform((rows) =>
      rows.flatMap((r) => {
        const parsed = collectionLeadDetailSchema.safeParse(r);
        return parsed.success ? [parsed.data] : [];
      }),
    )
    .optional()
    .catch(undefined),
  // #3212: the synthesis whose open questions and requests this sweep searched — read BEFORE the
  // sweep, so a re-synthesis that ran after it is not mistaken for the run that asked.
  origin: leadOriginSchema.optional().catch(undefined),
  // #3290: how much of the active window the sweep read. Absent on older sweeps and on a sweep with
  // nothing to search for; searchedRows < windowRows means a lead is "no match in the rows read".
  searchedRows: z.number().optional().catch(undefined),
  windowRows: z.number().optional().catch(undefined),
  // #3290: the raw timeline changed during the read, so rows written behind its cursor were not read.
  changedDuringRead: z.literal(true).optional().catch(undefined),
});

export type SecondLookMeta = z.infer<typeof secondLookSchema>;

// The model's OWN evidence requests from the last real synthesis (#1554) — the rows it says it was
// never shown. They used to be read straight out of the just-parsed delta by the sweep that ran at
// the end of the same synthesize() call: a live closure value, written nowhere. The sweep is now a
// button the analyst presses later, so an unpersisted request would simply cease to exist between
// the two. This is where it survives.
//
// MODEL-AUTHORED TEXT IS DATA, not a trusted shape. Each field is best-effort at the source, so the
// list is parsed ROW BY ROW: a row that is not an object, or that carries no keyword to search for,
// is dropped on its own instead of taking every sibling request with it — which is what a plain
// `z.array(objectSchema).catch([])` would do, silently losing the four good requests beside one bad.
const modelEvidenceRequestSchema = z.object({
  keywords: z.array(z.string()).catch([]),
  reason: z.string().catch(""),
  host: z.string().optional().catch(undefined),
  timeWindow: z
    .object({
      from: z.string().optional().catch(undefined),
      to: z.string().optional().catch(undefined),
    })
    .optional()
    .catch(undefined),
});

/** One persisted model evidence request. Structurally a `ModelEvidenceRequest` (secondLook.ts). */
export type StoredEvidenceRequest = z.infer<typeof modelEvidenceRequestSchema>;

const modelEvidenceRequestsSchema = z
  .array(z.unknown())
  .catch([])
  .transform((rows) =>
    rows.flatMap((row) => {
      const parsed = modelEvidenceRequestSchema.safeParse(row);
      // No keyword means nothing to search for: such a request can never become a second-look
      // search, and counting it would only inflate the number the analyst reads before pressing.
      return parsed.success && parsed.data.keywords.length > 0 ? [parsed.data] : [];
    }),
  );

// Second-opinion agreement telemetry (issue #74): how often the second-opinion model (DFIR_AI_SECOND_
// OPINION_MODEL) agrees with the primary synthesis model (DFIR_AI_MODEL / DFIR_AI_SYNTH_MODEL) on the
// SAME case, so the two can be compared empirically rather than just eyeballed. Recorded by
// AnalysisPipeline.secondOpinion() itself — a separate, on-demand call, not part of every synthesis run
// — via SynthMetaStore.recordSecondOpinionPerf, the same load-merge-save pattern as recordSecondLook, so
// a later plain record() write (from the NEXT ordinary synthesis run) never silently wipes it.
const secondOpinionPerfSchema = z.object({
  modelA: z.string().catch(""), // primary synthesis model label
  modelB: z.string().catch(""), // second-opinion model label
  referee: z.string().catch(""), // who wrote the verdicts (#1466); "" on records from before the field
  agreementCount: z.number().catch(0), // findings BOTH models independently raised
  deltaCount: z.number().catch(0), // points where they disagreed (b_only/a_only/severity/mitre_*)
  agreementRate: z.number().catch(0), // agreementCount / (agreementCount + deltaCount); 0 when both are 0
  at: z.string().catch(""), // when this second-opinion run completed
});

export type SecondOpinionPerf = z.infer<typeof secondOpinionPerfSchema>;

// Synthesis coverage audit (issue #62): how much of the case the LAST real synthesis run actually put
// in front of the model, and what it left out and why. The model can only read a bounded slice of a
// large timeline (selectSynthesisEvents caps at DFIR_AI_SYNTH_MAX_EVENTS / the token budget), so the
// analyst needs to see "considered N of M" and the reason breakdown to trust the conclusions. All
// counts are derived deterministically at the synthesis call site. Optional/lenient — absent on old
// files and on runs recorded before this existed.
const synthesisCoverageSchema = z.object({
  inWindow: z.number().catch(0), // events inside the scope window — the denominator ("of M")
  considered: z.number().catch(0), // events the model actually read ("N")
  omittedBudget: z.number().catch(0), // in-window, non-legitimate events dropped by the size/token cap
  omittedLegitimate: z.number().catch(0), // in-window events filtered out as false-positive / legitimate
  omittedScope: z.number().catch(0), // events dropped for being OUTSIDE the scope window
  omittedHighSeverity: z.number().catch(0), // of the budget-omitted, how many are Critical/High (the safety-net backfill still covers these)
  groupEntries: z.number().catch(0), // prompt rows that represent a collapsed detection burst
  groupedEvents: z.number().catch(0), // events covered by those rows (≥ groupEntries when > 0)
  // #4041: Medium rows of the busiest period not sent, per host; absent on runs recorded before it.
  periodMediumCut: z
    .object({
      total: z.number(),
      hosts: z.array(z.object({ host: z.string(), count: z.number() })),
      otherHosts: z.number(),
    })
    .nullable()
    .catch(null),
  omittedInfo: z.number().catch(0), // Info-severity events deliberately not sent (DFIR_SYNTH_INCLUDE_INFO)
  omittedCloudOperations: z.number().catch(0), // distinct cloud audit operations with no row sent (#2585)
  foldedCopies: z.number().catch(0), // cross-export copies folded onto another sent-or-candidate row (#3708)
  busyPeriodStart: z.string().catch(""), // busiest suspicious period, ISO; "" when the case has none (#3708)
  busyPeriodEnd: z.string().catch(""),
  busyPeriodReason: z.string().catch(""), // why those hours, for the run warning (#3828); "" on older runs
  sentInBusyPeriod: z.number().catch(0), // prompt rows inside that period
  sentOutsideBusyPeriod: z.number().catch(0), // dated prompt rows outside it
  signInSeatsOutsideBusyPeriod: z.number().catch(0), // reserved seats for suspicious sign-ins outside it (#3733)
  promptTokensEstimate: z.number().catch(0), // ~size of the assembled synthesis prompt, in tokens
  // #4417: absent on runs that report neither. The provider's own input count for the accepted call,
  // and the rows left out because the model refused the larger prompt.
  promptTokensReported: z.number().optional().catch(undefined),
  refusedRows: z.number().optional().catch(undefined),
});

export type SynthesisCoverage = z.infer<typeof synthesisCoverageSchema>;

/**
 * Build a coverage snapshot from the raw per-stage event counts (pure). `totalEvents` is the whole
 * forensic timeline; `inWindow` is after the scope filter; `scoped` is after the false-positive/
 * legitimate filter; `considered` is what the model actually saw. Omissions are attributed to their
 * stage and clamped to non-negative (defensive against out-of-order inputs).
 */
export function buildSynthesisCoverage(input: {
  totalEvents: number;
  inWindow: number;
  scoped: number;
  considered: number;
  omittedHighSeverity: number;
  promptTokensEstimate: number;
  // Grouped-detection counts (spec 2026-07-21). Optional: a run with grouping disabled, and any caller
  // that predates it, legitimately reports zero for both.
  groupEntries?: number;
  groupedEvents?: number;
  // Info-severity events deliberately excluded from the prompt. Attributed to their own bucket so the
  // card doesn't blame the size limit for a choice the operator made.
  omittedInfo?: number;
  // Distinct cloud audit operations (#2585) none of whose rows the model was shown. Optional: a
  // case with no cloud audit rows, and any caller that predates it, reports zero.
  omittedCloudOperations?: number;
  periodMediumCut?: PeriodMediumCut | null;
  // #3708: copies folded before selection, and how the sent rows split around the busiest period.
  foldedCopies?: number;
  busyPeriod?: {
    start: string;
    end: string;
    reason?: string;
    inside: number;
    outside: number;
    signInSeats?: number;
  } | null;
}): SynthesisCoverage {
  const nn = (n: number): number => (n > 0 ? n : 0);
  const omittedInfo = nn(input.omittedInfo ?? 0);
  return {
    inWindow: nn(input.inWindow),
    considered: nn(input.considered),
    omittedScope: nn(input.totalEvents - input.inWindow),
    omittedLegitimate: nn(input.inWindow - input.scoped),
    omittedBudget: nn(input.scoped - input.considered - omittedInfo),
    omittedHighSeverity: nn(input.omittedHighSeverity),
    groupEntries: nn(input.groupEntries ?? 0),
    groupedEvents: nn(input.groupedEvents ?? 0),
    omittedInfo,
    omittedCloudOperations: nn(input.omittedCloudOperations ?? 0),
    periodMediumCut: input.periodMediumCut ?? null,
    foldedCopies: nn(input.foldedCopies ?? 0),
    busyPeriodStart: input.busyPeriod?.start ?? "",
    busyPeriodEnd: input.busyPeriod?.end ?? "",
    busyPeriodReason: input.busyPeriod?.reason ?? "",
    sentInBusyPeriod: nn(input.busyPeriod?.inside ?? 0),
    sentOutsideBusyPeriod: nn(input.busyPeriod?.outside ?? 0),
    signInSeatsOutsideBusyPeriod: nn(input.busyPeriod?.signInSeats ?? 0),
    promptTokensEstimate: nn(input.promptTokensEstimate),
  };
}

/**
 * One-line human summary for the dashboard card / report footnote, e.g.
 * "Analysis considered 287 of 412 in-window events (125 omitted: 120 size limit, 5 filtered) · 8
 * high-severity recovered by the safety net · ~61k prompt tokens". Omits each clause that is zero.
 */
export function coverageLabel(c: SynthesisCoverage): string {
  let s = `Analysis considered ${c.considered} of ${c.inWindow} in-window event${c.inWindow === 1 ? "" : "s"}`;
  const omitted = c.omittedBudget + c.omittedLegitimate + c.omittedInfo;
  if (omitted > 0) {
    const parts: string[] = [];
    if (c.omittedBudget > 0) parts.push(`${c.omittedBudget} size limit`);
    if (c.omittedLegitimate > 0) parts.push(`${c.omittedLegitimate} filtered`);
    if (c.omittedInfo > 0) parts.push(`${c.omittedInfo} Info`);
    s += ` (${omitted} omitted: ${parts.join(", ")})`;
  }
  if (c.groupedEvents > 0 && c.groupEntries > 0) {
    s += ` · ${c.groupedEvents} shown as ${c.groupEntries} grouped entr${c.groupEntries === 1 ? "y" : "ies"}`;
  }
  if (c.omittedHighSeverity > 0) s += ` · ${c.omittedHighSeverity} high-severity recovered by the safety net`;
  if (c.omittedCloudOperations > 0) s += ` · ${cloudOperationsNotSent(c.omittedCloudOperations)}`;
  const split = busyPeriodSplit(c);
  if (split) s += ` · ${split}`;
  const cut = periodMediumLeftOut(c.periodMediumCut);
  if (cut) s += ` · ${cut}`;
  if (c.foldedCopies > 0) s += ` · ${duplicateCopiesFolded(c.foldedCopies)}`;
  if (c.omittedScope > 0) s += ` · ${c.omittedScope} outside scope window`;
  const refused = refusedRowsLeftOut(c.refusedRows);
  if (refused) s += ` · ${refused}`;
  const size = promptSizeText(c);
  if (size) s += ` · ${size}`;
  return s;
}

/** "3 cloud operations not sent to the AI" (#2585), for the coverage label. */
export function cloudOperationsNotSent(n: number): string {
  return `${n} cloud operation${n === 1 ? "" : "s"} not sent to the AI`;
}

// #1599: why the stored conclusions no longer match the case, and which mark said so.
const outOfDateSchema = z.object({
  reason: z.string().catch(""),
  at: z.string().catch(""),
  revision: z.number().int().nonnegative().catch(0),
});

// #1595: the analyst's "treat as real intrusion" answer to a simulation verdict. Kept here because
// synthesis already reads this file; record() carries it over, since it is not about one run.
const simulationOverrideSchema = z.object({
  treatAsReal: z.boolean(),
  at: z.string().catch(""),
  by: z.string().catch(""),
});

// #2603: the synthesis model's safety filter stopped the answer and the fallback model (#1734)
// wrote this run's findings. Strict inside, so a malformed record drops the whole notice rather
// than showing one with a blank model name.
const synthFallbackSchema = z.object({
  from: z.string(), // the synthesis model whose safety filter stopped
  to: z.string(), // the fallback model that answered
  safetyStops: z.number().int().nonnegative(),
});
export type SynthFallback = z.infer<typeof synthFallbackSchema>;

export const synthMetaSchema = z.object({
  lastSynthesizedAt: z.string().catch(""),
  lastDiff: z
    .object({
      added: z.array(z.string()).catch([]),
      removed: z.array(z.string()).catch([]),
      severityChanged: z.array(severityChangeSchema).catch([]),
    })
    .nullable()
    .catch(null),
  durationMs: z.number().optional().catch(undefined),
  eventCount: z.number().optional().catch(undefined),
  iocCount: z.number().optional().catch(undefined),
  secondLook: secondLookSchema.nullable().optional().catch(undefined),
  // #1554: the model's own evidence requests from this run, so the second-look BUTTON can still act
  // on them once synthesis no longer sweeps for itself. Absent on runs recorded before this existed.
  modelEvidenceRequests: modelEvidenceRequestsSchema.optional(),
  // Per-class selection counts (investigation-guidance #4): how many events of each selection class the
  // model actually saw this run (anchor / earliest / context / corroborated / technique / rare / spread),
  // so the analyst can see the evidence mix behind the conclusions. Optional/lenient; absent on old files.
  selectionCounts: z.record(z.string(), z.number()).optional().catch(undefined),
  // Synthesis coverage audit (#62): what the model saw vs what was left out, and why.
  coverage: synthesisCoverageSchema.nullable().optional().catch(undefined),
  // Per-model quality telemetry (issue #74): the synthesis model used THIS run, how many findings it
  // produced, how many of those the deterministic Critical/High safety net had to backfill (a proxy for
  // detections the model itself missed), and how many parse retries the call needed (withRetry silently
  // swallowed these before). Lets DFIR_AI_MODEL / DFIR_AI_SYNTH_MODEL be compared empirically across runs.
  // Optional/lenient; absent on old files.
  synthModel: z.string().optional().catch(undefined),
  // #2603: set only when the fallback wrote this run. record() does not carry it over, so the next
  // run on the synthesis model clears it.
  synthFallback: synthFallbackSchema.optional().catch(undefined),
  findingsCount: z.number().optional().catch(undefined),
  highSeverityBackfillCount: z.number().optional().catch(undefined),
  parseRetries: z.number().optional().catch(undefined),
  // #1586: ids of the promoted rows the last persisted synthesis actually SHOWED the model. A
  // promoted row not in this list is new evidence to the next run. A seen-set rather than a time,
  // because lastSynthesizedAt is stamped when a run ends and a row promoted mid-run was never seen.
  promotedShown: z.array(z.string()).optional().catch(undefined),
  // Second-opinion agreement (issue #74): set only by secondOpinion() runs — see secondOpinionPerfSchema.
  secondOpinionPerf: secondOpinionPerfSchema.nullable().optional().catch(undefined),
  // #1599: only four actions start a synthesis. Every other change to the case marks the conclusions
  // out of date instead, and the analyst decides when to pay for a run. `revision` counts the marks
  // and never goes back, so a run can tell whether a mark landed after it started — a clock cannot
  // (two writes in the same millisecond). A real run clears `outOfDate`; see record().
  revision: z.number().int().nonnegative().optional().catch(undefined),
  outOfDate: outOfDateSchema.nullable().optional().catch(undefined),
  simulationOverride: simulationOverrideSchema.optional().catch(undefined),
});

export type SynthMeta = z.infer<typeof synthMetaSchema>;
export type ConclusionsOutOfDate = z.infer<typeof outOfDateSchema>;

const EMPTY: SynthMeta = { lastSynthesizedAt: "", lastDiff: null };

export interface SynthPerfMetrics {
  durationMs: number;
  eventCount: number;
  iocCount: number;
  selectionCounts?: Record<string, number>; // #4: per-class counts of the events the model saw
  coverage?: SynthesisCoverage; // #62: included/omitted coverage audit for this run
  synthModel?: string; // #74: "<provider>/<model>" that ran this synthesis
  synthFallback?: SynthFallback; // #2603: the fallback model wrote this run after a safety stop
  findingsCount?: number; // #74: total findings after this run
  highSeverityBackfillCount?: number; // #74: of those, how many the deterministic safety net added
  parseRetries?: number; // #74: retries the synthesis JSON parse needed
  modelEvidenceRequests?: StoredEvidenceRequest[]; // #1554: what the model said it was not shown
  promotedShown?: string[]; // #1586: promoted rows this run showed the model — no longer "new"
  // #1599: the out-of-date revision the run read before it loaded the case. NOT persisted: record()
  // uses it to decide whether a mark made during the run survives. See record().
  startRevision?: number;
}

export type ModelPerfSnapshot = Pick<
  SynthMeta,
  | "synthModel"
  | "synthFallback"
  | "findingsCount"
  | "highSeverityBackfillCount"
  | "parseRetries"
  | "secondOpinionPerf"
>;

// The report footnote's slice of synth-meta. Built here, beside the type, so a new per-model field
// cannot be added to the snapshot and silently left out of the report (#2603 nearly did that).
export function modelPerfSnapshot(meta: SynthMeta): ModelPerfSnapshot {
  return {
    synthModel: meta.synthModel,
    synthFallback: meta.synthFallback, // #2603: say the fallback wrote it, and why
    findingsCount: meta.findingsCount,
    highSeverityBackfillCount: meta.highSeverityBackfillCount,
    parseRetries: meta.parseRetries,
    secondOpinionPerf: meta.secondOpinionPerf,
  };
}

// #2603: "after opus's safety filter stopped the answer 2 times" — shared by the report footnote.
function fallbackClause(f: SynthFallback): string {
  return ` — the fallback model, after ${f.from}'s safety filter stopped the answer ${f.safetyStops} ${f.safetyStops === 1 ? "time" : "times"}`;
}

// One-line human summary of the per-model quality fields, for the report footnote. Returns null when
// there's nothing to say (no synth model recorded and no second-opinion run). Each clause is omitted
// when its underlying count is zero/absent, mirroring coverageLabel's style.
export function modelPerfLabel(m: ModelPerfSnapshot): string | null {
  const parts: string[] = [];
  if (m.synthModel) {
    let s = `Synthesis ran on **${m.synthModel}**`;
    if (m.synthFallback) s += fallbackClause(m.synthFallback);
    if (m.findingsCount !== undefined)
      s += ` — ${m.findingsCount} finding${m.findingsCount === 1 ? "" : "s"}`;
    if (m.highSeverityBackfillCount) {
      s += ` (${m.highSeverityBackfillCount} recovered by the high-severity safety net, not raised by the model itself)`;
    }
    if (m.parseRetries) s += `, ${m.parseRetries} parse retr${m.parseRetries === 1 ? "y" : "ies"}`;
    parts.push(s + ".");
  }
  const so = m.secondOpinionPerf;
  if (so && (so.modelA || so.modelB)) {
    parts.push(
      `Second opinion — model A (**${so.modelA || "model A"}**) vs model B (**${so.modelB || "model B"}**): agreed on ` +
        `${so.agreementCount} finding${so.agreementCount === 1 ? "" : "s"}, ${so.deltaCount} disagreement${so.deltaCount === 1 ? "" : "s"} ` +
        `(${Math.round(so.agreementRate * 100)}% agreement)${so.referee ? `; referee **${so.referee}**` : ""}.`,
    );
  }
  return parts.length ? parts.join(" ") : null;
}

// Serializes every write to a case's synth-meta (follow-up to #682). record() REPLACES the document
// while recordSecondLook/recordSecondOpinionPerf load-merge-save onto it, and those two are ordered
// by comment ("called AFTER the sweep... so it merges onto the latest record() write") rather than
// by anything enforcing it. A record() landing between a merge method's load and its save is
// silently undone. That is not just a stale timestamp: reportWriter.ts reads secondLook.leads and
// coverage straight out of this file, so a lost merge drops second-look leads from the REPORT.
// MODULE-level: the app builds this store twice (runtimeStores.ts and aiProviders.ts), and the two
// paths that collide here are exactly synthesis and an on-demand route.
const synthMetaLock = new StateLock();

const isSynthMeta = (v: unknown): boolean => isPlainObject(v) && synthMetaSchema.safeParse(v).success;

const notSavedListeners = new Map<string, (caseId: string, warning: string) => void>();

/** Hear about a synthesis card that was not saved. One listener per cases root. */
export function onSynthMetaNotSaved(casesRoot: string, listener: (caseId: string, warning: string) => void) {
  notSavedListeners.set(casesRoot, listener);
}

/**
 * For a card write that follows work already saved: it must not fail that work, so the failure comes
 * back as a warning saying what was not saved, and the case activity log gets it too. A case that no
 * longer takes writes still throws.
 */
export async function orWarn(
  meta: Pick<SynthMetaStore, "reportNotSaved">,
  caseId: string,
  what: string,
  write: Promise<unknown>,
): Promise<string[]> {
  try {
    await write;
    return [];
  } catch (err) {
    if (isCaseWriteRefused(err)) throw err;
    const code = (err as NodeJS.ErrnoException).code ?? "write failed";
    const warning = `Not saved: ${what} (state/synth-meta.json, ${code}). The case results are saved.`;
    getServerLogger().warn(`[synthesis] ${caseId}: ${warning} ${(err as Error).message}`);
    meta.reportNotSaved(caseId, warning);
    return [warning];
  }
}

export class SynthMetaStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "synth-meta.json");
  }

  // A file that cannot be read throws. So does damaged text, naming the file, after its copy is kept.
  async load(caseId: string): Promise<SynthMeta> {
    const { value, damaged } = await readStateKeeping(this.path(caseId), isSynthMeta);
    if (value === undefined && damaged) {
      const consequence = "The next change or synthesis starts a new history; the damaged copy is kept.";
      throw new StateFileCorruptError(caseId, "synth-meta.json", consequence, "it is not valid JSON");
    }
    return value === undefined ? { ...EMPTY } : synthMetaSchema.parse(value);
  }

  // What the writers start from: damaged content (its copy is kept) is no history, so a damaged file
  // never stops the case. A file that cannot be read still throws, and nothing is written.
  private async current(caseId: string): Promise<SynthMeta> {
    const { value } = await readStateKeeping(this.path(caseId), isSynthMeta);
    const parsed = synthMetaSchema.safeParse(value);
    return parsed.success ? parsed.data : { ...EMPTY };
  }

  reportNotSaved(caseId: string, warning: string): void {
    notSavedListeners.get(this.cases.casesRoot)?.(caseId, warning);
  }

  // Record a completed synthesis run: stamp the time, store the findings diff, and
  // optionally store performance metrics (duration, event/IOC counts).
  //
  // #1599: `perf.startRevision` is the revision the run read before it loaded the case. A mark with a
  // HIGHER revision landed while the run was in flight, so the run never saw that change and the
  // marker stays. Anything else is cleared: this run's conclusions are current. `revision` itself is
  // carried over — it must never go back, or an old run could clear a newer mark.
  record(
    caseId: string,
    diff: FindingsDiff,
    at: string = new Date().toISOString(),
    perfIn?: SynthPerfMetrics,
  ): Promise<SynthMeta> {
    const { startRevision, ...perf } = perfIn ?? {};
    return synthMetaLock.runExclusive(caseId, async () => {
      // An unreadable file fails the record: writing over it would drop the analyst's override.
      const cur = await this.current(caseId);
      const pending = cur.outOfDate;
      const keep = pending && startRevision !== undefined && pending.revision > startRevision;
      const meta: SynthMeta = {
        lastSynthesizedAt: at,
        lastDiff: diff,
        ...perf,
        ...(cur.revision !== undefined ? { revision: cur.revision } : {}),
        ...(keep ? { outOfDate: pending } : {}),
        ...(cur.simulationOverride ? { simulationOverride: cur.simulationOverride } : {}),
      };
      await this.write(caseId, meta);
      return meta;
    });
  }

  // #1595: the analyst's simulation override. Load-merge-save like markOutOfDate. It is NOT a mark:
  // the override is applied straight to the stored findings, so the conclusions stay current.
  setSimulationOverride(
    caseId: string,
    treatAsReal: boolean,
    by = "",
    at: string = new Date().toISOString(),
  ): Promise<SynthMeta> {
    return synthMetaLock.runExclusive(caseId, async () => {
      const cur = await this.load(caseId);
      const meta: SynthMeta = { ...cur, simulationOverride: { treatAsReal, at, by } };
      await this.write(caseId, meta);
      return meta;
    });
  }

  // #1595: whether the analyst said "treat as real intrusion". An UNREADABLE or DAMAGED file answers
  // true: it must never quietly turn an analyst's decision back into capped severities.
  async treatAsReal(caseId: string): Promise<boolean> {
    try {
      const { value, damaged } = await readStateKeeping(this.path(caseId), isSynthMeta);
      if (damaged) return true;
      return value !== undefined && synthMetaSchema.parse(value).simulationOverride?.treatAsReal === true;
    } catch {
      return true;
    }
  }

  /** The current out-of-date revision (0 before any mark). Read by synthesize() before it loads the case. */
  async revision(caseId: string): Promise<number> {
    return (await this.current(caseId)).revision ?? 0;
  }

  // #1599: the case changed in a way the stored conclusions do not reflect. Load-merge-save like the
  // two methods below, so the rest of the card survives. The newest reason wins.
  markOutOfDate(caseId: string, reason: string, at: string = new Date().toISOString()): Promise<SynthMeta> {
    return synthMetaLock.runExclusive(caseId, async () => {
      const cur = await this.current(caseId);
      const revision = (cur.revision ?? 0) + 1;
      const meta: SynthMeta = { ...cur, revision, outOfDate: { reason, at, revision } };
      await this.write(caseId, meta);
      return meta;
    });
  }

  // #1676: drop the out-of-date marker WITHOUT recording a run. For a synthesis that had nothing to
  // synthesize (empty forensic timeline, no findings): the empty conclusions already match the case.
  // Same revision rule as record(): a mark newer than `startRevision` landed after the caller read
  // the case, so it stays. The rest of the card — last run, diff, revision — is untouched.
  // `onlyReason` (#3818): clear only a marker with that reason, leaving any other one in place.
  clearOutOfDate(caseId: string, startRevision: number, onlyReason?: string): Promise<SynthMeta> {
    return synthMetaLock.runExclusive(caseId, async () => {
      const cur = await this.current(caseId);
      if (!cur.outOfDate || cur.outOfDate.revision > startRevision) return cur;
      if (onlyReason !== undefined && cur.outOfDate.reason !== onlyReason) return cur;
      const { outOfDate: _cleared, ...rest } = cur;
      await this.write(caseId, rest);
      return rest;
    });
  }

  // Every writer above loads first, so a file that cannot be read is never written over.
  private async write(caseId: string, meta: object): Promise<void> {
    await replaceStateFile(this.path(caseId), JSON.stringify(meta, null, 2), isPlainObject);
  }

  // Keep a synthesis answer that failed parsing or validation in the case's logs folder (#1602), so
  // a model that keeps failing is diagnosable. Lives here because this store already owns the
  // per-model synthesis quality record. Returns the written path.
  saveFailedAnswer(caseId: string, answer: FailedAnswer): Promise<string> {
    return writeFailedAnswer(this.cases.caseDir(caseId), answer);
  }

  // Stamp the second-look sweep result onto the CURRENT synth-meta (#11). Called AFTER the sweep and its
  // (optional) re-synthesis, so it merges onto the latest record() write instead of being clobbered by
  // it. Load-merge-save so the rest of the meta (time/diff/perf) is preserved. `null` clears it.
  recordSecondLook(caseId: string, secondLook: SecondLookMeta | null): Promise<SynthMeta> {
    return synthMetaLock.runExclusive(caseId, async () => {
      const cur = await this.load(caseId);
      const meta: SynthMeta = { ...cur, secondLook };
      await this.write(caseId, meta);
      return meta;
    });
  }

  // Stamp a second-opinion agreement snapshot onto the CURRENT synth-meta (#74). Same load-merge-save
  // shape as recordSecondLook: secondOpinion() runs on demand (not as part of every synthesize() call),
  // so this must merge onto whatever the last record() wrote rather than replace it. `null` clears it.
  recordSecondOpinionPerf(caseId: string, perf: SecondOpinionPerf | null): Promise<SynthMeta> {
    return synthMetaLock.runExclusive(caseId, async () => {
      const cur = await this.load(caseId);
      const meta: SynthMeta = { ...cur, secondOpinionPerf: perf };
      await this.write(caseId, meta);
      return meta;
    });
  }
}
