import { overCapNote } from "./overCapNote.js";
import { writeOverCapRows } from "./overCapWrite.js";
import type { PlasoParseResult } from "../plasoImport.js";
import { deltaSchema } from "../responseSchema.js";
import { applySeverityFloor } from "../severityFloor.js";
import { describeFloor } from "./floorNote.js";
import type { InvestigationState, IocProvenance, Severity } from "../stateTypes.js";
import type { HostRenameRecord } from "../hostRenameRecord.js";
import type { SiemEvent } from "../siemImport.js";
import type { SiemIoc } from "../iocSink.js";
import { aggregateEvents } from "../eventAggregate.js";
import {
  passwordSprayPatterns,
  sprayLowSlowHours,
  sprayPatternToMappedEvent,
  sprayThreshold,
  SPRAY_PATTERNS_MAX,
  type SprayCandidate,
} from "../passwordSprayFanout.js";
import type { StoredAuthObservation } from "../authObservationStore.js";
import type { ImportContext } from "./importContext.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import type { WindowContext } from "../stateMerge.js";
import { settleFailedWrite, withSaveAsCommitPoint, type MergeCommitHooks } from "../mergeCommitCheck.js";
import { undatedTimeNote } from "../undatedTime.js";
import { placeDelta, placeLocated } from "../importRecordPlaces.js";

/**
 * The two shared tails every deterministic importer ends in (#418).
 *
 * They were methods on AnalysisPipeline and members of ImportContext, which meant the AI-tier file
 * carried a hundred lines of pure ingest bookkeeping and every importer's interface advertised two
 * operations it mostly did not use. As free functions over the same ImportContext they read the
 * same at the call site — `noteEmptyImport(ctx, …)` instead of `ctx.noteEmptyImport(…)` — and the
 * code lives where the callers do.
 */

/**
 * The cancel an importer reports before it merged anything (#2425): the case holds nothing of the
 * import, so there is nothing to settle. Named AbortError, like every other cancel.
 */
export class ImportCancelledError extends Error {
  constructor() {
    super("import processing cancelled; stored evidence retained");
    this.name = "AbortError";
  }
}

/**
 * Throws an ImportCancelledError when the import's job was cancelled (#2425). Every importer calls it
 * inside the state lock right before its merge, so a cancel that lands while the import parses or
 * waits for the case merges nothing: the evidence stays stored and the case is as it was before.
 */
export function abortIfCancelled(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw new ImportCancelledError();
}

/**
 * The load → merge → save → announce tail all deterministic imports share.
 *
 * Exported because it was not actually being shared: every wrapper in platformImports.ts had this
 * same block pasted into it, so the one sequence that must stay consistent across importers — take
 * the lock, merge under the import's timestamp, save, announce — existed in a dozen copies free to
 * drift apart (#517).
 *
 * `signal` is checked inside the lock: an import cancelled while queued behind another write to the
 * same case must not merge its delta after the analyst gave up on it.
 */
export async function commitDelta(
  ctx: ImportContext,
  caseId: string,
  delta: ReturnType<typeof deltaSchema.parse>,
  opts: {
    label: string;
    importedAt: string;
    onProgress?: (done: number, total: number) => void | Promise<void>;
    signal?: AbortSignal;
    /**
     * Wait for the progress callback before returning. Only the EVTX importer does, because its
     * callback checkpoints the job and the import is not really finished until that lands. Everyone
     * else fires and forgets, and must keep doing so: awaiting would let a rejected checkpoint mark
     * an import failed AFTER its state was already saved, so the retry would re-import it.
     */
    awaitProgress?: boolean;
  },
): Promise<InvestigationState> {
  return ctx.withStateLock(caseId, async () => {
    abortIfCancelled(opts.signal);
    const state = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    const progress = opts.onProgress?.(1, 1);
    if (opts.awaitProgress) await progress;
    return state;
  });
}

/**
 * Merge a delta into the case, save it and announce the new state — the step every importer ends in.
 * Call it inside `ctx.withStateLock`.
 *
 * With the pipeline's merge (#1874) the merge reads and writes only the rows the delta needs when it
 * can show the result is the full merge's, and the returned state then holds the case metadata, the
 * IOCs it touched and the forensic rows it wrote — not the whole timeline. Without it (minimal and
 * test wirings) this is the full load → merge → save it always was, and returns the whole case.
 * `hooks` (analysis/mergeCommitCheck.ts) is for a caller whose commit point is the save (#3583).
 */
export async function mergeAndSaveDelta(
  ctx: ImportContext,
  caseId: string,
  delta: ReturnType<typeof deltaSchema.parse>,
  windowCtx: WindowContext,
  hooks?: MergeCommitHooks,
): Promise<InvestigationState> {
  // No hooks of the caller's own: "saved" is still the commit point (#3587).
  // Pointers move to the uploaded file here, once: the inner call gets the placed delta (#4191).
  if (!hooks) {
    const at = { label: windowCtx.sourceScreenshots[0] ?? "import", importedAt: windowCtx.timestamp };
    const placed = placeDelta(await writeOverCapRows(ctx, caseId, delta, at)); // #4384
    return saveAsCommitPoint(caseId, windowCtx, (h) => mergeAndSaveDelta(ctx, caseId, placed, windowCtx, h));
  }
  if (ctx.mergeIntoCase) return (await ctx.mergeIntoCase(caseId, delta, windowCtx, hooks)).state;
  const state = await ctx.mergeWithAliases(await ctx.opts.stateStore.load(caseId), delta, windowCtx);
  return saveWithHooks(ctx, caseId, state, delta, windowCtx, hooks);
}

/**
 * Save a state an importer merged itself (it loaded the whole case to weigh the import against it)
 * and announce it, with "saved" as the commit point (#3587): a notice that throws after the save, or
 * a save that committed and then lost its reply, keeps the import.
 */
export function saveMergedState(
  ctx: ImportContext,
  caseId: string,
  state: InvestigationState,
  delta: ReturnType<typeof deltaSchema.parse>,
  windowCtx: WindowContext,
): Promise<InvestigationState> {
  return saveAsCommitPoint(caseId, windowCtx, (h) => saveWithHooks(ctx, caseId, state, delta, windowCtx, h));
}

function saveAsCommitPoint(
  caseId: string,
  windowCtx: WindowContext,
  run: (hooks: MergeCommitHooks) => Promise<InvestigationState>,
): Promise<InvestigationState> {
  return withSaveAsCommitPoint(caseId, windowCtx.sourceScreenshots[0] ?? "import", run);
}

async function saveWithHooks(
  ctx: ImportContext,
  caseId: string,
  state: InvestigationState,
  delta: ReturnType<typeof deltaSchema.parse>,
  windowCtx: WindowContext,
  hooks: MergeCommitHooks,
): Promise<InvestigationState> {
  let acknowledged = false;
  try {
    await ctx.opts.stateStore.save(state);
    acknowledged = true;
  } catch (err) {
    // Rethrows unless the case shows the save landed (#3583).
    await settleFailedWrite(ctx.opts.stateStore, caseId, state, delta, windowCtx, hooks, err);
  }
  if (acknowledged) hooks.onSaved(state);
  ctx.opts.onState?.(state);
  return state;
}

/**
 * The IOC rows of a delta from a parser's sink: a stable id per import, and the sink's provenance
 * marker (#1266 client-reported, #1459/#1461 mentioned) carried across. This field whitelist is the
 * only seam between a parser and mergeDelta, and the pasted one-liner it replaces dropped the marker
 * silently (#1471): every Cyber Triage / Plaso / Hayabusa value reached the case unmarked while the
 * parser tests stayed green. platformImports.ts fixed its own copies for #1266; this is the shared one.
 */
export function deltaIocs(
  iocs: readonly SiemIoc[],
  idPrefix: string,
): { id: string; type: SiemIoc["type"]; value: string; provenance?: IocProvenance }[] {
  return iocs.map((c, i) => ({
    id: `${idPrefix}i${i + 1}`,
    type: c.type,
    value: c.value,
    ...(c.provenance ? { provenance: c.provenance } : {}),
  }));
}

// Record an import that parsed cleanly but contributed nothing.
//
// Every deterministic importer guards on "no events (and no IOCs) → return the state unchanged".
// That guard is correct — an empty delta must not be merged — but returning silently meant the
// file was 202-accepted, stored under `imports/`, and left NO trace in the case: the analyst had
// no way to tell "ingested and understood" from "silently dropped". On the northpeak benchmark
// that hid Zeek conn.json contributing zero events out of 75,951 records, the largest artifact in
// the case. A note costs one small timeline row and makes the outcome legible.
//
// `total` is the importer's own parsed-record count, so the note says how much was READ, not just
// that nothing came out — "0 events from 0 records" (wrong format) and "0 events from 75,951
// records" (understood but uninteresting) are very different problems.
/**
 * What the case already knows about its hosts (#1495), for a Windows-log parser to seed its rename
 * map with: the renames earlier imports learned and the collector identities seen. Read before the
 * parse — every import path holds the per-case import lock, so no other import can move the ledger
 * between this read and the merge. A missing case or state yields nothing, never an error here.
 */
export async function knownHostIdentity(
  ctx: ImportContext,
  caseId: string,
): Promise<{ knownRenames: HostRenameRecord[]; collectorHostnames: string[] }> {
  try {
    // The overview load skips the forensic timeline and the IOC list, the arrays that grow with the
    // evidence (#1874): the ledger is case metadata, so there is no need to read and hold either.
    const state = await ctx.opts.stateStore.loadOverviewWithoutIocs(caseId);
    return { knownRenames: state.hostRenames ?? [], collectorHostnames: state.collectorHostnames ?? [] };
  } catch {
    return { knownRenames: [], collectorHostnames: [] };
  }
}

/** The ledger fields a Windows-log parse result hands to its delta (#1495); absent when empty. */
export function hostIdentityDelta(parsed: {
  hostRenames: readonly HostRenameRecord[];
  collectorHostnames: readonly string[];
}): { hostRenames?: HostRenameRecord[]; collectorHostnames?: string[] } {
  return {
    ...(parsed.hostRenames.length ? { hostRenames: [...parsed.hostRenames] } : {}),
    ...(parsed.collectorHostnames.length ? { collectorHostnames: [...parsed.collectorHostnames] } : {}),
  };
}

/**
 * Record a deterministic wrapper's parse for the import's debug recorder (#1736): records in, events
 * kept after the gate-aware floor, the rows that floor removed, and the records no event represents.
 * Counts only — never an event's content.
 */
export function noteParsed(
  debug: ImportDebugRecorder | undefined,
  total: number,
  raw: readonly unknown[],
  kept: readonly { count?: number }[],
): void {
  if (!debug) return;
  debug.omitted("below_severity_floor", raw.length - kept.length);
  const represented = kept.reduce((n, e) => n + (e.count ?? 1), 0);
  debug.counts({ total, kept: kept.length, dropped: Math.max(0, total - represented) });
}

export async function noteEmptyImport(
  ctx: ImportContext,
  caseId: string,
  opts: {
    label: string;
    importedAt: string;
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder;
  },
  kind: string,
  total: number,
  // What the importer could still say about the upload's shape (a memory export that holds zero
  // rows, a layout not read) — the analyst sees it even when a severity floor left no event.
  // Rendered as a "; "-joined clause after the base sentence, the same shape the non-empty
  // notes use for the same text (#1300) — never a parenthetical, which nested a second em-dash
  // and read as an aside rather than the cause.
  detail?: string,
): Promise<InvestigationState> {
  opts.debug?.counts({ total, kept: 0 });
  opts.debug?.observed("no_events");
  const delta = deltaSchema.parse({
    findings: [],
    iocs: [],
    mitreTechniques: [],
    forensicEvents: [],
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `${kind} import: no events from ${total} record(s) — nothing added to the case` +
      (detail ? `; ${detail}` : ""),
    summary: "",
  });
  return commitDelta(ctx, caseId, delta, opts);
}

/**
 * A drop-folder batch's one case-timeline note for the files that added nothing (#2540): the note
 * those files would each have merged on their own, committed once under the batch's label.
 */
export async function commitImportNote(
  ctx: ImportContext,
  caseId: string,
  note: string,
  opts: { label: string; importedAt: string },
): Promise<InvestigationState> {
  const delta = deltaSchema.parse({
    findings: [],
    iocs: [],
    mitreTechniques: [],
    forensicEvents: [],
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: note,
    summary: "",
  });
  return commitDelta(ctx, caseId, delta, opts);
}

// Shared tail of both Plaso entry points: apply the severity floor, build the delta and merge it
// into the case state. (Keeping this in one place means the in-memory and streaming importers
// produce identical timeline rows / IOCs / notes.)
export async function persistPlasoParsed(
  ctx: ImportContext,
  caseId: string,
  parsedRaw: PlasoParseResult,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    minSeverity?: Severity;
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder;
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Plaso", parsed.total);

  const raw = {
    findings: [],
    iocs: deltaIocs(parsed.iocs, opts.idPrefix),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["Plaso"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Plaso import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} row(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      `, ${parsed.iocs.length} IOC(s)` +
      undatedTimeNote(parsedRaw.undatedTimes),
    summary: "",
  };

  return commitDelta(ctx, caseId, deltaSchema.parse(raw), opts);
}

// Cross-upload password-spray detection (#1104, second half of 930.5 / 931.3). Shared by
// importEcar and importM365 so the query-window bound, the per-batch dominance filter (never
// double-report an episode a within-upload row already explains), and the truncation-disclosure
// rule live in exactly one place.
//
// Returns [] whenever ctx.opts.authObservationStore is absent (minimal/test wirings) or this
// upload's own parse produced no spray candidates at all — today's within-upload-only behavior,
// unchanged.
export interface CrossUploadSprayResult {
  events: SiemEvent[];
  // Set when this batch's own evidence spans more than the store's retention (#1286, #2301).
  // `AuthObservationStore.pruneIfDue` sets aside rows older than the NEWEST stored evidence minus the
  // retention span (evidence time, never the wall clock), so this batch's own earliest
  // observations are pruned by its own latest ones — a LATER upload cannot be correlated with
  // them. Non-empty only when that condition holds, so a caller can fold it into the timeline
  // note it already emits; empty string otherwise.
  retentionNote: string;
  /** The stored history read was capped, so its oldest sign-ins were not matched (#4018). */
  truncated: boolean;
}

export async function crossUploadSprayRows(
  ctx: ImportContext,
  caseId: string,
  opts: { idPrefix: string; importedAt: string; label: string },
  sprayCandidates: SprayCandidate[],
  meta: { source: string; importer: string; mappingVersion: string },
  // The richer sign-in observations to store in place of the bare spray candidates (#2301) — a
  // superset that also keeps MFA interruptions. Stored even when no spray candidate exists.
  observations?: ReadonlyArray<Omit<StoredAuthObservation, "importBatch">>,
  // Which upload holds them (#4063): its ownership batch, and the sign-ins of records the case
  // already holds.
  holder?: { batch: string; shared?: ReadonlyArray<Omit<StoredAuthObservation, "importBatch">> },
): Promise<CrossUploadSprayResult> {
  const store = ctx.opts.authObservationStore;
  if (!store) return { events: [], retentionNote: "", truncated: false };
  // Stored with the pointer into the uploaded file (#4191); a row of this import is placed at its merge.
  const stamp = (o: Omit<StoredAuthObservation, "importBatch">) =>
    placeLocated({ ...o, importBatch: opts.idPrefix });
  const stamped = observations?.map(stamp);
  const upload = holder && {
    batch: holder.batch,
    label: opts.label,
    shared: holder.shared?.map(stamp),
    pending: true, // until the importer's merge lands (signInAttempt.ts)
  };
  if (!sprayCandidates.length) {
    if (stamped?.length || upload?.shared?.length) await store.append(caseId, stamped ?? [], upload);
    return { events: [], retentionNote: "", truncated: false };
  }

  const withBatch: SprayCandidate[] = sprayCandidates.map((c) => ({ ...c, importBatch: opts.idPrefix }));

  // The bound is the SMALLER of the detector's own slow-spray window and the store's retention —
  // never the larger. A wider bound would load the whole retention window into every import for a
  // detector whose own episodes never span more than sprayLowSlowHours() anyway.
  const windowHours = Math.min(sprayLowSlowHours(), store.retentionHours());
  // Anchored on this BATCH's OWN earliest event time, never on `opts.importedAt` (server wall-clock
  // at request time) or `Date.now()` (#1237): `store.queryWindow` filters stored observations by
  // their own event timestamp, so anchoring on import time silently misses every prior observation
  // once an upload's events are older than `windowHours` relative to NOW — the common case in DFIR,
  // where uploads are almost always of past activity with arbitrary lag (a 3-day-old export, a
  // re-upload, any batch processed days after capture). Anchoring on the batch's own earliest event
  // time keeps the window centered on the evidence, exactly the case the store's own header sells:
  // a low-and-slow spray uploaded in daily batches is still detected however stale the upload is.
  // A loop, not `Math.min(...times)` / `Math.max(...times)`: there is one candidate per sign-in or
  // logon of the whole upload, and a spread passes one argument each — it overflows the call stack
  // at about 125,000 of them (#2827).
  let earliestMs = Infinity;
  let latestMs = -Infinity;
  for (const c of withBatch) {
    const ms = Date.parse(c.timestamp);
    if (!Number.isFinite(ms)) continue;
    if (ms < earliestMs) earliestMs = ms;
    if (ms > latestMs) latestMs = ms;
  }
  const hasBatchTime = Number.isFinite(earliestMs);
  const importedAtMs = Date.parse(opts.importedAt);
  const anchorMs = hasBatchTime ? earliestMs : Number.isFinite(importedAtMs) ? importedAtMs : Date.now();
  const sinceIso = new Date(anchorMs - windowHours * 3_600_000).toISOString();

  // Retention-age disclosure (#1286): if this batch's own earliest event already predates the
  // retention horizon, cross-upload matching for it is effectively dead — see CrossUploadSprayResult.
  // The wording is one-directional on purpose (#1299): the query below still RUNS for this batch
  // and can match prior observations of the same age that survived the throttled prune, so the
  // note must not say it "could not run". What is lost is the other direction — a LATER upload
  // cannot reach this batch once the wall-clock prune removes it.
  const retentionHoursValue = store.retentionHours();
  const newestMs = hasBatchTime ? latestMs : anchorMs;
  const retentionExceeded = anchorMs < newestMs - retentionHoursValue * 3_600_000;
  const retentionNote = retentionExceeded
    ? `cross-upload spray matching for this batch is limited — its evidence predates the ${retentionHoursValue}h auth-observation retention window, so later uploads cannot be correlated with it`
    : "";

  // Query BEFORE appending this upload's own observations, so `combined` is built by hand instead
  // of writing then reading the same rows back (no round trip, and no risk of the query cap
  // dropping the candidates this very call is about to write).
  const { observations: stored, truncated } = await store.queryWindow(caseId, sinceIso, { sprayOnly: true });
  // Only failed/success rows with a source IP are spray attempts (#2301): an MFA interruption or
  // any other outcome the store keeps for fatigue detection must never inflate a spray count.
  const sprayRows = stored.filter((o) => (o.outcome === "failed" || o.outcome === "success") && o.sourceIp);
  const priorCandidates: SprayCandidate[] = sprayRows.map((o) => ({
    timestamp: o.timestamp,
    account: o.account,
    sourceIp: o.sourceIp,
    hostOrTenant: o.hostOrTenant,
    outcome: o.outcome as SprayCandidate["outcome"],
    // Another upload's record: cited under its import, as the other stored sign-in rows do (#4191).
    locator: `${o.importBatch}:${o.locator}`,
    importBatch: o.importBatch,
  }));

  const threshold = sprayThreshold();
  const crossPatterns = passwordSprayPatterns([...priorCandidates, ...withBatch])
    // A combined episode is reported ONLY when no single batch's own count already meets the
    // threshold — otherwise the within-upload pass (unchanged, runs separately) already emitted a
    // row for it, and this one would be a duplicate with a different aggKey (an earlier `start`
    // pulled back by the older stored observations).
    .filter((p) => p.importBatches.length > 1 && Math.max(...Object.values(p.accountsByBatch)) < threshold)
    .slice(0, SPRAY_PATTERNS_MAX)
    .map((p) => sprayPatternToMappedEvent(p, { ...meta, crossUpload: true, truncatedHistory: truncated }));
  // aggregateEvents does the MappedEvent -> SiemEvent conversion (mitre -> mitreTechniques,
  // sourceRecordId bookkeeping) every other importer output goes through before it can enter a
  // delta — sprayPatternToMappedEvent alone is not that shape. No minSeverity here: the caller
  // applies the floor once, to the combined [...sourceEvents, ...crossRows] array.
  const crossRows = aggregateEvents(crossPatterns, { maxEvents: SPRAY_PATTERNS_MAX + 1 }).events;

  const toStore: StoredAuthObservation[] = withBatch.map((c) =>
    stamp({
      timestamp: c.timestamp,
      account: c.account,
      sourceIp: c.sourceIp,
      hostOrTenant: c.hostOrTenant,
      outcome: c.outcome,
      locator: c.locator,
      importer: meta.importer,
    }),
  );
  await store.append(caseId, stamped ?? toStore, upload);

  return { events: crossRows, retentionNote, truncated };
}
