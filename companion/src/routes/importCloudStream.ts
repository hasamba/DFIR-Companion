import { stat } from "node:fs/promises";
import { join } from "node:path";
import type { InvestigationState } from "../analysis/stateTypes.js";
import { formatImportCancelled, formatImportMerged, formatImportStart } from "../logging/importLog.js";
import { isStreamKind, type StreamKind } from "../analysis/ingest/cloudStreamProviders.js";
import { CLOUD_STREAM_MIN_BYTES } from "../analysis/cloudStreamLimits.js";
import {
  describeCloudStreamDisclosure,
  type CloudStreamDisclosure,
} from "../analysis/cloudStreamDisclosure.js";
import { logActivity } from "../analysis/activityLog.js";
import { loadPreGradeRules } from "../analysis/importPreGrade.js";
import { withRulesReadFor } from "../analysis/importRulesRead.js";
import type { ImportBase, RouteContext } from "./context.js";
import { emitImportDebug } from "./importDebugEmit.js";
import { importPlasoFileLogged } from "./importPlasoStream.js";
import { importVeloFileLogged } from "./importVeloStream.js";
import { importWindowsLogFileLogged, isWindowsLogStreamKind } from "./importWindowsLogStream.js";
import { routeSettleDeps, type SettleContext } from "./routeSettleDeps.js";
import { createStreamInFlight } from "./cloudStreamInFlight.js";

/**
 * The streamed cloud import seen from the routes (#2303). `/import-file`, `/import` and the job
 * resume handler decide here whether a stored upload streams, and run it through one function with
 * its log lines — the cloud twin of importPlasoFileLogged, which every streamed kind shares.
 *
 * A cloud upload streams when it is gzip (it cannot be decoded as one string at all) or at least
 * CLOUD_STREAM_MIN_BYTES; a smaller one keeps the whole-file path, whose output is unchanged. The
 * import's disclosure is kept per case until the route's import-meta write consumes it, so the
 * "last import" record carries the same sentences as the import note and the coverage panel.
 */

/** The refusal for a gzip upload of a kind that does not stream. */
export const GZIP_ONLY_CLOUD =
  "gzip uploads are read only for cloud audit exports (M365 / Entra, AWS CloudTrail, Google Cloud logs, Azure Activity, AWS GuardDuty findings, Microsoft Graph activity logs, Azure Storage logs) — decompress the file and import it again";

/**
 * The kind an upload that cannot be read as one text (gzip, or over the read cap) streams as: flow logs have no stream of their own, and the cloud stream maps each
 * entry by what it is, so such a flow-log export, or a mixed one that starts with a flow, reads there (#4305).
 */
export const diskKind = <K extends string>(kind: K, needsDisk: boolean): K | "cloud" =>
  needsDisk && kind === "gcpflowlog" ? "cloud" : kind;

/** Whether a stored upload of `kind` takes the streaming path. */
export function streamsCloudImport(kind: string, bytes: number, gzip: boolean): kind is StreamKind {
  return isStreamKind(kind) && (gzip || bytes >= CLOUD_STREAM_MIN_BYTES);
}

/** Whether `kind` reads from disk rather than from one string: Plaso always, a cloud kind when it streams. */
export function readsFromDisk(kind: string, bytes: number, gzip: boolean): boolean {
  return kind === "plaso" || streamsCloudImport(kind, bytes, gzip);
}

// Keyed by the import's stored file, never by case alone: a streamed import whose disclosure no
// route consumes (a resumed job) must not lend it to the next, unrelated import of the case (#1063).
const disclosures = new Map<string, CloudStreamDisclosure>();
const keyOf = (caseId: string, storedName: string): string => `${caseId}\n${storedName}`;

function stashDisclosure(caseId: string, storedName: string, d: CloudStreamDisclosure): void {
  for (const k of disclosures.keys()) if (k.startsWith(`${caseId}\n`)) disclosures.delete(k);
  disclosures.set(keyOf(caseId, storedName), d);
}

/** That import's disclosure, once; null when it did not stream. */
export function consumeCloudStreamDisclosure(
  caseId: string,
  storedName: string,
): CloudStreamDisclosure | null {
  const d = disclosures.get(keyOf(caseId, storedName)) ?? null;
  disclosures.delete(keyOf(caseId, storedName));
  return d;
}

/** The import-meta fields a streamed import supplies: its record count and its disclosure. */
export function streamedImportMeta(
  caseId: string,
  storedName: string,
): { linesIn?: number; streamDisclosure?: string[] } {
  const d = consumeCloudStreamDisclosure(caseId, storedName);
  return d ? { linesIn: d.records, streamDisclosure: describeCloudStreamDisclosure(d) } : {};
}

async function importCloudFileLogged(
  ctx: SettleContext,
  caseId: string,
  kind: StreamKind,
  storedPath: string,
  storedName: string,
  base: ImportBase,
): Promise<InvestigationState> {
  const { serverLogger: log, options } = ctx;
  if (!options.pipeline) throw new Error("pipeline is not configured");
  const bytes = await stat(storedPath)
    .then((s) => s.size)
    .catch(() => undefined);
  log.info(formatImportStart({ caseId, label: storedName, kind, bytes }), { caseId });
  const startedAt = Date.now();
  const settle = routeSettleDeps(ctx);
  const preGrade = await loadPreGradeRules(ctx.options.taggerStore); // shared with whole-file imports (#3727)
  // #3803: a kill before the merge leaves its ledger batches "seen"; start-up forgets them. A live
  // collection's page is marked too (#4071): the collection may never be resumed, and a full disk can
  // refuse the first write of a marker made only after the failure.
  const inFlight = createStreamInFlight(ctx.store);
  const entry = { label: base.label, idPrefix: base.idPrefix };
  await inFlight.begin(caseId, entry);
  let stuck: { batches: string[]; reason: string } | undefined; // #4071
  try {
    const { state, disclosure } = await options.pipeline.importCloudFile(caseId, kind, storedPath, {
      label: base.label,
      idPrefix: base.idPrefix,
      importedAt: base.importedAt,
      minSeverity: base.minSeverity,
      debug: base.debug,
      signal: base.signal,
      onForgetFailed: (batches, reason) => void (stuck = { batches, reason }),
      ...(base.skipSummaries ? { skipSummaries: true } : {}),
      ...(base.coverageGroup ? { coverageGroup: base.coverageGroup } : {}),
      ...(base.coverageAccessUnknown ? { coverageAccessUnknown: base.coverageAccessUnknown } : {}),
      ...(base.cloudBatch ? { batch: base.cloudBatch } : {}), // a drop-folder batch (#2540)
      onProgress: (done, total) =>
        void (
          base.onParseProgress?.(done, total, `reading ${kind} records`) ?? base.onProgress?.(done, total)
        ),
      preGradeRules: preGrade?.ruleset ?? null,
      onSuperRows:
        base.cloudBatch?.superRows ??
        (settle ? async (rows) => void (await settle.autoTagImported(caseId, rows)) : undefined),
    });
    stashDisclosure(caseId, storedName, disclosure);
    log.info(formatImportMerged(caseId, storedName, Date.now() - startedAt), { caseId });
    emitImportDebug(caseId, base.debug, "succeeded");
    return state;
  } catch (err) {
    if ((err as Error).name === "AbortError") {
      log.info(formatImportCancelled(caseId, storedName, Date.now() - startedAt), { caseId });
      emitImportDebug(caseId, base.debug, "cancelled");
    }
    throw stuck ? await tellStillSeen(ctx, caseId, storedName, stuck.reason, err) : err;
  } finally {
    // #4071: a switch-off that failed leaves the marker for the next start.
    if (stuck) await inFlight.hold(caseId, { ...entry, batches: stuck.batches });
    else await inFlight.end(caseId, entry);
  }
}

/**
 * #4071: the analyst is told that a failed or cancelled import's records are still "seen" — a server
 * WARN, an import activity line, and a sentence on the error it returns. A cancel stays the cancel.
 */
async function tellStillSeen(
  ctx: SettleContext,
  caseId: string,
  storedName: string,
  reason: string,
  err: unknown,
): Promise<unknown> {
  const detail =
    `Import ${storedName} did not finish, and its records could not be removed from the case's ` +
    `duplicate list (${reason}). Fix the cause (for example a full disk), restart the companion, ` +
    "then import the file again.";
  ctx.serverLogger.warn(`[import] ${caseId}: ${detail}`, { caseId });
  await logActivity(ctx.options.activityLogStore, ctx.options.onActivity, caseId, {
    category: "import",
    action: "import-cleanup-failed",
    detail,
    outcome: "error",
  });
  if (!(err instanceof Error) || err.name === "AbortError") return err;
  return new Error(`${err.message}. ${detail}`, { cause: err });
}

/** Run a stored upload that reads from disk: Plaso, a streamed cloud export, large Velociraptor JSON Lines,
 *  or a large SIEM JSON Lines / Windows Event XML export (#2823). The rules a pre-grade read on the
 *  way are kept for the file's run record (#3591, #3747). */
export function runDiskImport(
  ctx: SettleContext,
  kind: string,
  caseId: string,
  storedPath: string,
  storedName: string,
  base: ImportBase,
): Promise<InvestigationState> {
  return withRulesReadFor(caseId, storedName, () =>
    runDiskImportOf(ctx, kind, caseId, storedPath, storedName, base),
  );
}

function runDiskImportOf(
  ctx: SettleContext,
  kind: string,
  caseId: string,
  storedPath: string,
  storedName: string,
  base: ImportBase,
): Promise<InvestigationState> {
  if (isStreamKind(kind)) return importCloudFileLogged(ctx, caseId, kind, storedPath, storedName, base);
  if (kind === "velociraptor") return importVeloFileLogged(ctx, caseId, storedPath, storedName, base); // #2705
  if (isWindowsLogStreamKind(kind))
    return importWindowsLogFileLogged(ctx, caseId, kind, storedPath, storedName, base); // #2823
  return importPlasoFileLogged(ctx, caseId, storedPath, storedName, base);
}

/**
 * `/import`'s run: the body text is already stored as the evidence file, so a large cloud export is
 * re-read from it in batches; anything else goes to the in-memory importer it always did.
 */
function runStored(
  ctx: RouteContext,
  a: { kind: string; caseId: string; storedName: string; text: string; base: ImportBase },
  dispatch: (kind: string, caseId: string, text: string, base: ImportBase) => Promise<unknown>,
): Promise<unknown> {
  if (!streamsCloudImport(a.kind, a.text.length, false))
    return withRulesReadFor(a.caseId, a.storedName, () => dispatch(a.kind, a.caseId, a.text, a.base)); // #3747
  const storedPath = join(ctx.store.importsDir(a.caseId), a.storedName);
  return runDiskImport(ctx, a.kind, a.caseId, storedPath, a.storedName, a.base);
}

/** `/import-file`'s run for a kind that reads from disk: the stored evidence file is the input. */
function runStoredFile(
  ctx: RouteContext,
  a: { kind: string; caseId: string; storedName: string; base: ImportBase },
): Promise<InvestigationState> {
  const storedPath = join(ctx.store.importsDir(a.caseId), a.storedName);
  return runDiskImport(ctx, a.kind, a.caseId, storedPath, a.storedName, a.base);
}

/** One import name for routes/import.ts, which sits at its file-size ledger. */
export const cloudStream = {
  GZIP_ONLY_CLOUD,
  diskKind,
  streams: streamsCloudImport,
  readsFromDisk,
  runStored,
  runStoredFile,
  importMeta: streamedImportMeta,
};
