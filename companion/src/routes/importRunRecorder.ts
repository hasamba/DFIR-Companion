import { hashManifestValue } from "../analysis/analysisRunHash.js";
import {
  importedArtifact,
  investigationFingerprintOfCase,
  STATE_HASH_ID,
} from "../analysis/analysisRunSnapshot.js";
import { baselineEntities, toImportBaseline, type ImportBaseline } from "../analysis/importBaseline.js";
import { importReceipt } from "../analysis/runEntityDelta.js";
import { getCsvPrompt, getLogPrompt } from "../analysis/pipeline.js";
import type { InvestigationState, Severity } from "../analysis/stateTypes.js";
import type { ManifestValue } from "../analysis/analysisRunTypes.js";
import type { RouteContext } from "./context.js";
import { withEvidenceRule } from "../analysis/ai/evidenceRule.js";
import { consumeImportRulesHash } from "../analysis/importRulesRead.js";

export interface ImportRunRecord {
  caseId: string;
  kind: string;
  storedName: string;
  startedAt: string;
  /** What the import was diffed against: the section's baseline, or a full state (job resume). */
  baseline: ImportBaseline | InvestigationState | null;
  minSeverity: Severity | undefined;
  assetHost?: string; // the analyst-declared host for this import (#1496) — part of what shaped the run
  path: "ai" | "deterministic";
  /**
   * The importer options the route parsed beyond the severity floor (THOR `minLevel`, Cyber
   * Triage `fileTelemetry`, LEAPP `platform`, …), keyed by importer. They change what the run
   * produced, so a manifest that omits them does not describe a reproducible run.
   */
  parameters?: Record<string, ManifestValue>;
  /** Every stored file the run read (#2540: a drop-folder batch); `storedName` alone otherwise. */
  storedNames?: readonly string[];
}

/** What recording an import run reads from the context — a drop-folder batch builds this too. */
export type ImportRunContext = Pick<
  RouteContext,
  "options" | "store" | "runStateExclusive" | "importerRegistry"
>;

export async function recordImportRun(ctx: ImportRunContext, input: ImportRunRecord): Promise<void> {
  const { options, store } = ctx;
  if (!options.analysisRunStore || !options.stateStore) return;
  const stateStore = options.stateStore;
  const textProvider = input.path === "ai" ? options.pipeline?.analysisTextProviderModel() : null;
  // #3238: hashed as sent, with the evidence rule the AI-call gate adds.
  const raw = input.kind === "csv" ? getCsvPrompt() : input.kind === "log" ? getLogPrompt() : null;
  const prompt = raw === null ? null : withEvidenceRule(raw);
  const rules = importedRulesHash(input) ?? (await activeRulesHash(ctx));
  const receipt = await importReceiptOfCase(ctx, stateStore, input.caseId, input.baseline);
  await options.analysisRunStore.record(input.caseId, {
    kind: "import",
    startedAt: input.startedAt,
    finishedAt: new Date().toISOString(),
    versions: {
      importer: `${input.kind}/${ctx.importerRegistry().importers.has(input.kind) ? "custom-v1" : "builtin-v1"}`,
      schema: "investigation-state/v1",
      ...(rules ? { rules } : {}),
    },
    input: { artifacts: await importedArtifacts(store, input), ...receipt.input },
    configuration: {
      ...(textProvider ?? {}),
      ...(prompt ? { promptHash: hashManifestValue(prompt) } : {}),
      parameters: {
        importPath: input.path,
        minSeverity: input.minSeverity ?? null,
        ...(input.assetHost ? { assetHost: input.assetHost } : {}), // the analyst's declaration is on the record (#1496)
        ...(input.parameters ?? {}),
      },
      filteringPolicy: {
        forensicMinimumSeverity: input.minSeverity ?? "case-default",
      },
    },
    output: receipt.output,
  });
}

// One at a time: a batch's files are small, and a run record never holds 100 files in memory at once.
async function importedArtifacts(
  store: RouteContext["store"],
  input: ImportRunRecord,
): Promise<Awaited<ReturnType<typeof importedArtifact>>[]> {
  const out = [];
  for (const name of input.storedNames ?? [input.storedName])
    out.push(await importedArtifact(store, input.caseId, name));
  return out;
}

/**
 * The rules the import's pre-grade read (#3591 streamed, #3747 whole-file): every file the record
 * names must have one and they must agree, else undefined and the record falls back to the rules
 * active now. The fallback covers a batch whose files pre-graded with different packs (the pack
 * switched mid-batch) or mixed pre-graded and ungraded files (a Plaso stream, the tagger off); it
 * then names the rules a settle run now would apply, not provably the ones that graded. Exactly these
 * files' entries are consumed either way.
 */
function importedRulesHash(input: ImportRunRecord): string | undefined {
  const hashes = (input.storedNames ?? [input.storedName]).map((name) =>
    consumeImportRulesHash(input.caseId, name),
  );
  const [first] = hashes;
  return first !== undefined && hashes.every((h) => h === first) ? first : undefined;
}

/**
 * The hash of the tagger rules active now — what a settle that runs now applies. The fallback for an
 * import that read no rules itself (the pre-grader off, or a Plaso / Velociraptor / Windows-log stream).
 */
export async function activeRulesHash(ctx: Pick<RouteContext, "options">): Promise<string | undefined> {
  const { taggerStore } = ctx.options;
  return taggerStore ? hashManifestValue((await taggerStore.readActive()).text) : undefined;
}

/**
 * An import's receipt (#1887): what it added and removed (events + IOCs) and the counts before and
 * after, not every id the case holds; the fingerprint still covers the whole case. The hash, the
 * findings and the ids after come from ONE database transaction, inside the state lock, so the
 * counts and change lists describe the snapshot the hash covers. The live import and the import
 * replay (#1891) both record this shape.
 */
export async function importReceiptOfCase(
  ctx: Pick<RouteContext, "runStateExclusive">,
  stateStore: Parameters<typeof investigationFingerprintOfCase>[0],
  caseId: string,
  baseline: ImportBaseline | InvestigationState | null,
): Promise<ReturnType<typeof importReceipt>> {
  const before = baseline ? baselineEntities(toImportBaseline(baseline)) : [];
  const after = await ctx.runStateExclusive(caseId, () => investigationFingerprintOfCase(stateStore, caseId));
  return importReceipt(
    before,
    after.entityIds,
    [{ id: STATE_HASH_ID, sha256: after.sha256 }],
    after.findings,
  );
}
