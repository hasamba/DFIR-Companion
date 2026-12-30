import { createPreGrader, preGradeTimeoutNote } from "./cloudStreamPreGrade.js";
import { inImportPreGradeScope, runInImportPreGrade } from "./importPreGradeScope.js";
import { readTaggerSettings } from "./taggerRun.js";
import { hashManifestValue } from "./analysisRunHash.js";
import { noteRulesRead } from "./importRulesRead.js";
import type { CompiledRuleset } from "./taggerRules.js";
import type { TaggerStore } from "./taggerStore.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { withOverCapRows, type OverCapOptions } from "./importOverCapScope.js";
import { isSuperCapUnlimited, superTimelineCap } from "./superTimelineCap.js";

/**
 * Where an import gets the content tagger's severity rules before its cut (#2303, #3727).
 *
 * The settle tagger runs over the rows an import ADDED to the forensic timeline. A whole-file import
 * decides which rows those are in the shared aggregator — its severity floor and its DFIR_MAX_EVENTS
 * cap — so a row a rule would raise could be cut first, and nothing would ever grade it. The streamed
 * cloud import pre-grades its batches for the same reason (cloudStreamPreGrade.ts); this module gives
 * every whole-file import the same rules, read once, through the aggregator's import scope
 * (importPreGradeScope.ts). The settle tagger still runs afterwards and writes the tags.
 */

export interface PreGradeRules {
  ruleset: CompiledRuleset;
  /** The hash of the same read, so a run record can name the rules that graded (#3591). */
  rulesHash: string;
}

type RulesSource = Pick<TaggerStore, "snapshot"> | undefined;

/**
 * The tagger's ruleset when its severity rules may raise a forensic grade (TAGGER_AUTO on, scope not
 * super-only), or null — exactly when the settle tagger would leave the forensic timeline alone.
 */
export async function loadPreGradeRules(taggerStore: RulesSource): Promise<PreGradeRules | null> {
  const settings = readTaggerSettings();
  if (!settings.auto || settings.scope === "super" || !taggerStore) return null;
  try {
    const snap = await taggerStore.snapshot();
    const rulesHash = hashManifestValue(snap.text);
    noteRulesRead(rulesHash); // the run record of the file this import reads names it (#3747)
    return { ruleset: snap.ruleset, rulesHash };
  } catch {
    return null; // an invalid hand-edited ruleset: the settle tagger skips it too
  }
}

/**
 * Run one whole-file import with the tagger's severity rules applied in its aggregator. Inside an
 * import that already has a scope, `fn` just runs: the outer import's read (or its opt-out) stands.
 * What the import's row limit cuts is collected too, when the analyst keeps every row (#4384).
 */
export function withImportPreGrade<T>(
  taggerStore: RulesSource,
  fn: () => Promise<T>,
  overCap?: OverCapOptions,
): Promise<T> {
  return withOverCapRows(async () => {
    if (inImportPreGradeScope()) return fn();
    const rules = await loadPreGradeRules(taggerStore);
    return rules ? preGraded(rules, fn) : fn();
  }, overCap);
}

/** `fn` under a fresh pre-grader; its regex timeouts are logged when the import ends (#3903). */
async function preGraded<T>(rules: PreGradeRules, fn: () => Promise<T>): Promise<T> {
  const grader = createPreGrader(rules.ruleset);
  try {
    return await runInImportPreGrade(grader, fn);
  } finally {
    preGradeTimeoutNote(grader);
  }
}

/**
 * Run one whole-file import graded by rules the caller already read and checked — an import replay
 * pins the rules it compared with its parent's, so the importer cannot grade with a pack that changed
 * after the check (#3747). With no rules (the pre-grade off), `fn` runs as withImportPreGrade would.
 */
export function withPinnedPreGrade<T>(rules: PreGradeRules | null, fn: () => Promise<T>): Promise<T> {
  return rules ? preGraded(rules, fn) : fn();
}

/**
 * The pipeline methods that stream a stored file. They are not whole-file imports: the cloud stream
 * pre-grades its own batches, the Windows-log disk read opens its scope in importWindowsLogFileLogged
 * (#3752), and the Plaso and Velociraptor streams keep their own path.
 */
const STREAMED_IMPORTS: ReadonlySet<string> = new Set([
  "importCloudFile",
  "importPlasoFile",
  "importVelociraptorFile",
  "importWindowsLogFile",
]);

/** The recorder among an import method's arguments: its options object carries it as `debug`. */
const debugOf = (args: readonly unknown[]): ImportDebugRecorder | undefined =>
  args
    .map((a) => (a && typeof a === "object" ? (a as { debug?: ImportDebugRecorder }).debug : undefined))
    .find(Boolean);

/**
 * `pipeline`, with every whole-file `import*` method run under withImportPreGrade. The entry points
 * that call the pipeline directly (the dispatch table, the hunt collect, the external Velociraptor
 * map, the NG-SIEM search) take their pipeline from here, so a new importer is covered on day one.
 * Every other member is passed through, bound to the real pipeline. No tagger store and a super-timeline
 * limit set: unchanged.
 */
export function preGradedPipeline<P extends object>(
  pipeline: P | undefined,
  taggerStore: RulesSource,
): P | undefined {
  if (!pipeline || (!taggerStore && !isSuperCapUnlimited(superTimelineCap()))) return pipeline;
  return new Proxy(pipeline, {
    get(target, prop) {
      const value: unknown = Reflect.get(target, prop, target);
      if (typeof value !== "function") return value;
      const bound = (...args: unknown[]): unknown => Reflect.apply(value, target, args);
      if (typeof prop !== "string" || !prop.startsWith("import") || STREAMED_IMPORTS.has(prop)) return bound;
      return (...args: unknown[]) =>
        withImportPreGrade(taggerStore, async () => bound(...args), { debug: debugOf(args) });
    },
  });
}
