import type { IocAttributionStore } from "../iocAttributionStore.js";
import type { WindowContext, mergeDelta } from "../stateMerge.js";
import type { CaseMergeResult } from "../caseMerge.js";
import type { MergeCommitHooks } from "../mergeCommitCheck.js";
import type { InvestigationState } from "../stateTypes.js";
import type { StateStore } from "../stateStore.js";
import type { SuperTimelineStore } from "../superTimelineStore.js";
import type { AuthObservationStore } from "../authObservationStore.js";
import type { CloudStateStore } from "../cloudStateStore.js";
import type { CloudRecordStore } from "../cloudRecordStore.js";
import type { BulkImportSink } from "./velociraptorBulk.js";
import type { SigmaImportGrader } from "../sigmaImportGrade.js";

/**
 * What an importer needs from the pipeline, and nothing else (#384).
 *
 * The 36 import methods on AnalysisPipeline were 1,779 of its lines, and between them they reached
 * for exactly FIVE members of `this`. That is what makes them extractable: they are not entangled
 * with the class, they are long. Each one parses its own format, builds a delta, and hands it to
 * the same three collaborators.
 *
 * So this is the seam. An importer takes an ImportContext instead of being a method, and
 * AnalysisPipeline satisfies the interface structurally — it keeps its public import methods as
 * one-line delegations, so every route and test calling `pipeline.importThor(...)` is untouched.
 *
 * WHY AN INTERFACE RATHER THAN PASSING THE PIPELINE. The type says what an importer is allowed to
 * do. An importer cannot reach for the AI providers, the hypothesis store or the synthesis path,
 * because they are not on this type — which is the boundary that keeps deterministic import
 * deterministic. `analysis/ingest` sits at tier 3 and `analysis/ai` at tier 5 for the same reason;
 * this interface is that rule expressed where the compiler can enforce it.
 *
 * THREE members now, not the five #384 counted: `noteEmptyImport` and `persistPlasoParsed` were
 * import bookkeeping that only ingest ever called, so #418 moved them to `importState.ts` as free
 * functions over this same context. A seam this narrow is worth keeping narrow.
 */
export interface ImportContext {
  /**
   * The only two pipeline options an importer touches, out of the ~40 on PipelineOptions.
   *
   * Enumerated rather than widened to PipelineOptions for two reasons. It states the real
   * dependency -- load state, save state, announce the new state -- and it keeps the AI providers,
   * hypothesis store and synthesis knobs out of reach of deterministic import. It also avoids
   * importing PipelineOptions from pipeline.ts, which would be an ingest -> ai edge: upward, and
   * rejected by check:boundaries.
   */
  readonly opts: {
    stateStore: StateStore;
    onState?: (state: InvestigationState) => void;
    // One importer needs this: sandbox reports (#932 item 5). Their rows are LAB evidence and never
    // enter the forensic timeline, so importSandbox appends them here directly instead of putting
    // them in the delta. Optional because minimal wirings (tests) have no super-timeline; the
    // importer then reports the rows as dropped rather than falling back into the forensic timeline.
    superTimelineStore?: SuperTimelineStore;
    // Cross-upload password-spray detection (#1104). Optional for the same reason as
    // superTimelineStore: minimal/test wirings have no observation store, and importEcar/importM365
    // then skip the cross-upload pass entirely — exactly today's within-upload-only behavior, no
    // regression for a caller that doesn't wire it.
    authObservationStore?: AuthObservationStore;
    // Configuration-snapshot observations (#2305). Optional for the same reason: without it every
    // snapshot row reads as new and the import note says so.
    cloudStateStore?: CloudStateStore;
    // Cloud-record dedup + provenance (#2301). Optional for the same reason: without it the cloud
    // importers neither dedup nor keep record provenance — the pre-#2301 behavior.
    cloudRecordStore?: CloudRecordStore;
    // The batched Velociraptor driver's stores (#1439). Optional for the same reason: minimal/test
    // wirings have none, and importVelociraptor then takes the whole-file path for every size.
    bulkImportSink?: BulkImportSink;
    // Import-time Sigma rules (#2202), read by the CloudTrail and M365/Entra importers. Optional for
    // the same reason: minimal/test wirings have none, and those importers then grade exactly as
    // they did before #2202.
    sigmaGrader?: SigmaImportGrader;
    // The analyst's IOC labels (#4008): an `attacker` address grades an app sign-in High. Optional: without
    // it the label is not read.
    iocAttributionStore?: IocAttributionStore;
  };

  /**
   * Serialise a read-modify-write against one case's state.
   *
   * CAUTION, carried over from the pipeline: never call this from inside another withStateLock
   * callback for the SAME caseId — it nests onto the outer call's unresolved promise and deadlocks.
   */
  withStateLock<T>(caseId: string, fn: () => Promise<T>): Promise<T>;

  /** mergeDelta plus the case's analyst IOC-merge aliases (#82), so merged duplicates stay folded. */
  mergeWithAliases(
    state: InvestigationState,
    delta: Parameters<typeof mergeDelta>[1],
    ctx: WindowContext,
  ): Promise<InvestigationState>;

  /**
   * Merge a delta into the case, save it and announce it (#1874): incrementally when the merge can
   * show the result is the full merge's, fully otherwise (analysis/caseMerge.ts). Call inside
   * withStateLock. Absent in minimal wirings, where mergeAndSaveDelta loads, merges and saves.
   */
  mergeIntoCase?(
    caseId: string,
    delta: Parameters<typeof mergeDelta>[1],
    ctx: WindowContext,
    hooks?: MergeCommitHooks,
  ): Promise<CaseMergeResult>;
}

/**
 * Builds `ImportContext["opts"]` as LIVE getters over `source` (never a snapshot — see the `opts`
 * doc comment above). Pulled out of `AnalysisPipeline`'s constructor, which is ledgered near the
 * 800-line file-size limit (CLAUDE.md §5), so a future field here costs one line at the call site.
 */
export function buildImportOpts(source: {
  readonly stateStore: StateStore;
  readonly onState?: (state: InvestigationState) => void;
  readonly superTimelineStore?: SuperTimelineStore;
  readonly authObservationStore?: AuthObservationStore;
  readonly cloudStateStore?: CloudStateStore;
  readonly cloudRecordStore?: CloudRecordStore;
  readonly bulkImportSink?: BulkImportSink;
  readonly sigmaGrader?: SigmaImportGrader;
  readonly iocAttributionStore?: IocAttributionStore;
}): ImportContext["opts"] {
  return {
    get iocAttributionStore() {
      return source.iocAttributionStore;
    },
    get stateStore() {
      return source.stateStore;
    },
    get onState() {
      return source.onState;
    },
    get superTimelineStore() {
      return source.superTimelineStore;
    },
    get authObservationStore() {
      return source.authObservationStore;
    },
    get cloudStateStore() {
      return source.cloudStateStore;
    },
    get cloudRecordStore() {
      return source.cloudRecordStore;
    },
    get bulkImportSink() {
      return source.bulkImportSink;
    },
    get sigmaGrader() {
      return source.sigmaGrader;
    },
  };
}
