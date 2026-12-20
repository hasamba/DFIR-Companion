import { randomUUID } from "node:crypto";
import { emptyState, type InvestigationState } from "./stateTypes.js";
import { EMPTY_OUTLINE, type ForensicOutline } from "./forensicRows.js";
import type { StateStore } from "./stateStore.js";
import { rowFactsStamp } from "./rowFacts.js";
import type { IocJournalRef, IocOutline } from "./iocJournal.js";
import { armGrade, disarmGrade, type GradeMode } from "./gradeMark.js";

/**
 * What an import compares itself against (#1874), in place of a full copy of the case held from the
 * moment the import took the case until it settled.
 *
 * - `overview` is every field but the forensic timeline — the IOCs the IOC diff reads, the rename
 *   ledger, the small fields the undo checkpoint restores.
 * - `outline` is the forensic timeline as ids and row ids, in order. A legacy full-state baseline also
 *   carries the three fields the timeline diff reads; a captured one does not (#1874): its diff reads
 *   keys only for the rows the import changed and for `unfresh` (routes/importSettleDiff.ts).
 * - `unfresh` (captured baselines) lists the forensic rows whose row facts were unknown at capture —
 *   null when none could be trusted (analysis/rowFacts.ts).
 * - `journalToken` names the armed import journal (analysis/caseSqliteWorkerRows.ts): the stored
 *   image of every forensic row changed or removed after the snapshot, which is what the undo
 *   checkpoint restores and what "old rows this import touched" means. The snapshot and the arming
 *   are one transaction, so no write can fall between them.
 *
 * A caller that still takes a full snapshot (the Velociraptor hunt and external-ingest paths) hands
 * that state in; `baselineFromState` wraps it with `full` set and no journal, and every step that
 * needs to know which old rows changed then reads the whole timeline instead.
 */
export interface ImportBaseline {
  readonly kind: "import-baseline";
  caseId: string;
  overview: InvestigationState;
  outline: ForensicOutline;
  journalToken: string | null;
  /** The case had no state at capture: no old row exists, so none can have been touched. */
  empty: boolean;
  /** Forensic rows whose facts were unknown at capture (null: every row). Absent on a legacy baseline. */
  unfresh?: number[] | null;
  /** The highest row id at capture: a journaled row above it was inserted by the import (#1874). */
  journalFence?: number;
  /**
   * The IOCs at capture as ids in order (#1874). When set, `overview.iocs` is empty: the IOC diff and
   * the undo checkpoint read the IOC journal instead (analysis/iocJournal.ts).
   */
  iocOutline?: IocOutline;
  /** The full pre-import state, only when a legacy caller supplied one. */
  full?: InvestigationState;
  /**
   * When the snapshot was taken (ISO), read just before it. A row stamped `promotedAt` at or after it
   * was promoted while the import held the case — another writer's row, not the import's (#1904).
   * Absent on a legacy baseline.
   */
  capturedAt?: string;
  /**
   * The grade arm's token (#2909, analysis/gradeMark.ts) when the section armed it — the journal token,
   * or for a case that had no database at capture, the token its new, empty database was armed under.
   * The release drops it.
   */
  gradeToken?: string;
}

export function isImportBaseline(v: unknown): v is ImportBaseline {
  return !!v && typeof v === "object" && (v as { kind?: unknown }).kind === "import-baseline";
}

/**
 * Snapshot the case and arm its import journal. Release it with releaseImportBaseline.
 * `markGrade` (#2909, analysis/gradeMark.ts): also arm the grade mark on every forensic row inserted
 * until the settle starts — only for a section that ends in the settle with the tagger wired.
 */
export async function captureImportBaseline(
  stateStore: StateStore,
  caseId: string,
  opts: { markGrade?: GradeMode } = {},
): Promise<ImportBaseline> {
  const token = randomUUID();
  const capturedAt = new Date().toISOString();
  const captured = await stateStore.captureImportBaseline(caseId, token, rowFactsStamp());
  // Not in the snapshot's transaction, and it need not be: a row another writer inserts in between is
  // still one of the settle's added rows, which its stamp marks (#2909).
  const armed = !!opts.markGrade && (await armGrade(stateStore, caseId, token, opts.markGrade));
  const grade = armed ? { gradeToken: token } : {};
  if (!captured) {
    return {
      ...grade,
      kind: "import-baseline",
      caseId,
      overview: emptyState(caseId),
      outline: { ...EMPTY_OUTLINE },
      journalToken: null,
      empty: true,
      unfresh: [],
      iocOutline: { rowIds: [], ids: [], objects: 0 },
      capturedAt,
    };
  }
  return {
    kind: "import-baseline",
    caseId,
    overview: captured.overview,
    outline: captured.outline,
    journalToken: token,
    ...grade,
    empty: false,
    unfresh: captured.unfresh ?? null,
    ...(captured.fence === undefined ? {} : { journalFence: captured.fence }),
    ...(captured.iocOutline ? { iocOutline: captured.iocOutline } : {}),
    capturedAt,
  };
}

/** Disarm the journal this baseline armed. A newer section's journal is left alone. Never throws. */
export async function releaseImportBaseline(
  stateStore: StateStore,
  baseline: ImportBaseline | null,
): Promise<void> {
  if (baseline?.gradeToken) await disarmGrade(stateStore, baseline.caseId, baseline.gradeToken); // #2909
  if (!baseline?.journalToken) return;
  try {
    await stateStore.disarmImportJournal(baseline.caseId, baseline.journalToken);
  } catch {
    // The next section clears and re-arms it; an armed journal only costs a copy of each row changed.
  }
}

/** A legacy caller's full snapshot as a baseline: no journal, so touched rows are unknown. */
export function baselineFromState(state: InvestigationState): ImportBaseline {
  const rows = state.forensicTimeline ?? [];
  return {
    kind: "import-baseline",
    caseId: state.caseId,
    overview: { ...state, forensicTimeline: [] },
    outline: {
      rowIds: rows.map(() => -1),
      ids: rows.map((e) => e.id),
      timestamps: rows.map((e) => e.timestamp),
      descriptions: rows.map((e) => e.description),
      severities: rows.map((e) => e.severity),
      assets: rows.map((e) => e.asset),
    },
    journalToken: null,
    empty: false,
    full: state,
  };
}

export function toImportBaseline(before: InvestigationState | ImportBaseline): ImportBaseline {
  return isImportBaseline(before) ? before : baselineFromState(before);
}

/**
 * Every entity id the case held before the import — forensic rows then IOCs, one per row, a row
 * without a string id included as it was read (importRunRecorder counts it).
 */
export function baselineEntities(baseline: ImportBaseline): unknown[] {
  return [
    ...baseline.outline.ids,
    ...(baseline.iocOutline ? baseline.iocOutline.ids : baseline.overview.iocs.map((ioc) => ioc.id)),
  ];
}

/** baselineEntities less the forensic rows without a string id. */
export function baselineEntityIds(baseline: ImportBaseline): string[] {
  return [
    ...baseline.outline.ids.filter((id): id is string => typeof id === "string"),
    ...(baseline.iocOutline
      ? (baseline.iocOutline.ids as string[])
      : baseline.overview.iocs.map((ioc) => ioc.id)),
  ];
}

/** Where a baseline's IOC journal is, when it carries an IOC outline (#1874). */
export function iocJournalRef(baseline: ImportBaseline): IocJournalRef | null {
  if (!baseline.iocOutline) return null;
  return {
    caseId: baseline.caseId,
    token: baseline.empty ? null : baseline.journalToken,
    ...(baseline.journalFence === undefined ? {} : { fence: baseline.journalFence }),
    before: baseline.iocOutline,
  };
}
