export function csvFromRows(
  columns: readonly string[],
  rows: ReadonlyArray<
    Readonly<Record<string, string | number | boolean | null | undefined>>
  >,
): string;

export type HuntRunParameters = Readonly<Record<string, string | number | boolean | null>>;

/** The query, dataset and parameters of the run on screen, and its page (1 on a fresh run). */
export interface HuntRunSnapshot {
  query: string;
  dataset: string;
  parameters: HuntRunParameters;
  page: number;
}

export interface HuntRunRequest {
  query: string;
  dataset: string;
  parameters: HuntRunParameters;
}

export interface HuntRunResult {
  matched?: number;
  nextCursor?: string | null;
}

/** A fresh run starts at page 1; a cursor run keeps the previous run and moves one page on (#3221). */
export function snapshotRun(
  previous: HuntRunSnapshot | null,
  request: HuntRunRequest,
  cursor?: string | null,
): HuntRunSnapshot;

/** The analyst-notebook sentence for the run on screen, with page wording only for paged results. */
export function notebookTextForRun(run: HuntRunSnapshot, result: HuntRunResult): string;
