// #3503: the provenance badge's read. classifyIocProvenance asks one thing per IOC — is it named by
// any row graded Low or higher? — so only those rows can change its answer. Reading them straight
// from the case database replaces a term-index lookup over every IOC value plus a fetch of every
// candidate row, which on a large case was nearly the whole super-timeline (minutes, gigabytes).
//
// #3660: the rows come in pages the main thread pulls one at a time — ask, parse, hand to the
// index, yield, ask again — so no single reply carries the whole graded set. As one reply it froze
// the server for 9-30 s while a large case opened. The pages are not one database snapshot, so a
// read that saw a write submitted for the case starts over from the overview; after
// IOC_GRADED_RESTARTS restarts it answers busy (the dashboard retries) rather than fall back to the
// one big read that froze the server.
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import { CANONICAL_EVENT_SCHEMA_VERSION, upgradeForensicEvent } from "./canonicalEvent.js";
import { SEVERITY_RANK } from "./forensicGate.js";
import {
  classifyIocProvenance,
  createIocSeverityRankIndex,
  type IocProvenance,
  type IocRankFields,
} from "./iocProvenance.js";
import { yieldToEventLoop } from "./yieldToEventLoop.js";
import { logLine } from "../logging/serverLogger.js";
import type { ForensicEvent, InvestigationState, Severity } from "./stateTypes.js";

/** The grades that make an IOC detection-linked: the ones classifyIocProvenance counts. */
export const DETECTION_SEVERITIES: readonly Severity[] = (Object.keys(SEVERITY_RANK) as Severity[]).filter(
  (s) => SEVERITY_RANK[s] >= SEVERITY_RANK.Low,
);

/** Rows in one page. */
export const IOC_GRADED_PAGE_ROWS = 2000;
/** Payload text in one page, past its first row: bounds the main thread's parse of one page. */
export const IOC_GRADED_PAGE_CHARS = 4_000_000;
/** Restarts after a write lands mid-read, before the read answers busy. */
export const IOC_GRADED_RESTARTS = 2;

/** A read restarted IOC_GRADED_RESTARTS times and still saw writes: busy, try again shortly. */
export class IocGradedReadBusyError extends Error {
  constructor() {
    super("the case kept changing while the IOC badges were read — retry shortly");
    this.name = "IocGradedReadBusyError";
  }
}

export interface IocGradedPagingOptions {
  pageRows?: number;
  pageChars?: number;
  /** Stops the read before its next page: the promise rejects with the signal's reason. */
  signal?: AbortSignal;
  /** Asked when each page arrives, before it is used: true abandons the read ("moved"). */
  moved?: () => boolean;
}

/** A graded row as the badge reads it: its id and the fields the severity-rank index looks at. */
export type IocGradedRow = IocRankFields & { id: string };

// The worker's column order (GRADED_FIELDS). A row with an older or no envelope comes whole and is
// upgraded, as every row was before.
function toGradedRow(text: string): IocGradedRow {
  if (!text.startsWith("[")) return upgradeForensicEvent(JSON.parse(text) as ForensicEvent);
  const [id, severity, description, sha256, md5, srcIp, dstIp, path] = JSON.parse(text);
  return {
    id,
    severity,
    description: description ?? "",
    sha256: sha256 ?? undefined,
    md5: md5 ?? undefined,
    srcIp: srcIp ?? undefined,
    dstIp: dstIp ?? undefined,
    path: path ?? undefined,
  };
}

interface GradedPage {
  payloads: string[];
  lastRowId: number;
  done: boolean;
  /** The database file the page was read from ("absent" when there was none). */
  file: string;
}

/**
 * Every forensic and super row graded Low or higher, in row order, handed to `add` a page at a
 * time with a turn of the event loop between pages. Call after the case is migrated.
 */
export async function streamIocGradedRows(
  dbPath: string,
  add: (rows: IocGradedRow[]) => void,
  options: IocGradedPagingOptions = {},
): Promise<"done" | "moved"> {
  const { signal, moved } = options;
  let afterRowId = 0;
  let file: string | undefined;
  for (;;) {
    signal?.throwIfAborted();
    const page = await caseSqliteWorker.request<GradedPage>({
      op: "iocProvenanceGradedPage",
      dbPath,
      severities: [...DETECTION_SEVERITIES],
      afterRowId,
      maxRows: options.pageRows ?? IOC_GRADED_PAGE_ROWS,
      maxChars: options.pageChars ?? IOC_GRADED_PAGE_CHARS,
      schemaVersion: CANONICAL_EVENT_SCHEMA_VERSION,
    });
    signal?.throwIfAborted();
    // A write submitted since the read began, or a different file under the path (a case folder
    // restored or moved between pages, which the pool never counts as a write): start over.
    if (moved?.() || (file !== undefined && page.file !== file)) return "moved";
    file = page.file;
    add(page.payloads.map(toGradedRow));
    if (page.done) return "done";
    afterRowId = page.lastRowId;
    await yieldToEventLoop();
  }
}

/**
 * The provenance badge of every IOC, from the overview and the Low+ rows read at one write sequence
 * of `dbPath`: a write submitted while they were read restarts the whole read, overview included
 * (the write may have changed the IOC list). Rejects with IocGradedReadBusyError when it never held.
 */
export async function buildGradedProvenance(
  loadOverview: () => Promise<InvestigationState>,
  dbPath: string,
  options: Omit<IocGradedPagingOptions, "moved"> & { restarts?: number } = {},
): Promise<Record<string, IocProvenance>> {
  const restarts = options.restarts ?? IOC_GRADED_RESTARTS;
  for (let attempt = 0; attempt <= restarts; attempt++) {
    const sequence = caseSqliteWorker.writeSequence(dbPath);
    const state = await loadOverview();
    const index = createIocSeverityRankIndex(state.iocs);
    if (state.iocs.length === 0) return classifyIocProvenance(state.iocs, index.finish());
    const moved = (): boolean => caseSqliteWorker.writeSequence(dbPath) !== sequence;
    const outcome = await streamIocGradedRows(dbPath, (events) => index.add(events), { ...options, moved });
    if (outcome === "done") return classifyIocProvenance(state.iocs, index.finish());
    logLine(
      `[ioc-provenance] the case changed while its IOC badges were read: restart ${attempt + 1}/${restarts}`,
    );
  }
  throw new IocGradedReadBusyError();
}
