// #3660: the whole-case state read, with its forensic rows in pages.
//
// As one worker reply (the overview plus every forensic row as parsed objects) a large case's load
// froze the server for 11-14 s while the main thread took the structured clone in. Now the worker
// answers the overview, then the forensic rows as raw JSON strings a page at a time: this thread
// asks for a page, parses it, yields a turn of the event loop, and asks for the next. No reply is
// larger than one page (PAGE_ROWS rows, and past the first row PAGE_CHARS characters).
//
// Every page comes from one read transaction on one reader thread (caseSqliteWorkerLoadState.ts,
// caseSqliteWorkerPool.ts withReadSession), so the result is the same database version the single
// read would have returned, in the same order: a save that lands between pages is not seen, and a
// restore waits for the read to finish. There is no restart loop and no fall-back to one big reply.
//
// The session is closed in `finally` on every path. If the reader thread is replaced mid-read (it
// crashed, or the worker closed an idle session) the read starts over once, then answers
// StateLoadBusyError ("retry shortly").
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import { SESSION_LOST, type CaseSqliteWorkerPool, type ReadSession } from "./caseSqliteWorkerPool.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";
import { yieldToEventLoop } from "./yieldToEventLoop.js";
import { logLine } from "../logging/serverLogger.js";
import type { ForensicEvent, InvestigationState } from "./stateTypes.js";

/** Rows in one page (as PR A's IOC-provenance read). */
export const STATE_LOAD_PAGE_ROWS = 2000;
/** Payload text in one page past its first row: bounds the parse of one page on this thread. */
export const STATE_LOAD_PAGE_CHARS = 4_000_000;
/** Times a read whose session was lost starts over before it answers busy. */
export const STATE_LOAD_REOPENS = 1;

/** The read lost its reader thread twice in a row: busy, try again shortly. */
export class StateLoadBusyError extends Error {
  constructor() {
    super("the case database reader restarted while the case was read — retry shortly");
    this.name = "StateLoadBusyError";
  }
}

export interface StateLoadPagingOptions {
  pageRows?: number;
  pageChars?: number;
  /** Stops the read before its next page; the session is still closed. Not used by StateStore.load. */
  signal?: AbortSignal;
  /** Tests: runs after each page is parsed, before the next is asked for. */
  afterPage?: (pageNumber: number) => Promise<void> | void;
  /** Tests: the pool to read through. */
  pool?: CaseSqliteWorkerPool;
}

type Opened = { state: Partial<InvestigationState> | null; session?: number };
type Page = { payloads: string[]; done: boolean };

async function readPages(
  session: ReadSession,
  token: number,
  options: StateLoadPagingOptions,
): Promise<ForensicEvent[]> {
  const events: ForensicEvent[] = [];
  for (let pageNumber = 1; ; pageNumber++) {
    options.signal?.throwIfAborted();
    const page = await session.request<Page>({
      op: "loadStatePage",
      session: token,
      maxRows: options.pageRows ?? STATE_LOAD_PAGE_ROWS,
      maxChars: options.pageChars ?? STATE_LOAD_PAGE_CHARS,
    });
    for (const payload of page.payloads)
      events.push(upgradeForensicEvent(JSON.parse(payload) as ForensicEvent));
    if (page.done) return events;
    await options.afterPage?.(pageNumber);
    await yieldToEventLoop();
  }
}

async function readOnce(
  dbPath: string,
  excludedKinds: readonly string[],
  slimCanonical: boolean,
  options: StateLoadPagingOptions,
): Promise<Partial<InvestigationState> | null> {
  const pool = options.pool ?? caseSqliteWorker;
  return pool.withReadSession(dbPath, async (session) => {
    options.signal?.throwIfAborted();
    const opened = await session.request<Opened>({
      op: "loadStateOpen",
      excludedKinds: [...excludedKinds],
      slimCanonical,
    });
    if (!opened.state || opened.session === undefined) return opened.state;
    const token = opened.session;
    try {
      const forensicTimeline = await readPages(session, token, options);
      return { ...opened.state, forensicTimeline };
    } finally {
      // Closed already after its last page; the worker's idle timer is the backstop if this fails.
      await session.request({ op: "loadStateClose", session: token }).catch(() => undefined);
    }
  });
}

/**
 * The saved state of the case database at `dbPath`, as the worker's single `loadState` op returns
 * it (null when there is none), with the forensic rows read in pages from one snapshot and each
 * already passed through upgradeForensicEvent, a page at a time (one pass over every row after the
 * last page would be a stall of its own).
 */
export async function loadStatePaged(
  dbPath: string,
  excludedKinds: readonly string[],
  slimCanonical: boolean,
  options: StateLoadPagingOptions = {},
): Promise<Partial<InvestigationState> | null> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await readOnce(dbPath, excludedKinds, slimCanonical, options);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== SESSION_LOST) throw error;
      if (attempt >= STATE_LOAD_REOPENS) throw new StateLoadBusyError();
      logLine(`[state-load] the case reader restarted during a paged load: reopen ${attempt + 1}`);
    }
  }
}
