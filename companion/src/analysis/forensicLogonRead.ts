import { readOnlyStateOverlay } from "../storage/readOnlyScope.js";
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";
import { readingStateStore } from "./stateLoadCorrupt.js";
import type { ForensicEvent, InvestigationState } from "./stateTypes.js";

// #3546: the forensic rows the Duplicate hosts panel's network-identity check reads, without the
// whole-case load. That load parses every row of every kind, and during an import every imported file
// moves the case revision, so the shared one cannot be reused and the panel waited tens of seconds
// for it. Only the forensic timeline is read (CLAUDE.md §7): the same store the whole-case path gave
// buildHostBindingIndex, never the super-timeline.
//
// EXACT, NOT APPROXIMATE. buildHostBindingIndex indexes only a successful logon AFTER the read-time
// upgrade (upgradeForensicEvent). The worker (caseSqliteWorkerRows.ts forensicLogonRows) keeps every
// row whose envelope is not at LOGON_FILTER_TRUSTED_SCHEMA_VERSION, and every row at that version that
// is a successful logon; this module upgrades them exactly as StateStore.load does. So the index sees
// the same rows in the same order, and the pairs are the same
// (tests/analysis/hostDuplicateLogonRead.test.ts pins it against the whole-case path).

/**
 * The canonical envelope version whose read-time upgrade was checked to leave `event.type` and
 * `event.outcome` alone (it only re-stamps provenance). Rows at any other version go to the caller,
 * so a later version stays correct, only slower, until someone checks its upgrade and moves this.
 * A test pins it to the current version.
 */
export const LOGON_FILTER_TRUSTED_SCHEMA_VERSION = "1.1.0";

/** What the read needs from a StateStore. */
export interface ForensicLogonSource {
  databasePath(caseId: string): string;
  /** The whole-case load: the answer for a case whose state is not in its database yet. */
  load(caseId: string): Promise<InvestigationState>;
  /**
   * The case's exact read revision (routes/caseOpenState.ts), or null when it cannot be known. With
   * it, overlapping reads of one revision share one worker query; without it each read runs its own.
   */
  readRevision?(caseId: string): Promise<string | null>;
}

/** Reads still running, by database file and revision: a burst of panel GETs runs one query. */
const inFlight = new Map<string, Promise<ForensicEvent[]>>();

/**
 * Every forensic row buildHostBindingIndex would index, in timeline order, upgraded as the whole-case
 * load upgrades them. It may also hold rows the index skips; never fewer. An AI preview's staged state
 * answers verbatim, as StateStore.load does. A case whose database holds no state yet (a legacy case
 * before its first open) takes the whole-case load, which migrates it.
 */
export async function readForensicLogonEvents(
  source: ForensicLogonSource,
  caseId: string,
): Promise<ForensicEvent[]> {
  const staged = readOnlyStateOverlay()?.get(caseId) as InvestigationState | undefined;
  if (staged) return staged.forensicTimeline ?? [];
  const revision = source.readRevision ? await source.readRevision(caseId) : null;
  if (revision === null) return readOnce(source, caseId);
  const key = `${source.databasePath(caseId)}\0${revision}`;
  const running = inFlight.get(key);
  if (running) return running;
  const read = readOnce(source, caseId);
  inFlight.set(key, read);
  const forget = () => {
    if (inFlight.get(key) === read) inFlight.delete(key);
  };
  read.then(forget, forget);
  return read;
}

async function readOnce(source: ForensicLogonSource, caseId: string): Promise<ForensicEvent[]> {
  const rows = await readingStateStore(
    caseId,
    caseSqliteWorker.request<ForensicEvent[] | null>({
      op: "forensicLogonRows",
      dbPath: source.databasePath(caseId),
      trustedVersion: LOGON_FILTER_TRUSTED_SCHEMA_VERSION,
    }),
  );
  if (rows === null) return (await source.load(caseId)).forensicTimeline ?? [];
  return rows.map(upgradeForensicEvent);
}

/** What writePathLogonReader needs: a StateStore, or a test double with its own fallback. */
export interface WritePathStateSource {
  load(caseId: string, opts?: { signal?: AbortSignal }): Promise<InvestigationState>;
  databasePath?(caseId: string): string;
  forensicHostsInOrder?(caseId: string): Promise<string[]>;
}

/**
 * #3562: the reader the Duplicate hosts panel's merge, dismiss and undo use around their write. It
 * gives them the targeted logon read the GET has (#3546), so a click no longer waits on a whole-case
 * load. No readRevision: each read around a write runs its own worker query and never shares one
 * started before the write. A source without databasePath keeps the whole-case path.
 */
export function writePathLogonReader(source: WritePathStateSource): WritePathStateSource & {
  forensicLogonEvents?(caseId: string): Promise<ForensicEvent[]>;
} {
  const databasePath = source.databasePath?.bind(source);
  return {
    load: (caseId, opts) => source.load(caseId, opts),
    ...(source.forensicHostsInOrder
      ? { forensicHostsInOrder: (caseId: string) => source.forensicHostsInOrder!(caseId) }
      : {}),
    ...(databasePath
      ? {
          forensicLogonEvents: (caseId: string) =>
            readForensicLogonEvents({ databasePath, load: (id) => source.load(id) }, caseId),
        }
      : {}),
  };
}
