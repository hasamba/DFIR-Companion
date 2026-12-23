/**
 * The in-flight marker of a streamed cloud import (#3803): `state/stream-inflight.json`, one entry per
 * streamed import of the case that has not returned yet, removed when it returns (ok or failed).
 *
 * WHY. A streamed import (analysis/ingest/cloudStreamImport.ts) commits its record ledger per batch,
 * BEFORE its one forensic merge at the end. A failed or cancelled import forgets those batches in its
 * own `catch`, but a hard kill (the out-of-memory stop a multi-GB export causes) never reaches it: the
 * ledger keeps the records as "seen" while none of their forensic rows were saved. Importing the file
 * again then drops every record as a duplicate, and its High/Critical rows and aggregates never appear.
 * An entry still here at start-up names such an import; the start-up recovery
 * (composition/interruptedLedgerRecovery.ts `forgetInterruptedStreams`) forgets its ledger batches
 * when its rows never landed and tells the analyst.
 *
 * Kept beside the drop folder's markers (composition/dropInFlight.ts) and written the same way — the
 * case's state folder, one case-scoped write at a time. Best effort: a marker that cannot be written
 * never stops an import; it only loses the start-up check for that import.
 */
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { logLine } from "../logging/serverLogger.js";

export const STREAM_INFLIGHT_MARKER = "stream-inflight.json";

/** One streamed import: its stored file name and id prefix (its ledger batches are `<idPrefix>.<n>`). */
export interface StreamInFlightEntry {
  label: string;
  idPrefix: string;
  /** #4071: set once the import returned failed and these ledger batches could not be switched off. */
  batches?: string[];
}

export interface StreamInFlight {
  begin(caseId: string, entry: StreamInFlightEntry): Promise<void>;
  end(caseId: string, entry: StreamInFlightEntry): Promise<void>;
  /**
   * Replaces the running entry with one naming the batches left to switch off (#4071). A later attempt
   * under the same name neither replaces nor clears it.
   */
  hold(caseId: string, entry: StreamInFlightEntry & { batches: string[] }): Promise<void>;
  /** The entries a start found: imports that never returned. Rejects when the marker cannot be read. */
  list(caseId: string): Promise<StreamInFlightEntry[]>;
}

type MarkerStore = Pick<CaseStore, "stateDir" | "withCaseWrite">;

// One read-modify-write per marker file at a time, across every StreamInFlight of the process.
const chains = new Map<string, Promise<void>>();

const same = (a: StreamInFlightEntry, b: StreamInFlightEntry): boolean =>
  a.label === b.label && a.idPrefix === b.idPrefix && String(a.batches ?? "") === String(b.batches ?? "");

export function createStreamInFlight(store: MarkerStore): StreamInFlight {
  const pathOf = (caseId: string): string => join(store.stateDir(caseId), STREAM_INFLIGHT_MARKER);

  const write = async (caseId: string, fn: (entries: StreamInFlightEntry[]) => StreamInFlightEntry[]) => {
    const path = pathOf(caseId);
    await store.withCaseWrite(path, async () => {
      const next = fn(await readEntries(path));
      if (!next.length) return void (await rm(path, { force: true }));
      await mkdir(store.stateDir(caseId), { recursive: true });
      const tmp = `${path}.tmp`;
      await writeFile(tmp, JSON.stringify({ entries: next }), "utf8");
      await rename(tmp, path);
    });
  };

  const update = (
    caseId: string,
    what: string,
    fn: (entries: StreamInFlightEntry[]) => StreamInFlightEntry[],
  ): Promise<void> => {
    const path = pathOf(caseId);
    const run = (chains.get(path) ?? Promise.resolve()).then(() => write(caseId, fn));
    const tail = run.catch(() => undefined);
    chains.set(path, tail);
    void tail.then(() => {
      if (chains.get(path) === tail) chains.delete(path);
    });
    return run.catch((err: unknown) =>
      logLine(
        `[import] ${caseId}: streamed-import marker ${what} — ${(err as Error)?.message ?? String(err)}`,
      ),
    );
  };

  return {
    begin: (caseId, entry) =>
      update(caseId, "not written", (entries) => [...entries.filter((e) => !same(e, entry)), entry]),
    end: (caseId, entry) =>
      update(caseId, "not cleared", (entries) => entries.filter((e) => !same(e, entry))),
    hold: (caseId, entry) =>
      update(caseId, "not kept", (entries) => [
        ...entries.filter(
          (e) => !same(e, entry) && !same(e, { label: entry.label, idPrefix: entry.idPrefix }),
        ),
        entry,
      ]),
    list: (caseId) => readEntries(pathOf(caseId)),
  };
}

async function readEntries(path: string): Promise<StreamInFlightEntry[]> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  return parseStreamInFlight(text);
}

/** The marker's entries; a torn or foreign file reads as empty. */
export function parseStreamInFlight(text: string): StreamInFlightEntry[] {
  try {
    const raw = (JSON.parse(text) as { entries?: unknown }).entries;
    if (!Array.isArray(raw)) return [];
    return raw.filter(
      (e): e is StreamInFlightEntry =>
        !!e && typeof e.label === "string" && !!e.label && typeof e.idPrefix === "string" && !!e.idPrefix,
    );
  } catch {
    return [];
  }
}
