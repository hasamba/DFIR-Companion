import { AsyncLocalStorage } from "node:async_hooks";

/**
 * Which tagger rules one stored file's import graded with, for its run record (#3591, #3747).
 *
 * A pre-graded import reads the tagger's rules once, before its cut (loadPreGradeRules, #3727), and
 * the run record must name THAT read — not a second read taken when the record is written, after the
 * active rules pack may have changed. The read happens deep in an importer; the record is written by
 * the route, after the settle. So the read reports itself here (noteRulesRead), to the collector the
 * route opened around the file's import (withRulesReadFor), and the record consumes it by
 * (case, stored file). A drop-folder batch imports up to 100 files before its one record, so the
 * hand-off is keyed per file, not held in a single slot.
 *
 * Nested collectors share the outermost one: a route that wraps a file's import may reach another
 * wrapped seam (a resume that streams from disk), and the file must end with ONE verdict.
 */

const reads = new AsyncLocalStorage<Set<string>>();

/** Note one pre-grade read of the rules, by its hash. Outside a collector it is a no-op. */
export function noteRulesRead(rulesHash: string): void {
  reads.getStore()?.add(rulesHash);
}

/**
 * Run `fn` and hand `done` the one rules hash read inside it: undefined when none was read, or when
 * reads disagree (the pack switched between two reads of one file — the record then names the rules
 * active when it is written, as a mixed drop-folder batch does). `done` runs after `fn` settles,
 * thrown or not: a cancel that kept the rows already merged still writes a record. Inside an open
 * collector `fn` just runs, and the outer collector owns the verdict.
 */
export async function collectRulesReads<T>(
  fn: () => Promise<T>,
  done: (rulesHash: string | undefined) => void,
): Promise<T> {
  if (reads.getStore()) return fn();
  const seen = new Set<string>();
  try {
    return await reads.run(seen, fn);
  } finally {
    done(seen.size === 1 ? [...seen][0] : undefined);
  }
}

// Keyed by (case, stored file). An entry no record consumes (a failed import, or a solo drop file,
// which writes no run record) is keyed by a stored name no later import reuses, and the oldest
// entries are evicted past RULES_HASH_STASH_MAX, so the map never grows.
const RULES_HASH_STASH_MAX = 1024; // ten full drop-folder batches (DROP_BATCH_MAX_FILES = 100)
const rulesHashes = new Map<string, string>();
const keyOf = (caseId: string, storedName: string): string => `${caseId}\n${storedName}`;

function stash(key: string, rulesHash: string): void {
  rulesHashes.set(key, rulesHash);
  for (const k of rulesHashes.keys()) {
    if (rulesHashes.size <= RULES_HASH_STASH_MAX) break;
    rulesHashes.delete(k); // Map order is insertion order: the oldest go first
  }
}

/**
 * Run the import of one stored file and keep the rules hash its pre-grade read for the file's run
 * record. The file's older entry is dropped first, so an attempt that reads no rules (the tagger off)
 * never inherits an earlier attempt's hash.
 */
export function withRulesReadFor<T>(caseId: string, storedName: string, fn: () => Promise<T>): Promise<T> {
  const key = keyOf(caseId, storedName);
  rulesHashes.delete(key);
  return collectRulesReads(fn, (rulesHash) => {
    if (rulesHash !== undefined) stash(key, rulesHash);
  });
}

/** The rules hash that file's import read, once; undefined when it read none (or disagreeing ones). */
export function consumeImportRulesHash(caseId: string, storedName: string): string | undefined {
  const key = keyOf(caseId, storedName);
  const rulesHash = rulesHashes.get(key);
  rulesHashes.delete(key);
  return rulesHash;
}
