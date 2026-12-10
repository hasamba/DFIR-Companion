import { CaseKeyedMap } from "../storage/caseKeyedState.js";

// Results computed from a full super-timeline scan, kept until the rows change (#1881).
//
// A scan of a capped case is ~1.3 s at the default 100,000 rows and grows with the cap, and the
// host-scope ledger ran one on every page load and every report. The rows change only when an
// import, a rename, a rollback or the cap touches them, and each of those writes a new content
// version (caseSqliteWorkerSuper.ts, stampSuperContent). An entry is served only while the store
// still reports the version it was computed under.
//
// Entries are keyed by case incarnation (CaseKeyedMap), so a deleted case's result never reaches a
// new case with the same id, and a case delete drops them. The version is read before AND after the
// scan: a scan that raced a write is returned to its caller but never stored, because it may hold
// rows the version it started under does not name. A restore writes a fresh version too, so a scan
// that a write and a restore back to its starting state both raced is not stored either.
//
// Concurrent misses at one version share one scan (#3531): the Duplicate hosts panel asks for its
// blocking pairs and its full list at once, and the import-time hold check asks too. A joiner gets
// the running scan's answer (or its error); a caller that saw a newer version starts its own.
//
// The entry count bounds how many results are held, not how large one is; a caller whose result
// grows with the data passes `cacheable` to refuse storing an oversized one.

/**
 * At most this many (case, name) results are held; the oldest case is dropped first. Four readers
 * share it — host scope, data leaving, the login graph and the TLS graph (#3507) — so it holds every
 * result of two cases. Each reader caps the size of what it keeps, so this also caps the memory.
 */
export const MAX_SCAN_MEMO_ENTRIES = 8;

interface MemoEntry {
  version: string;
  value: unknown;
}

export class SuperScanMemo {
  private readonly entries: CaseKeyedMap<MemoEntry>;
  /** The scan running now per case and name, with the version it started under. */
  private readonly inFlight = new Map<string, { version: string; value: Promise<unknown> }>();

  constructor(casesRoot: () => string) {
    this.entries = new CaseKeyedMap<MemoEntry>(casesRoot);
  }

  async get<T>(
    caseId: string,
    name: string,
    version: () => Promise<string>,
    compute: () => Promise<T>,
    cacheable: (value: T) => boolean = () => true,
  ): Promise<T> {
    const before = await version();
    // No stamp (a store that cannot report one): compute every time, as before #1881.
    if (!before) return compute();
    const hit = this.entries.get(caseId, name);
    if (hit && hit.version === before) return hit.value as T;
    const key = `${caseId}\u0000${name}`;
    const running = this.inFlight.get(key);
    if (running && running.version === before) return running.value as Promise<T>;
    const value = this.computeAndRemember(caseId, name, before, version, compute, cacheable);
    this.inFlight.set(key, { version: before, value });
    try {
      return await value;
    } finally {
      if (this.inFlight.get(key)?.value === value) this.inFlight.delete(key);
    }
  }

  private async computeAndRemember<T>(
    caseId: string,
    name: string,
    before: string,
    version: () => Promise<string>,
    compute: () => Promise<T>,
    cacheable: (value: T) => boolean,
  ): Promise<T> {
    const value = await compute();
    if (cacheable(value) && (await version()) === before)
      this.remember(caseId, name, { version: before, value });
    return value;
  }

  private remember(caseId: string, name: string, entry: MemoEntry): void {
    // Delete first so a refreshed entry moves to the end of the insertion order.
    this.entries.delete(caseId, name);
    this.entries.set(caseId, entry, name);
    while (this.entries.size > MAX_SCAN_MEMO_ENTRIES) {
      const oldest = this.entries.list()[0];
      if (!oldest) break;
      this.entries.forget(oldest.caseId);
    }
  }
}
