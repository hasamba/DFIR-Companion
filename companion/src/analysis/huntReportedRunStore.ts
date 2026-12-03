import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { atomicWrite } from "../storage/atomicWrite.js";
import { HuntOutcomeStore } from "./huntOutcomeStore.js";
import { recordDeploy, type HuntDeployInput, type HuntOutcome } from "./huntOutcomes.js";
import { reportedRunKey } from "./huntRunReport.js";
export { reportedRunKey };

// #3309: every hunt the analyst REPORTED running in this case (the "Ran it" control, Run in Falcon —
// #3222), as `<language>:<query fingerprint>` keys in state/hunt-reported-runs.json. The hunt-outcome
// ledger is capped (DFIR_HUNT_OUTCOME_MAX, default 50), so a reported run fell out of it and could be
// suggested again; suggestions read this set too, so a reported run stays excluded for the life of the
// case. Append-only: never truncated, never pruned.
//
// Deliberately separate from Watson's launch index (hunt-fingerprints.json, #3208): a report has no
// host scope and must never block a Watson launch, so Watson never reads this file.
//
// NOT in SNAPSHOT_STATE_FILES (like hunt-fingerprints.json): a restore must not make a run the analyst
// really did look un-run. It still travels with a case export, which walks the case folder.
//
// A missing file is seeded from the ledger's reported rows (a case reported into before this set
// existed); a corrupt file THROWS, so an add can never overwrite it with a shrunken set.

const FILE = "hunt-reported-runs.json";

/**
 * The reported-run keys of the ledger rows that came from a report (Ran it / Run in Falcon). Every
 * writer that can evict ledger rows passes these to add() first, inside the ledger's serialized update,
 * so a key a failed write missed is repaired while its row still exists (#3309 review).
 */
export function reportedKeysOf(rows: readonly HuntOutcome[]): string[] {
  return rows
    .filter((o) => o.via && o.vqlFingerprint)
    .map((o) => `${o.language ?? "vql"}:${o.vqlFingerprint}`);
}

// Appends are read-modify-write; serialise them per file across every store instance.
const queues = new Map<string, Promise<unknown>>();

export class HuntReportedRunStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), FILE);
  }

  /** The file's keys, or null when it does not exist yet. Throws on a corrupt file. */
  private async readFile(caseId: string): Promise<Set<string> | null> {
    let raw: string;
    try {
      raw = await readFile(this.path(caseId), "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw err;
    }
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed) || !parsed.every((x) => typeof x === "string")) {
      throw new Error(`${FILE} is not a list of reported-run keys`);
    }
    return new Set(parsed);
  }

  /** The ledger's reported rows, for a case with no file yet. */
  private async seed(caseId: string): Promise<Set<string>> {
    return new Set(reportedKeysOf(await new HuntOutcomeStore(this.cases).load(caseId)));
  }

  /** Every run reported in the case. Throws on a corrupt file. */
  async load(caseId: string): Promise<Set<string>> {
    return (await this.readFile(caseId)) ?? this.seed(caseId);
  }

  /** add() the ledger's reported keys, logging instead of throwing: for writers that can evict rows. */
  keepLedgerReports(
    caseId: string,
    rows: readonly HuntOutcome[],
    log: (line: string) => void,
  ): Promise<void> {
    return this.add(caseId, reportedKeysOf(rows)).catch((e: unknown) => {
      log(`[hunt-outcomes] could not keep reported runs: ${(e as Error).message}`);
    });
  }

  /**
   * Add keys (empty ones are skipped). Idempotent; serialised per case file. The first add of a case
   * always writes, so the ledger seed is persisted before the ledger can drop those rows.
   */
  add(caseId: string, keys: readonly string[]): Promise<void> {
    const fresh = keys.filter((k) => typeof k === "string" && k.length > 0);
    if (fresh.length === 0) return Promise.resolve();
    const path = this.path(caseId);
    const run = (queues.get(path) ?? Promise.resolve())
      .catch(() => undefined)
      .then(async () => {
        const onDisk = await this.readFile(caseId);
        const cur = onDisk ?? (await this.seed(caseId));
        if (onDisk && fresh.every((k) => cur.has(k))) return;
        await atomicWrite(path, JSON.stringify([...new Set([...cur, ...fresh])], null, 2));
      });
    const tail = run.catch(() => undefined);
    queues.set(path, tail);
    void tail.then(() => {
      if (queues.get(path) === tail) queues.delete(path);
    });
    return run;
  }
}

/**
 * The ledger transform for an in-app deploy (recordDeploy), which can evict rows: the reported-run keys
 * of the current ledger are kept first, inside the same serialized update. A set write error is logged.
 */
export function recordDeployKeepingReports(
  cases: CaseStore,
  caseId: string,
  log: (line: string) => void,
  input: HuntDeployInput,
  max: number,
): (cur: HuntOutcome[]) => Promise<HuntOutcome[]> {
  return async (cur) => {
    await new HuntReportedRunStore(cases).keepLedgerReports(caseId, cur, log);
    return recordDeploy(cur, input, max);
  };
}
