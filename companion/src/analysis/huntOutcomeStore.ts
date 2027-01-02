import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import type { HuntOutcome } from "./huntOutcomes.js";
import { replaceStateFile } from "../storage/lenientRows.js";

// Per-case persistence for the hunting feedback loop (#157). Holds the durable record of every hunt
// deployed in the case + its outcome (state/hunt-outcomes.json), so suggestions can exclude what
// already ran and pivot on what hit, and the dashboard can show a hunting profile. A side file like
// playbook.json / import-meta.json — NOT part of InvestigationState, so synthesis never wipes it.
// Writes go through atomicWrite (Dropbox/OneDrive-safe temp-rename). IN the snapshot allowlist
// (investigation data — see SNAPSHOT_STATE_FILES), so outcomes travel with an exported case.
//
// Unlike VeloHuntStore (which caps at 12 jobs, carries no VQL fingerprint, and is machine-specific so
// it's snapshot-excluded), this is the loop's portable, fingerprint-keyed ledger.

// #3222: every read-modify-write of one case's ledger runs one at a time. Module-level and keyed by the
// file path, because several HuntOutcomeStore instances point at the same file (runtime stores, the AI
// pipeline). Without it a collect that loaded before a report saved would write the report away.
const writeChains = new Map<string, Promise<unknown>>();

export class HuntOutcomeStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "hunt-outcomes.json");
  }

  // The case's recorded hunt outcomes, newest first. Returns [] when the file is absent. Tolerant of a
  // malformed file (returns []) so a corrupt side file never sinks a suggestion or dashboard request.
  async load(caseId: string): Promise<HuntOutcome[]> {
    try {
      const parsed = JSON.parse(await readFile(this.path(caseId), "utf8")) as unknown;
      return Array.isArray(parsed) ? (parsed as HuntOutcome[]) : [];
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      if (err instanceof SyntaxError) return [];
      throw err;
    }
  }

  async save(caseId: string, outcomes: readonly HuntOutcome[]): Promise<void> {
    await replaceStateFile(this.path(caseId), JSON.stringify(outcomes, null, 2), Array.isArray);
  }

  /** Load, transform and save as one step, serialized per case file. Resolves to what was saved. */
  async update(
    caseId: string,
    fn: (cur: HuntOutcome[]) => HuntOutcome[] | Promise<HuntOutcome[]>,
  ): Promise<HuntOutcome[]> {
    const key = this.path(caseId);
    const prev = writeChains.get(key) ?? Promise.resolve();
    const run = prev
      .catch(() => undefined)
      .then(async () => {
        const next = await fn(await this.load(caseId));
        await this.save(caseId, next);
        return next;
      });
    const tail = run.catch(() => undefined);
    writeChains.set(key, tail);
    void tail.then(() => {
      if (writeChains.get(key) === tail) writeChains.delete(key);
    });
    return run;
  }
}
