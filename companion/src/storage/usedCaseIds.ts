import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { StateLock } from "../analysis/stateLock.js";
import { atomicWrite } from "./atomicWrite.js";
import { keepDamagedCopy } from "./lenientRows.js";

/**
 * Every case id this cases root has ever issued (#561, #2858).
 *
 * An incident number is not free again once it has been used: the reports, ZIP archives and
 * .dfircase exports written for that case still carry it, so reissuing it would file two unrelated
 * investigations under one number. Ids are recorded when a case is CREATED, not only when it is
 * deleted through the app — a folder removed outside the app (file manager, shell) never reaches
 * the delete route, and its number used to come straight back in the New Case wizard (#2858).
 *
 * Kept at the cases root (a dot-file, like the global job ledger) rather than inside any case,
 * because the whole point is to outlive every folder it names. The file name dates from when the
 * ledger held only deleted ids; it is kept so installs do not lose the ids already recorded.
 */
export const USED_IDS_FILENAME = ".dfir-companion-retired-cases.json";

export class UsedCaseIds {
  // Serializes the ledger read-modify-write — two creates landing together must not drop an id.
  private readonly lock = new StateLock();

  constructor(
    private readonly root: string,
    private readonly isValidCaseId: (caseId: string) => boolean,
  ) {}

  private path(): string {
    return join(this.root, USED_IDS_FILENAME);
  }

  // A missing or unreadable ledger reads as empty rather than throwing: not knowing which numbers
  // are used must never be able to block creating a case. Damaged content is salvaged (#3190).
  async list(): Promise<string[]> {
    try {
      return this.parse(await readFile(this.path(), "utf8")).ids;
    } catch {
      return [];
    }
  }

  // The ledger is our own pretty-printed array of quoted ids, so a stray byte, a truncated tail or
  // a sync-conflict splice still leaves every intact id as a quoted token: salvage those.
  private parse(text: string): { ids: string[]; damaged: boolean } {
    const keep = (values: unknown[]): string[] =>
      [
        ...new Set(values.filter((id): id is string => typeof id === "string" && this.isValidCaseId(id))),
      ].sort();
    try {
      const parsed: unknown = JSON.parse(text);
      if (Array.isArray(parsed)) return { ids: keep(parsed), damaged: false };
    } catch {
      /* salvaged below */
    }
    return { ids: keep([...text.matchAll(/"([^"\\]{1,200})"/g)].map((m) => m[1])), damaged: true };
  }

  // ENOENT reads as empty. Any other read error is thrown, so nothing is written over a ledger
  // that could not be read.
  private async readForWrite(): Promise<{ ids: string[]; damaged: boolean }> {
    try {
      return this.parse(await readFile(this.path(), "utf8"));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return { ids: [], damaged: false };
      throw err;
    }
  }

  async remember(caseIds: readonly string[]): Promise<void> {
    const invalid = caseIds.find((id) => !this.isValidCaseId(id));
    if (invalid !== undefined) throw new Error(`refusing to record invalid caseId "${invalid}"`);
    await this.lock.runExclusive(USED_IDS_FILENAME, async () => {
      const { ids, damaged } = await this.readForWrite();
      const known = new Set(ids);
      if (!damaged && caseIds.every((id) => known.has(id))) return;
      // A damaged ledger is kept aside first; the write then holds every id salvaged from it.
      if (damaged) await keepDamagedCopy(this.path());
      const next = [...new Set([...known, ...caseIds])].sort();
      await atomicWrite(this.path(), JSON.stringify(next, null, 2));
    });
  }
}
