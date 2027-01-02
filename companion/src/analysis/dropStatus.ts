import { readFile } from "node:fs/promises";
import { StateLock } from "./stateLock.js";
import { join } from "node:path";
import { z } from "zod";
import type { CaseStore } from "../storage/caseStore.js";
import { atomicWrite } from "../storage/atomicWrite.js";
import { isSafeDropRelpath } from "../storage/dropRelpath.js";

// Per-case record of the LAST drop-folder sweep that did anything: when it ran, the absolute drop
// path (so the dashboard can tell the analyst where to drop), and the imported / failed files. Kept
// in a side file (`state/drop-status.json`) so the live "📥 Drop: N imported, M failed" banner
// survives a page reload (it's backed by GET /cases/:id/drop-status). The drop analog of
// import-meta.json. NOT part of InvestigationState; NOT in SNAPSHOT_STATE_FILES (transient/machine).

const failureSchema = z.object({
  relpath: z.string().catch(""),
  reason: z.string().catch(""),
});

// A raw binary (EVTX/PCAP) waiting on an external tool: it can't be imported as text, so instead of
// failing it we surface it as "pending" so the dashboard can offer "Run <tool>" / "Configure <tool>".
//
// `relpath` is the one field here that is not merely displayed: POST /cases/:id/drop/run-pending
// joins it onto drop/ and reads, uploads and MOVES the result. And this file is not only written
// by the sweep — it rides inside a whole-case archive and import restores it verbatim (#919), so
// the list is attacker-controlled the moment an untrusted .dfircase is opened. An entry whose
// relpath could escape drop/ is therefore DROPPED at load, not coerced: a `.catch("")` here would
// hand the consumer `join(dropDir, "")`, which is the drop folder itself.
const pendingRawSchema = z.object({
  relpath: z.string().refine(isSafeDropRelpath),
  ext: z.string().catch(""),
  suggestedTool: z.string().nullable().catch(null),
  configured: z.boolean().catch(false),
});
const pendingRawListSchema = z
  .array(z.unknown())
  .catch([])
  .transform((entries) =>
    entries.flatMap((entry) => {
      const parsed = pendingRawSchema.safeParse(entry);
      return parsed.success ? [parsed.data] : [];
    }),
  );

export const dropStatusSchema = z
  .object({
    lastSweepAt: z.string().catch(""),
    dropPath: z.string().catch(""),
    importedCount: z.number().catch(0),
    failedCount: z.number().catch(0),
    imported: z.array(z.string()).catch([]),
    failed: z.array(failureSchema).catch([]),
    pendingRawInputs: pendingRawListSchema,
    // Every waiting file, listed or not (#3647). Absent before it, and restored verbatim from an
    // archive, so it is never trusted below the rows actually listed.
    pendingCount: z.number().int().nonnegative().optional().catch(undefined),
    // Imported, but the JSON kind was only guessed (#1824). Absent in records written before it: [].
    warnings: z.array(failureSchema).catch([]),
  })
  .transform((s) => ({ ...s, pendingCount: Math.max(s.pendingCount ?? 0, s.pendingRawInputs.length) }));

export type DropFailure = z.infer<typeof failureSchema>;
export type PendingRawInput = z.infer<typeof pendingRawSchema>;
export type DropStatus = z.infer<typeof dropStatusSchema>;

const EMPTY: DropStatus = {
  lastSweepAt: "",
  dropPath: "",
  importedCount: 0,
  failedCount: 0,
  imported: [],
  failed: [],
  pendingRawInputs: [],
  pendingCount: 0,
  warnings: [],
};

// One sweep can drop hundreds of files; cap the detail lists (the counts, the waiting total
// included, stay exact).
export const DROP_STATUS_MAX_LISTED = 200;
const MAX_LISTED = DROP_STATUS_MAX_LISTED;

/**
 * The waiting rows the banner lists. Run tools acts only on these, so past the cap the rows with a
 * configured tool come first (each group keeps its order): a runnable file is never stranded behind
 * 200 that no tool takes. The parked-overflow stamp (#3629) is built from this same list.
 */
export function listedPending<T extends { configured?: boolean }>(pending: readonly T[]): T[] {
  if (pending.length <= MAX_LISTED) return [...pending];
  const runnable = pending.filter((p) => p.configured === true);
  return [...runnable, ...pending.filter((p) => p.configured !== true)].slice(0, MAX_LISTED);
}

export interface DropSweep {
  dropPath: string;
  imported: string[]; // relpaths imported OK this sweep
  failed: DropFailure[]; // relpaths that failed + the reason
  pendingRawInputs?: PendingRawInput[]; // raw EVTX/PCAP awaiting an external tool run
  warnings?: DropFailure[]; // imported, but with a caveat — a guessed JSON kind (#1824)
}

export class DropStatusStore {
  constructor(private readonly cases: CaseStore) {}

  // A sweep records its result while a file removed from drop/ is pruned: one write at a time.
  private readonly lock = new StateLock();

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "drop-status.json");
  }

  async load(caseId: string): Promise<DropStatus> {
    try {
      return dropStatusSchema.parse(JSON.parse(await readFile(this.path(caseId), "utf8")));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return { ...EMPTY };
      throw err;
    }
  }

  async record(caseId: string, sweep: DropSweep, at: string = new Date().toISOString()): Promise<DropStatus> {
    const status: DropStatus = {
      lastSweepAt: at,
      dropPath: sweep.dropPath,
      importedCount: sweep.imported.length,
      failedCount: sweep.failed.length,
      imported: sweep.imported.slice(0, MAX_LISTED),
      failed: sweep.failed.slice(0, MAX_LISTED),
      pendingRawInputs: listedPending(sweep.pendingRawInputs ?? []),
      pendingCount: (sweep.pendingRawInputs ?? []).length,
      warnings: (sweep.warnings ?? []).slice(0, MAX_LISTED),
    };
    await this.lock.runExclusive(caseId, () =>
      atomicWrite(this.path(caseId), JSON.stringify(status, null, 2)),
    );
    return status;
  }

  /**
   * Drop the waiting rows whose file left drop/ (#3635). Everything else is kept as stored — not via
   * record(), which would recount from the capped lists. True only when a row was removed and written.
   */
  async prunePending(caseId: string, gone: readonly string[]): Promise<boolean> {
    return this.lock.runExclusive(caseId, async () => {
      const drop = new Set(gone);
      const status = await this.load(caseId);
      const kept = status.pendingRawInputs.filter((p) => !drop.has(p.relpath));
      const removed = status.pendingRawInputs.length - kept.length;
      if (removed === 0) return false;
      const pendingCount = Math.max(kept.length, status.pendingCount - removed);
      const next = { ...status, pendingRawInputs: kept, pendingCount };
      await atomicWrite(this.path(caseId), JSON.stringify(next, null, 2));
      return true;
    });
  }

  async clear(caseId: string): Promise<DropStatus> {
    const status: DropStatus = { ...EMPTY };
    await this.lock.runExclusive(caseId, () =>
      atomicWrite(this.path(caseId), JSON.stringify(status, null, 2)),
    );
    return status;
  }
}
