import { mkdir, readFile, readdir } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { z } from "zod";
import type { CaseStore } from "../storage/caseStore.js";
import { atomicWrite } from "../storage/atomicWrite.js";
import { StateLock } from "./stateLock.js";
import type { HandoffBrief } from "./handoffBrief.js";
import type { HandoffBaseline } from "./handoffCheckpoint.js";

// Published shift handoffs (#3239), one WRITE-ONCE file per checkpoint under
// state/handoff-checkpoints/<id>.json. A checkpoint is a record of what was handed over, so:
// - a file is never rewritten, so a later schema change can never drop an earlier checkpoint the way
//   a re-saved array of lenient rows would; a file this version cannot read is listed as unreadable,
//   never hidden;
// - it is not a state/*.json file, so BackupManager neither snapshots nor restores it — an Undo of an
//   import or a backup restore cannot erase a handoff (investigationStateFiles.ts);
// - it travels in a .dfircase archive, which walks the whole case folder.
// Ids start with the publish time, so name order is publish order and `latest()` reads one file.

export const HANDOFF_CHECKPOINT_DIR = "handoff-checkpoints";
/** Beyond this a publish is refused rather than dropping an older fixed record. */
export const HANDOFF_CHECKPOINTS_MAX = 500;
const NOTE_PREVIEW = 160;
const ID_RE = /^hc-\d{8}T\d{9}Z-[0-9a-f]{6}$/;

export interface HandoffCheckpoint {
  version: 1;
  id: string;
  requestId?: string;
  publishedAt: string;
  publishedBy: string;
  note: string;
  brief: HandoffBrief;
  markdown: string;
  baseline: HandoffBaseline;
}

export interface HandoffCheckpointSummary {
  id: string;
  publishedAt: string;
  publishedBy: string;
  notePreview: string;
  unreadable?: true;
}

const baselineSchema = z.object({
  findings: z.array(z.record(z.unknown())).catch([]),
  questions: z.array(z.record(z.unknown())).catch([]),
  collections: z.array(z.record(z.unknown())).catch([]),
  lastImportedAt: z.string().catch(""),
});
const checkpointSchema = z.object({
  version: z.literal(1),
  id: z.string(),
  requestId: z.string().optional().catch(undefined),
  publishedAt: z.string(),
  publishedBy: z.string(),
  note: z.string().catch(""),
  brief: z.record(z.unknown()),
  markdown: z.string().catch(""),
  baseline: baselineSchema,
});

export class HandoffCheckpointConflict extends Error {}

export function newCheckpointId(publishedAt: string): string {
  const stamp = new Date(publishedAt).toISOString().replace(/[-:.]/g, "");
  return `hc-${stamp}-${randomBytes(3).toString("hex")}`;
}

function summaryOf(c: HandoffCheckpoint): HandoffCheckpointSummary {
  const preview = c.note.replace(/\s+/g, " ").trim();
  return {
    id: c.id,
    publishedAt: c.publishedAt,
    publishedBy: c.publishedBy,
    notePreview: preview.length > NOTE_PREVIEW ? `${preview.slice(0, NOTE_PREVIEW - 1)}…` : preview,
  };
}

export class HandoffCheckpointStore {
  private readonly lock = new StateLock();

  constructor(private readonly cases: CaseStore) {}

  private dir(caseId: string): string {
    return join(this.cases.stateDir(caseId), HANDOFF_CHECKPOINT_DIR);
  }

  private async ids(caseId: string): Promise<string[]> {
    try {
      return (await readdir(this.dir(caseId)))
        .filter((n) => n.endsWith(".json"))
        .map((n) => n.slice(0, -5))
        .filter((id) => ID_RE.test(id))
        .sort();
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }
  }

  /** The checkpoint, or null when no such id exists. Throws when the file exists but cannot be read. */
  async get(caseId: string, id: string): Promise<HandoffCheckpoint | null> {
    if (!ID_RE.test(id)) return null;
    let raw: string;
    try {
      raw = await readFile(join(this.dir(caseId), `${id}.json`), "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw err;
    }
    const parsed = checkpointSchema.safeParse(JSON.parse(raw));
    if (!parsed.success || parsed.data.id !== id) throw new Error(`handoff checkpoint ${id} is unreadable`);
    return parsed.data as unknown as HandoffCheckpoint;
  }

  /** Newest first. A file this version cannot read is listed as unreadable, never dropped. */
  async list(caseId: string): Promise<HandoffCheckpointSummary[]> {
    const ids = [...(await this.ids(caseId))].reverse();
    return Promise.all(
      ids.map(async (id) => {
        try {
          const c = await this.get(caseId, id);
          if (c) return summaryOf(c);
        } catch {
          // fall through: listed, not hidden
        }
        return { id, publishedAt: "", publishedBy: "", notePreview: "", unreadable: true as const };
      }),
    );
  }

  /** The newest readable checkpoint, or null. */
  async latest(caseId: string): Promise<HandoffCheckpoint | null> {
    for (const id of [...(await this.ids(caseId))].reverse()) {
      try {
        const c = await this.get(caseId, id);
        if (c) return c;
      } catch {
        // an unreadable newest file must not hide the one before it
      }
    }
    return null;
  }

  /**
   * Store a new checkpoint. A repeat of the same `requestId` (a retried request whose answer was
   * lost) returns the stored one with `created: false` instead of publishing twice.
   */
  async publish(
    caseId: string,
    checkpoint: HandoffCheckpoint,
  ): Promise<{ checkpoint: HandoffCheckpoint; created: boolean }> {
    if (!ID_RE.test(checkpoint.id)) throw new Error(`invalid handoff checkpoint id ${checkpoint.id}`);
    return this.lock.runExclusive(caseId, async () => {
      const ids = await this.ids(caseId);
      if (checkpoint.requestId) {
        for (const id of ids) {
          const existing = await this.get(caseId, id).catch(() => null);
          if (existing?.requestId === checkpoint.requestId) return { checkpoint: existing, created: false };
        }
      }
      if (ids.length >= HANDOFF_CHECKPOINTS_MAX)
        throw new HandoffCheckpointConflict(
          `this case already holds ${HANDOFF_CHECKPOINTS_MAX} published handoffs — the limit; older ones are kept, not replaced`,
        );
      await mkdir(this.dir(caseId), { recursive: true });
      await atomicWrite(join(this.dir(caseId), `${checkpoint.id}.json`), JSON.stringify(checkpoint, null, 2));
      return { checkpoint, created: true };
    });
  }
}
