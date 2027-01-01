import { mkdir, readdir, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import type { CaseStore } from "../storage/caseStore.js";
import { atomicWrite } from "../storage/atomicWrite.js";
import { publishNewFile } from "../storage/publishNewFile.js";
import { StateLock } from "./stateLock.js";
import { hashManifestValue, sanitizeManifestValue } from "./analysisRunHash.js";
import {
  ANALYSIS_RUN_SCHEMA_VERSION,
  analysisRunHeadSchema,
  analysisRunManifestSchema,
  analysisRunPendingAppendSchema,
  type AnalysisRunHead,
  type AnalysisRunIntegrity,
  type AnalysisRunManifest,
  type AnalysisRunPendingAppend,
  type AnalysisRunRecordInput,
  type ManifestValue,
} from "./analysisRunTypes.js";

const VALID_RUN_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,119}$/;

/** Cap on manifests opened at once so a large ledger cannot exhaust file descriptors. */
const LEDGER_READ_CONCURRENCY = 32;

export interface AnalysisRunStoreOptions {
  appVersion: string;
}

type UnhashedManifest = Omit<AnalysisRunManifest, "manifestHash">;

function manifestHash(manifest: UnhashedManifest): string {
  return hashManifestValue(manifest);
}

function parseManifest(raw: string): AnalysisRunManifest {
  return analysisRunManifestSchema.parse(JSON.parse(raw) as unknown);
}

function safeConfiguration(
  configuration: AnalysisRunRecordInput["configuration"],
): AnalysisRunRecordInput["configuration"] {
  if (!configuration) return undefined;
  return sanitizeManifestValue(configuration as unknown as ManifestValue) as typeof configuration;
}

function buildManifest(
  caseId: string,
  input: AnalysisRunRecordInput,
  appVersion: string,
  sequence: number,
  previousManifestHash: string | null,
): AnalysisRunManifest {
  const id = input.id ?? `${input.startedAt.replace(/[:.]/g, "-")}-${randomUUID().slice(0, 8)}`;
  if (!VALID_RUN_ID.test(id)) throw new Error(`invalid analysis run id: ${id}`);
  const started = Date.parse(input.startedAt);
  const finished = Date.parse(input.finishedAt);
  if (!Number.isFinite(started) || !Number.isFinite(finished) || finished < started) {
    throw new Error("analysis run timestamps are invalid");
  }
  const base: UnhashedManifest = {
    id,
    caseId,
    schemaVersion: ANALYSIS_RUN_SCHEMA_VERSION,
    sequence,
    kind: input.kind,
    status: input.status ?? "completed",
    parentRunId: input.parentRunId ?? null,
    startedAt: input.startedAt,
    finishedAt: input.finishedAt,
    durationMs: finished - started,
    versions: { ...input.versions, application: input.versions.application ?? appVersion },
    input: {
      ...input.input,
      artifacts: input.input.artifacts.map((artifact) => ({
        path: artifact.path.replace(/\\/g, "/").replace(/^\/+/, ""),
        sha256: artifact.sha256,
      })),
    },
    ...(input.configuration ? { configuration: safeConfiguration(input.configuration) } : {}),
    execution: {
      retries: input.execution?.retries ?? 0,
      warnings: input.execution?.warnings ?? [],
      ...(input.execution?.costUsd !== undefined ? { costUsd: input.execution.costUsd } : {}),
      ...(input.execution?.inputTokens !== undefined ? { inputTokens: input.execution.inputTokens } : {}),
      ...(input.execution?.outputTokens !== undefined ? { outputTokens: input.execution.outputTokens } : {}),
    },
    output: input.output,
    ...(input.error ? { error: sanitizeManifestValue(input.error) as string } : {}),
    previousManifestHash,
  };
  return { ...base, manifestHash: manifestHash(base) };
}

/**
 * Append-only, hash-chained ledger of analysis runs, one manifest per run under
 * state/analysis-runs/. There is no retention cap or pruning by design (#2143): verify() expects
 * the chain to start at sequence 1, report releases and Replay pin historical run ids, and
 * deleting any manifest must make the integrity check fail. Backup restores leave it untouched.
 */
export class AnalysisRunStore {
  private readonly lock = new StateLock();

  constructor(
    private readonly cases: CaseStore,
    private readonly options: AnalysisRunStoreOptions,
  ) {}

  private dir(caseId: string): string {
    return join(this.cases.stateDir(caseId), "analysis-runs");
  }

  private path(caseId: string, id: string): string {
    if (!VALID_RUN_ID.test(id)) throw new Error(`invalid analysis run id: ${id}`);
    return join(this.dir(caseId), `${id}.json`);
  }

  private headPath(caseId: string): string {
    return join(this.dir(caseId), "head.json");
  }

  private pendingPath(caseId: string): string {
    return join(this.dir(caseId), "pending.json");
  }

  private async readHead(caseId: string): Promise<AnalysisRunHead | null> {
    try {
      return analysisRunHeadSchema.parse(
        JSON.parse(await readFile(this.headPath(caseId), "utf8")) as unknown,
      );
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw err;
    }
  }

  private async readPending(caseId: string): Promise<AnalysisRunPendingAppend | null> {
    try {
      return analysisRunPendingAppendSchema.parse(
        JSON.parse(await readFile(this.pendingPath(caseId), "utf8")) as unknown,
      );
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      // An unreadable marker still means an append was interrupted here.
      return { id: "" };
    }
  }

  private async manifestNames(caseId: string): Promise<string[]> {
    try {
      return (await readdir(this.dir(caseId))).filter(
        (name) => name.endsWith(".json") && name !== "head.json" && name !== "pending.json",
      );
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }
  }

  private async readAll(caseId: string): Promise<AnalysisRunManifest[]> {
    const names = await this.manifestNames(caseId);
    const manifests: AnalysisRunManifest[] = [];
    for (let start = 0; start < names.length; start += LEDGER_READ_CONCURRENCY) {
      const batch = names.slice(start, start + LEDGER_READ_CONCURRENCY);
      manifests.push(
        ...(await Promise.all(
          batch.map(async (name) => parseManifest(await readFile(join(this.dir(caseId), name), "utf8"))),
        )),
      );
    }
    return manifests;
  }

  /**
   * Resolve the sequence and hash to chain the next append onto.
   *
   * `head.json` pins both and names its owner, so a healthy append reads two small
   * files and never lists the directory — appending stays flat as a ledger grows.
   *
   * The head is trusted only when it names this case and no append marker is
   * outstanding. A renamed archive import copies the source case's manifests and
   * head in verbatim, so an owner mismatch means this case has no ledger of its own
   * yet and must start a fresh chain rather than graft onto the source's. A marker
   * means an append was interrupted, so the head may sit one behind the manifests.
   * Either way the tip is rebuilt from the manifests this case actually owns.
   */
  private async ledgerTip(caseId: string): Promise<{ sequence: number; manifestHash: string | null }> {
    const [head, pending] = await Promise.all([
      this.readHead(caseId).catch(() => null),
      this.readPending(caseId),
    ]);
    if (!pending && head?.caseId === caseId) {
      return { sequence: head.sequence, manifestHash: head.manifestHash };
    }
    const latest = (await this.readAll(caseId))
      .filter((run) => run.caseId === caseId)
      .reduce<AnalysisRunManifest | undefined>(
        (current, run) => (!current || run.sequence > current.sequence ? run : current),
        undefined,
      );
    return { sequence: latest?.sequence ?? 0, manifestHash: latest?.manifestHash ?? null };
  }

  async list(caseId: string): Promise<AnalysisRunManifest[]> {
    const runs = (await this.readAll(caseId)).filter((run) => run.caseId === caseId);
    return runs.sort((a, b) => b.startedAt.localeCompare(a.startedAt) || b.id.localeCompare(a.id));
  }

  async get(caseId: string, id: string): Promise<AnalysisRunManifest | null> {
    if (!VALID_RUN_ID.test(id)) return null;
    try {
      const manifest = parseManifest(await readFile(this.path(caseId, id), "utf8"));
      // The requested case is authoritative. A renamed archive import copies the
      // source case's manifests in verbatim, so a manifest naming another case is
      // not this case's run and must never become a replay target here.
      return manifest.caseId === caseId ? manifest : null;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw err;
    }
  }

  async record(caseId: string, input: AnalysisRunRecordInput): Promise<AnalysisRunManifest> {
    return this.lock.runExclusive(caseId, async () => {
      const tip = await this.ledgerTip(caseId);
      const manifest = buildManifest(
        caseId,
        input,
        this.options.appVersion,
        tip.sequence + 1,
        tip.manifestHash,
      );
      // One admitted write from the marker to its removal (#1855): a delete waits for all of it, and
      // a deleted or replaced case's late run record is refused before anything is created.
      return this.cases.withCaseWrite(this.dir(caseId), async () => {
        await mkdir(this.dir(caseId), { recursive: true });
        // Ordering matters: the marker goes down first, so any crash that leaves the
        // head behind the manifests also leaves the marker, and the next append knows
        // to reconcile instead of trusting a stale tip.
        await atomicWrite(
          this.pendingPath(caseId),
          JSON.stringify({ id: manifest.id } satisfies AnalysisRunPendingAppend),
        );
        // The manifest appears only once it is whole (#4436), so the lock-free readers never parse a
        // partial one. The marker is deliberately LEFT in place on any failure. It may predate this
        // attempt — a retry of an id whose first attempt wrote the manifest but died before pinning
        // the head is refused here, and the marker is then the only remaining signal that the head
        // is stale. Clearing it would let the next append trust that head and reuse a sequence that
        // is already on disk, forking the chain permanently. A stale marker only costs the next
        // append one rescan, and the next successful append clears it.
        const published = await publishNewFile(
          this.path(caseId, manifest.id),
          JSON.stringify(manifest, null, 2),
        );
        if (!published) throw new Error(`analysis run ${manifest.id} already exists`);
        await atomicWrite(
          this.headPath(caseId),
          JSON.stringify({
            schemaVersion: ANALYSIS_RUN_SCHEMA_VERSION,
            caseId,
            sequence: manifest.sequence,
            manifestHash: manifest.manifestHash,
          } satisfies AnalysisRunHead),
        );
        await rm(this.pendingPath(caseId), { force: true });
        return manifest;
      });
    });
  }

  /**
   * Manifests and head as one moment of the ledger. An append publishes a manifest and then pins the
   * head; read without the append lock, those two steps look like a tampered ledger (#4436).
   */
  private snapshot(caseId: string): Promise<{
    stored: PromiseSettledResult<AnalysisRunManifest[]>;
    head: PromiseSettledResult<AnalysisRunHead | null>;
  }> {
    return this.lock.runExclusive(caseId, async () => {
      const [stored, head] = await Promise.allSettled([this.readAll(caseId), this.readHead(caseId)]);
      return { stored, head };
    });
  }

  async verify(caseId: string): Promise<AnalysisRunIntegrity> {
    const snapshot = await this.snapshot(caseId);
    if (snapshot.stored.status === "rejected") {
      return {
        ok: false,
        manifests: 0,
        problems: [`ledger unreadable: ${(snapshot.stored.reason as Error).message}`],
        foreignManifests: 0,
      };
    }
    const stored = snapshot.stored.value;
    // Only the runs this case owns form its chain. Manifests left behind by a renamed
    // import belong to the source case's chain, so verifying them here would report
    // failures against a ledger this case never wrote.
    const runs = stored.filter((run) => run.caseId === caseId).sort((a, b) => a.sequence - b.sequence);
    const foreignManifests = stored.length - runs.length;
    const problems: string[] = [];
    if (snapshot.head.status === "rejected") {
      return {
        ok: false,
        manifests: runs.length,
        problems: [`ledger head unreadable: ${(snapshot.head.reason as Error).message}`],
        foreignManifests,
      };
    }
    let head = snapshot.head.value;
    // A head naming another case came in with that import too. A head with no owner
    // predates the field, so it is read as this case's.
    if (head && head.caseId !== undefined && head.caseId !== caseId) head = null;
    let previous: string | null = null;
    for (const [index, run] of runs.entries()) {
      if (run.sequence !== index + 1) problems.push(`${run.id}: ledger sequence mismatch`);
      const { manifestHash: storedHash, ...unhashed } = run;
      if (manifestHash(unhashed) !== storedHash) problems.push(`${run.id}: manifest hash mismatch`);
      if (run.previousManifestHash !== previous) problems.push(`${run.id}: previous manifest hash mismatch`);
      previous = storedHash;
    }
    const latest = runs.at(-1);
    if (latest && !head) problems.push("ledger head missing");
    if (!latest && head) problems.push("ledger head exists without manifests");
    if (latest && head && (head.sequence !== latest.sequence || head.manifestHash !== latest.manifestHash)) {
      problems.push("ledger head mismatch");
    }
    return { ok: problems.length === 0, manifests: runs.length, problems, foreignManifests };
  }
}
