/**
 * The temporary artifacts this install launched, one JSON file per server set (#3334).
 *
 * `velociraptor/temp-artifacts-<setId>.json`, beside the set's client inventory. Each record keeps the
 * EXACT YAML that was passed to artifact_set — never re-rendered — because a reader registers it again
 * after a cleanup removed it, and only the byte-identical definition brings the flow's rows back.
 *
 * MEMORY IS AUTHORITATIVE, THE FILE IS PERSISTENCE. Every change lands in memory first, then the whole
 * file is rewritten. A failed write is logged, kept in memory, retried on the next write, and the
 * changed names go into `unsaved`: an unsaved name is never eligible for cleanup, because after a
 * restart the file would hold a stale launch list. A failed write never fails the launch.
 *
 * A corrupt file is renamed aside and the registry starts empty (nothing becomes eligible). A file that
 * exists but cannot be read right now (a sync client or antivirus holding it) is NOT treated as empty:
 * nothing is written over it until a read succeeds, and the changes made meanwhile are merged in then.
 */
import { mkdir, readFile, rename } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { atomicWrite } from "../../storage/atomicWrite.js";
import { isTempArtifactName } from "../../analysis/veloTempArtifactName.js";
import { warnLine } from "../../logging/serverLogger.js";
import { createKeyMutex, createNameLocks, type NameLocks } from "./tempArtifactLock.js";

const launchSchema = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("hunt"), huntId: z.string(), launchedAt: z.string(), expiresAt: z.string() }),
  z.object({ kind: z.literal("flow"), clientId: z.string(), flowId: z.string(), launchedAt: z.string() }),
]);
const recordSchema = z.object({
  name: z.string().refine(isTempArtifactName),
  definition: z.string().refine((d) => !d.includes("'''")), // goes back into a '''…''' literal
  serverIdentity: z.string(),
  firstLaunchedAt: z.string(),
  lastLaunchedAt: z.string(),
  launches: z.array(launchSchema),
  deletedAt: z.string().optional(),
});
const fileSchema = z.object({ version: z.literal(1), artifacts: z.record(z.string(), recordSchema) });

export type TempLaunch = z.infer<typeof launchSchema>;
export type TempArtifactRecord = z.infer<typeof recordSchema>;

export interface TempLaunchInput {
  name: string;
  definition: string;
  serverIdentity: string;
  launch: TempLaunch;
}

export interface TempArtifactRegistry {
  readonly setId: string;
  readonly locks: NameLocks;
  /** Add or update the name's record. Never throws: a failed save is logged and marks it unsaved. */
  recordLaunch(input: TempLaunchInput): Promise<void>;
  /** A launch whose outcome is unknown: moves an existing record's lastLaunchedAt forward. Never throws. */
  recordAttempt(name: string, at: string): Promise<void>;
  get(name: string): Promise<TempArtifactRecord | undefined>;
  list(): Promise<TempArtifactRecord[]>;
  isUnsaved(name: string): boolean;
  markDeleted(name: string, at: string): Promise<{ saved: boolean }>;
  clearDeleted(name: string): Promise<{ saved: boolean }>;
}

export interface TempArtifactRegistries {
  forSet(setId: string): TempArtifactRegistry;
  readonly locks: NameLocks;
}

export interface RegistryIo {
  log?: (msg: string) => void;
  read?: (path: string) => Promise<string>;
  write?: (path: string, text: string) => Promise<void>;
}

const SET_ID_RE = /^[A-Za-z0-9-]{1,64}$/; // set ids are generated UUIDs; nothing else reaches a file name

export function createTempArtifactRegistries(dir: string, io: RegistryIo = {}): TempArtifactRegistries {
  const locks = createNameLocks();
  const mutex = createKeyMutex();
  const cache = new Map<string, TempArtifactRegistry>();
  return {
    locks,
    forSet(setId: string): TempArtifactRegistry {
      if (!SET_ID_RE.test(setId)) throw new Error("invalid server set id");
      let reg = cache.get(setId);
      if (!reg) {
        reg = createRegistry(setId, join(dir, `temp-artifacts-${setId}.json`), dir, { locks, mutex, io });
        cache.set(setId, reg);
      }
      return reg;
    },
  };
}

interface Shared {
  locks: NameLocks;
  mutex: ReturnType<typeof createKeyMutex>;
  io: RegistryIo;
}

function createRegistry(setId: string, file: string, dir: string, sh: Shared): TempArtifactRegistry {
  const log = sh.io.log ?? warnLine;
  const records = new Map<string, TempArtifactRecord>();
  const unsaved = new Set<string>();
  const dirty = new Map<string, number>(); // name → sequence number of its last change
  let seq = 0;
  let loaded = false;
  let loading: Promise<void> | null = null;

  const load = (): Promise<void> => {
    if (loaded) return Promise.resolve();
    loading ??= loadInto().finally(() => (loading = null));
    return loading;
  };
  // A read that succeeds after earlier failures saves the changes made meanwhile.
  const ensureLoaded = async (): Promise<void> => {
    if (loaded) return;
    await load();
    if (loaded && dirty.size) await persist([]);
  };

  async function loadInto(): Promise<void> {
    let text: string;
    try {
      text = await (sh.io.read ?? ((p) => readFile(p, "utf8")))(file);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return finishLoad({});
      log(`[velociraptor] temp-artifact registry: cannot read ${file}: ${(err as Error).message}`);
      return; // not loaded: nothing is written over the file until a read succeeds
    }
    const parsed = parseFile(text);
    if (!parsed) {
      const aside = `${file}.corrupt-${Date.now()}`;
      await rename(file, aside).catch(() => undefined);
      log(`[velociraptor] temp-artifact registry: corrupt file moved to ${aside}; starting empty`);
      return finishLoad({});
    }
    return finishLoad(parsed);
  }

  // Changes made while the file was unreadable win, with their launches merged into the file's.
  function finishLoad(fromFile: Record<string, TempArtifactRecord>): void {
    for (const [name, rec] of Object.entries(fromFile)) {
      const mem = records.get(name);
      records.set(name, mem ? mergeRecords(rec, mem) : rec);
    }
    loaded = true;
  }

  async function persist(changed: string[]): Promise<boolean> {
    for (const n of changed) dirty.set(n, ++seq);
    return sh.mutex.run(file, async () => {
      if (!loaded) await load(); // never ensureLoaded here: it would wait on this same mutex
      if (!loaded) {
        for (const n of dirty.keys()) unsaved.add(n);
        return false;
      }
      const snapshot = seq;
      const text = JSON.stringify({ version: 1, artifacts: Object.fromEntries(records) }, null, 2);
      try {
        await mkdir(dir, { recursive: true });
        await (sh.io.write ?? ((p, t) => atomicWrite(p, t, { caseGuard: false })))(file, text);
      } catch (err) {
        log(`[velociraptor] temp-artifact registry: saving ${file} failed: ${(err as Error).message}`);
        for (const n of dirty.keys()) unsaved.add(n);
        return false;
      }
      for (const [n, v] of [...dirty]) {
        if (v > snapshot) continue;
        dirty.delete(n);
        unsaved.delete(n);
      }
      return true;
    });
  }

  async function recordLaunch(input: TempLaunchInput): Promise<void> {
    try {
      if (!isTempArtifactName(input.name) || input.definition.includes("'''")) {
        log(`[velociraptor] temp-artifact registry: refused to record ${JSON.stringify(input.name)}`);
        return;
      }
      await ensureLoaded();
      const prev = records.get(input.name);
      if (prev && prev.serverIdentity !== input.serverIdentity)
        log(
          `[velociraptor] temp-artifact registry: ${input.name} relaunched on another server; record replaced`,
        );
      records.set(input.name, withLaunch(prev, input));
      await persist([input.name]);
    } catch (err) {
      log(`[velociraptor] temp-artifact registry: recording ${input.name} failed: ${(err as Error).message}`);
    }
  }

  async function recordAttempt(name: string, at: string): Promise<void> {
    try {
      await ensureLoaded();
      const prev = records.get(name);
      if (!prev || at <= prev.lastLaunchedAt) return;
      const { deletedAt: _registeredAgain, ...rest } = prev;
      records.set(name, { ...rest, lastLaunchedAt: at });
      await persist([name]);
    } catch (err) {
      log(
        `[velociraptor] temp-artifact registry: recording an attempt on ${name} failed: ${(err as Error).message}`,
      );
    }
  }

  async function setDeleted(name: string, at: string | undefined): Promise<{ saved: boolean }> {
    await ensureLoaded();
    const rec = records.get(name);
    if (!rec) return { saved: true };
    const { deletedAt: _old, ...rest } = rec;
    records.set(name, at ? { ...rest, deletedAt: at } : rest);
    return { saved: await persist([name]) };
  }

  return {
    setId,
    locks: sh.locks,
    recordLaunch,
    recordAttempt,
    get: async (name) => (await ensureLoaded(), records.get(name)),
    list: async () => (await ensureLoaded(), [...records.values()]),
    isUnsaved: (name) => unsaved.has(name),
    markDeleted: (name, at) => setDeleted(name, at),
    clearDeleted: (name) => setDeleted(name, undefined),
  };
}

function parseFile(text: string): Record<string, TempArtifactRecord> | null {
  try {
    const parsed = fileSchema.safeParse(JSON.parse(text));
    if (!parsed.success) return null;
    const entries = Object.entries(parsed.data.artifacts);
    return entries.every(([k, r]) => k === r.name) ? parsed.data.artifacts : null;
  } catch {
    return null;
  }
}

// Same server: one more launch. Another server (the set was edited to point elsewhere): a fresh record,
// because the old server's launches can no longer be checked or read through this set.
function withLaunch(prev: TempArtifactRecord | undefined, input: TempLaunchInput): TempArtifactRecord {
  const at = input.launch.launchedAt;
  if (!prev || prev.serverIdentity !== input.serverIdentity) {
    return {
      name: input.name,
      definition: input.definition,
      serverIdentity: input.serverIdentity,
      firstLaunchedAt: at,
      lastLaunchedAt: at,
      launches: [input.launch],
    };
  }
  const { deletedAt: _cleared, ...rest } = prev;
  return {
    ...rest,
    definition: input.definition,
    lastLaunchedAt: at > prev.lastLaunchedAt ? at : prev.lastLaunchedAt,
    launches: [...prev.launches, input.launch],
  };
}

const launchKey = (l: TempLaunch): string =>
  l.kind === "hunt" ? `h:${l.huntId}` : `f:${l.clientId}:${l.flowId}`;

function mergeRecords(file: TempArtifactRecord, mem: TempArtifactRecord): TempArtifactRecord {
  if (file.serverIdentity !== mem.serverIdentity) return mem;
  const seen = new Set(file.launches.map(launchKey));
  const launches = [...file.launches, ...mem.launches.filter((l) => !seen.has(launchKey(l)))];
  const first = file.firstLaunchedAt < mem.firstLaunchedAt ? file.firstLaunchedAt : mem.firstLaunchedAt;
  const last = file.lastLaunchedAt > mem.lastLaunchedAt ? file.lastLaunchedAt : mem.lastLaunchedAt;
  return { ...mem, firstLaunchedAt: first, lastLaunchedAt: last, launches };
}
