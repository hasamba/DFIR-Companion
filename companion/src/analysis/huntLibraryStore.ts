// The hunt library (#4388): hunts shared by every case. One file in a folder BESIDE the cases root
// (like client-profiles/), so deleting a case can never delete an entry. A case holds its own copy
// of a hunt, never a link to an entry.
import { randomUUID } from "node:crypto";
import { mkdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { atomicWrite } from "../storage/atomicWrite.js";
import { lenientRows, preserveIfDamaged } from "../storage/lenientRows.js";
import { StateLock } from "./stateLock.js";

export const MAX_LIBRARY_ENTRIES = 500;
const MAX_NAME_LENGTH = 200;
export const HUNT_LIBRARY_FORMAT = "dfir-companion-hunt-library";
export const HUNT_LIBRARY_VERSION = 1;
/** The export file is capped at save time to what an import accepts, so every export imports again. */
export const MAX_IMPORT_BYTES = 5_000_000;

const entrySchema = z.object({
  id: z.string(),
  name: z.string(),
  description: z.string(),
  query: z.string(),
  dataset: z.enum(["forensic", "super"]),
  variables: z.array(
    z.object({ name: z.string(), default: z.union([z.string(), z.number(), z.boolean(), z.null()]) }),
  ),
  addedAt: z.string(),
  updatedAt: z.string(),
  addedBy: z.string(),
  /** Goes up with every replace: a delete or replace names the one it saw. */
  revision: z.number().int().positive().default(1),
});
const entriesSchema = lenientRows(entrySchema);

export type HuntLibraryEntry = z.infer<typeof entrySchema>;
export type HuntLibraryContent = Pick<
  HuntLibraryEntry,
  "name" | "description" | "query" | "dataset" | "variables"
>;

const FULL_MESSAGE = `The hunt library is full: it is limited to ${MAX_LIBRARY_ENTRIES} hunts and 5 MB. Export the library, then delete old hunts.`;

export class HuntLibraryNameTaken extends Error {
  readonly name = "HuntLibraryNameTaken";
  constructor(readonly current: HuntLibraryEntry) {
    super("A library hunt already has that name.");
  }
}

export class HuntLibraryChanged extends Error {
  readonly name = "HuntLibraryChanged";
  constructor(readonly current: HuntLibraryEntry) {
    super("Someone else changed that library hunt. Look at it again.");
  }
}

export class HuntLibraryFull extends Error {
  readonly name = "HuntLibraryFull";
  constructor() {
    super(FULL_MESSAGE);
  }
}

/** What leaves this server: no id, author or date. */
const sharedContent = ({ name, description, query, dataset, variables }: HuntLibraryContent) => ({
  name,
  description,
  query,
  dataset,
  variables,
});

export function libraryFile(entries: readonly HuntLibraryContent[]): {
  format: string;
  version: number;
  hunts: HuntLibraryContent[];
} {
  return { format: HUNT_LIBRARY_FORMAT, version: HUNT_LIBRARY_VERSION, hunts: entries.map(sharedContent) };
}

const jsonBytes = (value: unknown): number => Buffer.byteLength(JSON.stringify(value));

function assertFits(entries: readonly HuntLibraryContent[]): void {
  if (jsonBytes(libraryFile(entries)) > MAX_IMPORT_BYTES) throw new HuntLibraryFull();
}

export interface HuntLibraryImportResult {
  added: string[];
  renamed: { from: string; to: string }[];
  skipped: string[];
  rejected: { name: string; reason: string }[];
}

const nameKey = (name: string): string => name.trim().toLowerCase();

const sameContent = (a: HuntLibraryContent, b: HuntLibraryContent): boolean =>
  a.query === b.query &&
  a.dataset === b.dataset &&
  a.description === b.description &&
  JSON.stringify(a.variables) === JSON.stringify(b.variables);

function freeName(name: string, taken: ReadonlySet<string>): string {
  for (let n = 2; ; n++) {
    const suffix = ` (${n})`;
    const candidate = `${name.slice(0, MAX_NAME_LENGTH - suffix.length)}${suffix}`;
    if (!taken.has(nameKey(candidate))) return candidate;
  }
}

const lock = new StateLock();

export class HuntLibraryStore {
  private readonly file: string;

  constructor(private readonly dir: string) {
    this.file = join(dir, "library.json");
  }

  async list(): Promise<HuntLibraryEntry[]> {
    try {
      return entriesSchema.parse(JSON.parse(await readFile(this.file, "utf8")));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw error;
    }
  }

  async get(id: string): Promise<HuntLibraryEntry | null> {
    return (await this.list()).find((entry) => entry.id === id) ?? null;
  }

  private async save(entries: readonly HuntLibraryEntry[]): Promise<void> {
    await mkdir(this.dir, { recursive: true });
    await preserveIfDamaged(this.file, entrySchema);
    await atomicWrite(this.file, JSON.stringify(entries, null, 2));
  }

  private entry(content: HuntLibraryContent, addedBy: string): HuntLibraryEntry {
    const now = new Date().toISOString();
    return { id: randomUUID(), ...content, addedAt: now, updatedAt: now, addedBy, revision: 1 };
  }

  add(content: HuntLibraryContent, addedBy: string): Promise<HuntLibraryEntry> {
    return lock.runExclusive(this.file, async () => {
      const entries = await this.list();
      const clash = entries.find((e) => nameKey(e.name) === nameKey(content.name));
      if (clash) throw new HuntLibraryNameTaken(clash);
      if (entries.length >= MAX_LIBRARY_ENTRIES) throw new HuntLibraryFull();
      const added = this.entry(content, addedBy);
      assertFits([added, ...entries]);
      await this.save([added, ...entries]);
      return added;
    });
  }

  /** Only on an explicit request naming the entry and the revision the analyst saw. */
  replace(id: string, content: HuntLibraryContent, revision: number): Promise<HuntLibraryEntry | null> {
    return lock.runExclusive(this.file, async () => {
      const entries = await this.list();
      const current = entries.find((e) => e.id === id);
      if (!current) return null;
      if (current.revision !== revision) throw new HuntLibraryChanged(current);
      const clash = entries.find((e) => e.id !== id && nameKey(e.name) === nameKey(content.name));
      if (clash) throw new HuntLibraryNameTaken(clash);
      const updatedAt = new Date().toISOString();
      const next = { ...current, ...content, updatedAt, revision: revision + 1 };
      const all = entries.map((e) => (e.id === id ? next : e));
      assertFits(all);
      await this.save(all);
      return next;
    });
  }

  remove(id: string, revision: number): Promise<boolean> {
    return lock.runExclusive(this.file, async () => {
      const entries = await this.list();
      const current = entries.find((e) => e.id === id);
      if (!current) return false;
      if (current.revision !== revision) throw new HuntLibraryChanged(current);
      await this.save(entries.filter((e) => e.id !== id));
      return true;
    });
  }

  importEntries(incoming: readonly HuntLibraryContent[], addedBy: string): Promise<HuntLibraryImportResult> {
    return lock.runExclusive(this.file, async () => {
      const entries = await this.list();
      const result: HuntLibraryImportResult = { added: [], renamed: [], skipped: [], rejected: [] };
      const fresh: HuntLibraryEntry[] = [];
      let bytes = jsonBytes(libraryFile(entries));
      for (const content of incoming) {
        const all = [...entries, ...fresh];
        const clash = all.some((e) => nameKey(e.name) === nameKey(content.name));
        if (all.some((e) => nameKey(e.name) === nameKey(content.name) && sameContent(e, content))) {
          result.skipped.push(content.name);
          continue;
        }
        const name = clash ? freeName(content.name, new Set(all.map((e) => nameKey(e.name)))) : content.name;
        const entry = this.entry({ ...content, name }, addedBy);
        const size = jsonBytes(sharedContent(entry)) + 1;
        if (all.length >= MAX_LIBRARY_ENTRIES || bytes + size > MAX_IMPORT_BYTES) {
          result.rejected.push({ name: content.name, reason: FULL_MESSAGE });
          continue;
        }
        bytes += size;
        if (clash) result.renamed.push({ from: content.name, to: name });
        else result.added.push(name);
        fresh.push(entry);
      }
      if (fresh.length) await this.save([...fresh, ...entries]);
      return result;
    });
  }
}
