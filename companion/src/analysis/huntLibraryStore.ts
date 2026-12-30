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
});
const entriesSchema = lenientRows(entrySchema);

export type HuntLibraryEntry = z.infer<typeof entrySchema>;
export type HuntLibraryContent = Pick<
  HuntLibraryEntry,
  "name" | "description" | "query" | "dataset" | "variables"
>;

export class HuntLibraryNameTaken extends Error {
  readonly name = "HuntLibraryNameTaken";
  constructor(readonly entryId: string) {
    super("A library hunt already has that name.");
  }
}

export class HuntLibraryFull extends Error {
  readonly name = "HuntLibraryFull";
  constructor() {
    super(`The hunt library is full (${MAX_LIBRARY_ENTRIES} hunts).`);
  }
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
    return { id: randomUUID(), ...content, addedAt: now, updatedAt: now, addedBy };
  }

  add(content: HuntLibraryContent, addedBy: string): Promise<HuntLibraryEntry> {
    return lock.runExclusive(this.file, async () => {
      const entries = await this.list();
      const clash = entries.find((e) => nameKey(e.name) === nameKey(content.name));
      if (clash) throw new HuntLibraryNameTaken(clash.id);
      if (entries.length >= MAX_LIBRARY_ENTRIES) throw new HuntLibraryFull();
      const added = this.entry(content, addedBy);
      await this.save([added, ...entries]);
      return added;
    });
  }

  /** Only on an explicit request naming the entry: nothing else ever overwrites one. */
  replace(id: string, content: HuntLibraryContent): Promise<HuntLibraryEntry | null> {
    return lock.runExclusive(this.file, async () => {
      const entries = await this.list();
      const current = entries.find((e) => e.id === id);
      if (!current) return null;
      const clash = entries.find((e) => e.id !== id && nameKey(e.name) === nameKey(content.name));
      if (clash) throw new HuntLibraryNameTaken(clash.id);
      const next = { ...current, ...content, updatedAt: new Date().toISOString() };
      await this.save(entries.map((e) => (e.id === id ? next : e)));
      return next;
    });
  }

  remove(id: string): Promise<boolean> {
    return lock.runExclusive(this.file, async () => {
      const entries = await this.list();
      const next = entries.filter((e) => e.id !== id);
      if (next.length === entries.length) return false;
      await this.save(next);
      return true;
    });
  }

  importEntries(incoming: readonly HuntLibraryContent[], addedBy: string): Promise<HuntLibraryImportResult> {
    return lock.runExclusive(this.file, async () => {
      const entries = await this.list();
      const result: HuntLibraryImportResult = { added: [], renamed: [], skipped: [], rejected: [] };
      const fresh: HuntLibraryEntry[] = [];
      for (const content of incoming) {
        const all = [...entries, ...fresh];
        const clash = all.some((e) => nameKey(e.name) === nameKey(content.name));
        if (all.some((e) => nameKey(e.name) === nameKey(content.name) && sameContent(e, content))) {
          result.skipped.push(content.name);
          continue;
        }
        if (all.length >= MAX_LIBRARY_ENTRIES) {
          result.rejected.push({ name: content.name, reason: "the library is full" });
          continue;
        }
        const name = clash ? freeName(content.name, new Set(all.map((e) => nameKey(e.name)))) : content.name;
        if (clash) result.renamed.push({ from: content.name, to: name });
        else result.added.push(name);
        fresh.push(this.entry({ ...content, name }, addedBy));
      }
      if (fresh.length) await this.save([...fresh, ...entries]);
      return result;
    });
  }
}
