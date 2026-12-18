import { readFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { basename, dirname } from "node:path";
import { atomicWrite } from "../storage/atomicWrite.js";
import { parseKevJson, buildKevCatalog, type KevCatalog, type KevEntry } from "./kev.js";

// Persists the CISA KEV catalog (issue #99). GLOBAL — shared across cases, like the IOC
// whitelist / NSRL / TemplateStore / ArtifactBundleStore: the KEV catalog is environment-level
// (which CVEs are actively exploited) and reused across investigations.
//
// Stored as a compact JSON array of entries (not the full CISA feed — we keep only the fields
// we use) in kev/catalog.json next to cases/. The in-memory catalog Map is cached after first
// load and invalidated on every mutation so synthesis calls get the Map from memory.
//
// Same SUBDIR-not-sibling rationale as the whitelist and NSRL (prevents EPERM on a drive root).

/** The bytes handed to ingestRaw parsed as JSON but held no KEV entries — so they were not a KEV
 *  feed, and the catalog was left alone. Carries no response content: the caller that produced
 *  those bytes is by definition one whose output we decided not to trust. */
export class KevFeedShapeError extends Error {
  constructor() {
    super("not a CISA KEV feed — no vulnerability entries found; the existing catalog was kept");
    this.name = "KevFeedShapeError";
  }
}

export interface KevStoreOptions {
  /** Called once when the stored catalog cannot be read (#3846), so the server log records it. */
  onDamaged?: (message: string) => void;
}

/** Why the catalog could not be read, without the absolute path (an fs error message carries it)
 *  or file content (a JSON SyntaxError quotes the bytes it choked on). */
function damageReason(err: unknown): string {
  if (err instanceof SyntaxError) return "not valid JSON";
  const code = (err as NodeJS.ErrnoException).code;
  return code ? `read error ${code}` : "unreadable";
}

export class KevStore {
  private cache: KevCatalog | null = null;
  private damaged: string | undefined;

  constructor(
    private readonly file: string,
    private readonly options: KevStoreOptions = {},
  ) {}

  // Load and cache the catalog. Returns an empty Map when the file doesn't exist yet. A damaged
  // file FAILS OPEN (#3846): KEV is optional enrichment, so a truncated catalog must not take down
  // synthesis, reports or IOC risk — they run as if no catalog were loaded, and meta() says why.
  async loadCatalog(): Promise<KevCatalog> {
    if (this.cache) return this.cache;
    try {
      const raw = JSON.parse(await readFile(this.file, "utf8")) as unknown;
      this.cache = buildKevCatalog(parseKevJson(raw));
    } catch (err) {
      this.cache = new Map();
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") this.markDamaged(err);
    }
    return this.cache;
  }

  private markDamaged(err: unknown): void {
    const name = `${basename(dirname(this.file))}/${basename(this.file)}`;
    this.damaged =
      `${name} is damaged and could not be read (${damageReason(err)}). KEV cross-referencing is off ` +
      `until you reload the catalog: Settings → KEV → "Load from CISA feed" or import a file.`;
    this.options.onDamaged?.(this.damaged);
  }

  async count(): Promise<number> {
    return (await this.loadCatalog()).size;
  }

  private async persist(entries: KevEntry[]): Promise<void> {
    const dir = dirname(this.file);
    if (dir && !existsSync(dir)) await mkdir(dir, { recursive: true });
    await atomicWrite(this.file, JSON.stringify(entries, null, 2));
    this.cache = buildKevCatalog(entries);
    this.damaged = undefined;
  }

  // Ingest a KEV feed JSON (the CISA full feed object or a bare array). Replaces the stored
  // catalog (not union — a fresh download supersedes the old one). Returns total entry count.
  async ingestFromJson(json: unknown): Promise<{ total: number }> {
    const entries = parseKevJson(json);
    await this.persist(entries);
    return { total: entries.length };
  }

  // Wipe the catalog (e.g. before loading a new version).
  async clear(): Promise<void> {
    await this.persist([]);
  }

  // Metadata for the /kev/status route — reads the raw JSON to pull CISA's catalogVersion
  // and dateReleased without requiring a separate metadata file.
  async meta(): Promise<{ count: number; catalogVersion?: string; dateReleased?: string; damaged?: string }> {
    const count = await this.count();
    if (this.damaged) return { count, damaged: this.damaged };
    try {
      const raw = JSON.parse(await readFile(this.file, "utf8")) as Record<string, unknown>;
      return {
        count,
        catalogVersion: raw.catalogVersion !== undefined ? String(raw.catalogVersion) : undefined,
        dateReleased: raw.dateReleased !== undefined ? String(raw.dateReleased) : undefined,
      };
    } catch {
      return { count };
    }
  }

  // Persist the raw CISA feed JSON (preserving catalogVersion / dateReleased for meta()) and
  // rebuild the catalog from it. Used by import-url / import-file where we have the full feed.
  async ingestRaw(raw: unknown): Promise<{ total: number }> {
    const entries = parseKevJson(raw);
    // VALIDATE BEFORE WRITING (issue #760). The write used to happen on whatever was handed in, so
    // a body that was not a KEV feed at all replaced the catalog with itself: the working catalog
    // was destroyed, count fell to 0, and meta() then read catalogVersion/dateReleased back out of
    // that stored body and returned them to the caller. For POST /kev/import-url — which fetches a
    // caller-supplied URL — that made the file a read-back channel for the fetched response.
    // A feed that yields no entries is never a feed worth storing; refuse it and keep what we have.
    if (entries.length === 0) throw new KevFeedShapeError();
    // Persist the raw feed (with CISA metadata) alongside the entry array so meta() can read it.
    const dir = dirname(this.file);
    if (dir && !existsSync(dir)) await mkdir(dir, { recursive: true });
    await atomicWrite(this.file, JSON.stringify(raw, null, 2));
    this.cache = buildKevCatalog(entries);
    this.damaged = undefined;
    return { total: entries.length };
  }
}
