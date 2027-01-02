import { preserveUnlessRead } from "../storage/preserveUnlessRead.js";
import { readFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { basename, dirname } from "node:path";
import { randomUUID } from "node:crypto";
import { StateLock } from "./stateLock.js";
import { sanitizeRuleInput, type IocWhitelistRule, type WhitelistRuleInput } from "./iocWhitelist.js";
import { replaceStateFile } from "../storage/lenientRows.js";

export interface IocWhitelistStoreOptions {
  /** Called once per damage state when matching reads a damaged file (#3857), so the log says why. */
  onDamaged?: (message: string) => void;
}

/** The whitelist file exists but cannot be read (#3857). Writers refuse to run on it, so a damaged
 *  file is never overwritten by a one-rule save that would discard every rule the analyst wrote. */
export class IocWhitelistDamagedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IocWhitelistDamagedError";
  }
}

/** Why the file could not be read, without the absolute path (an fs error message carries it)
 *  or file content (a JSON SyntaxError quotes the bytes it choked on). */
function damageReason(err: unknown): string {
  if (err instanceof SyntaxError) return "not valid JSON";
  const code = (err as NodeJS.ErrnoException).code;
  return code ? `read error ${code}` : "unreadable";
}

// Persists the IOC whitelist. GLOBAL (shared across cases, like TemplateStore / ArtifactBundleStore):
// internal IP ranges and known-good system hashes are environment-level and reused across
// investigations. A single JSON file next to `cases/`. Auto-marking writes per-case legitimate
// markers, so the whitelist itself stays case-agnostic.
export class IocWhitelistStore {
  // Serializes the load->modify->save section (#682). atomicWrite stops a TORN file, not a LOST one:
  // two analysts whitelisting two different indicators at the same moment both read the same
  // snapshot and the second save discarded the first — the rule silently never existed, and the
  // indicator it was meant to suppress keeps firing. The store is GLOBAL, so the lock is keyed by
  // the file path rather than a case id.
  private readonly lock = new StateLock();

  private damaged = false;

  constructor(
    private readonly file: string,
    private readonly options: IocWhitelistStoreOptions = {},
  ) {}

  // Strict read: a missing file is an empty list; any other failure throws IocWhitelistDamagedError,
  // which names the file and the way out. The writers use this, so they never save over damage.
  async load(): Promise<IocWhitelistRule[]> {
    let raw: unknown;
    try {
      raw = JSON.parse(await readFile(this.file, "utf8")) as unknown;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw this.damagedError(err);
    }
    return this.parseRules(raw);
  }

  // Lenient read for callers that only MATCH against the rules (IOC risk, the import-time sweep):
  // a damaged file reads as no rules, so those keep working, and onDamaged records it once.
  async loadForMatching(): Promise<IocWhitelistRule[]> {
    try {
      const rules = await this.load();
      this.damaged = false;
      return rules;
    } catch (err) {
      if (!(err instanceof IocWhitelistDamagedError)) throw err;
      if (!this.damaged) this.options.onDamaged?.(err.message);
      this.damaged = true;
      return [];
    }
  }

  private damagedError(err: unknown): IocWhitelistDamagedError {
    const name = `${basename(dirname(this.file))}/${basename(this.file)}`;
    return new IocWhitelistDamagedError(
      `${name} is damaged and could not be read (${damageReason(err)}). Fix or remove the file ` +
        `(or restore it from an export); rules cannot be added or removed until then.`,
    );
  }

  private parseRules(raw: unknown): IocWhitelistRule[] {
    if (!Array.isArray(raw)) return [];
    // Re-validate on read so a hand-edited file can't inject a bad regex/CIDR into matching.
    return raw
      .map((r) => {
        const core = sanitizeRuleInput(r);
        if (!core) return null;
        const o = r as Record<string, unknown>;
        const id = typeof o.id === "string" && o.id.trim() ? o.id.trim() : randomUUID();
        const addedAt = typeof o.addedAt === "string" && o.addedAt ? o.addedAt : new Date(0).toISOString();
        return { id, addedAt, ...core };
      })
      .filter((r): r is IocWhitelistRule => r !== null);
  }

  private async save(rules: IocWhitelistRule[]): Promise<void> {
    // Create the parent dir only if it's missing. `mkdir(recursive)` on an existing path that is a
    // drive root (e.g. C:\ when cases root is C:\cases) throws EPERM on Windows, so guard on exists.
    const dir = dirname(this.file);
    if (dir && !existsSync(dir)) await mkdir(dir, { recursive: true });
    await preserveUnlessRead(this.file, await this.load());
    await replaceStateFile(this.file, JSON.stringify(rules, null, 2), Array.isArray);
  }

  private key(r: WhitelistRuleInput): string {
    return `${r.match}|${r.pattern.trim().toLowerCase()}|${r.iocType ?? ""}`;
  }

  // Add one rule (server-assigned id + addedAt). Idempotent: an identical rule (same match +
  // pattern + type) returns the existing one instead of duplicating.
  add(input: WhitelistRuleInput): Promise<IocWhitelistRule> {
    return this.lock.runExclusive(this.file, async () => {
      const rules = await this.load();
      const dup = rules.find((r) => this.key(r) === this.key(input));
      if (dup) return dup;
      const rule: IocWhitelistRule = { id: randomUUID(), addedAt: new Date().toISOString(), ...input };
      await this.save([...rules, rule]);
      return rule;
    });
  }

  // Bulk add (CSV/JSON import). Skips entries that duplicate an existing rule or one earlier in the
  // same batch. Returns only the rules actually added.
  addMany(inputs: WhitelistRuleInput[]): Promise<IocWhitelistRule[]> {
    return this.lock.runExclusive(this.file, async () => {
      const rules = await this.load();
      const seen = new Set(rules.map((r) => this.key(r)));
      const added: IocWhitelistRule[] = [];
      for (const input of inputs) {
        const k = this.key(input);
        if (seen.has(k)) continue;
        seen.add(k);
        added.push({ id: randomUUID(), addedAt: new Date().toISOString(), ...input });
      }
      if (added.length) await this.save([...rules, ...added]);
      return added;
    });
  }

  // Remove one rule by id; returns true if it existed.
  remove(id: string): Promise<boolean> {
    return this.lock.runExclusive(this.file, async () => {
      const rules = await this.load();
      const next = rules.filter((r) => r.id !== id);
      if (next.length === rules.length) return false;
      await this.save(next);
      return true;
    });
  }
}
