import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { atomicWriteFileSync } from "../../storage/atomicWriteSync.js";
import { open, seal } from "./secretBox.js";
import { secretsOfSet } from "./setSecrets.js";
import {
  hasMaskedSecret,
  withStoredSecrets,
  type ServerSet,
  type ServerSetInput,
  type VelociraptorSettings,
} from "./types.js";

interface Links {
  defaultId?: string;
  cases: Record<string, string>;
}

const MAX_NAME = 80;

// Re-reads the JSON files on every call (no cache), so a second instance or a hand edit is
// seen at once. Secrets are sealed in sets.json and opened on read.
export class ServerSetStore {
  private readonly setsPath: string;
  private readonly linksPath: string;

  constructor(
    dir: string,
    private readonly key: Buffer,
  ) {
    mkdirSync(dir, { recursive: true });
    this.setsPath = join(dir, "sets.json");
    this.linksPath = join(dir, "links.json");
  }

  list(): ServerSet[] {
    return this.readRaw().map((s) => this.openSet(s));
  }

  // The decrypted secrets of every set, for log redaction. A set that cannot be opened is skipped.
  secretValues(): string[] {
    const out: string[] = [];
    for (const raw of this.readRaw()) {
      try {
        out.push(...secretsOfSet(this.openSet(raw)));
      } catch {
        /* undecryptable set: nothing to redact, keep going */
      }
    }
    return out;
  }

  // Whether a set with this id exists. Reads no secret, so a store with a changed key still answers.
  has(id: string): boolean {
    return this.readRaw().some((s) => s.id === id);
  }

  // Every set's Velociraptor settings. Reads no secret, so a set that cannot decrypt still answers.
  velociraptorSettings(): VelociraptorSettings[] {
    return this.readRaw().flatMap((s) => (s.velociraptor ? [{ ...s.velociraptor }] : []));
  }

  // A set's name, read without opening any secret (delete and make-default must work on a set
  // that no longer decrypts).
  nameOf(id: string): string | undefined {
    return this.readRaw().find((s) => s.id === id)?.name;
  }

  // Each linked case's set id and name, from one read of each file and without opening any secret
  // (the case list). A link to a set that no longer exists is left out.
  caseSetRefs(): Map<string, { id: string; name: string }> {
    const names = new Map(this.readRaw().map((s) => [s.id, s.name]));
    const out = new Map<string, { id: string; name: string }>();
    for (const [caseId, setId] of Object.entries(this.readLinks().cases)) {
      const name = typeof setId === "string" ? names.get(setId) : undefined;
      if (typeof name === "string") out.set(caseId, { id: setId, name });
    }
    return out;
  }

  get(id: string): ServerSet | undefined {
    const raw = this.readRaw().find((s) => s.id === id);
    return raw ? this.openSet(raw) : undefined;
  }

  create(input: ServerSetInput): ServerSet {
    if (hasMaskedSecret(input)) {
      throw new Error("secret required");
    }
    const clean = this.validate(input);
    const set: ServerSet = { ...clean, id: randomUUID(), revision: 1 };
    this.writeSets([...this.readRaw(), this.sealSet(set)]);
    return set;
  }

  update(id: string, input: ServerSetInput): ServerSet {
    const raw = this.readRaw();
    const idx = raw.findIndex((s) => s.id === id);
    if (idx < 0) throw new Error("server set not found");
    const prev = this.openSet(raw[idx]);
    const merged = withStoredSecrets(input, prev);
    const clean = this.validate(merged, id);
    const next: ServerSet = { ...clean, id, revision: prev.revision + 1 };
    const out = [...raw];
    out[idx] = this.sealSet(next);
    this.writeSets(out);
    return next;
  }

  remove(id: string): { ok: true } | { ok: false; usedBy: string[] } {
    if (this.defaultId() === id) return { ok: false, usedBy: [] };
    const usedBy = this.casesUsing(id);
    if (usedBy.length > 0) return { ok: false, usedBy };
    this.writeSets(this.readRaw().filter((s) => s.id !== id));
    return { ok: true };
  }

  defaultId(): string | undefined {
    return this.readLinks().defaultId;
  }

  setDefault(id: string): void {
    if (!this.readRaw().some((s) => s.id === id)) throw new Error("server set not found");
    const links = this.readLinks();
    this.writeLinks({ ...links, defaultId: id });
  }

  linkCase(caseId: string, setId: string): void {
    if (!this.readRaw().some((s) => s.id === setId)) throw new Error("server set not found");
    const links = this.readLinks();
    this.writeLinks({ ...links, cases: { ...links.cases, [caseId]: setId } });
  }

  // Links a newly created case to the default set and returns that set's id. With no usable default
  // the case stays unlinked (any stale link from a deleted case of the same id is dropped).
  // `keepExisting` leaves a case that already has a link alone (a demo reseed keeps its set).
  linkToDefault(caseId: string, opts: { keepExisting?: boolean } = {}): string | undefined {
    const current = this.caseSetId(caseId);
    if (opts.keepExisting && current) return current;
    const id = this.defaultId();
    if (id && this.has(id)) {
      this.linkCase(caseId, id);
      return id;
    }
    if (current) this.unlinkCase(caseId);
    return undefined;
  }

  unlinkCase(caseId: string): void {
    const links = this.readLinks();
    const { [caseId]: _gone, ...rest } = links.cases;
    this.writeLinks({ ...links, cases: rest });
  }

  caseSetId(caseId: string): string | undefined {
    return linkedSetId(this.readLinks(), caseId);
  }

  casesUsing(setId: string): string[] {
    return Object.entries(this.readLinks().cases)
      .filter(([, sid]) => sid === setId)
      .map(([cid]) => cid);
  }

  private validate(input: ServerSetInput, selfId?: string): ServerSetInput {
    const name = (input.name ?? "").trim();
    if (!name) throw new Error("name required");
    if (name.length > MAX_NAME) throw new Error(`name must be at most ${MAX_NAME} characters`);
    const lower = name.toLowerCase();
    if (this.readRaw().some((s) => s.id !== selfId && s.name.toLowerCase() === lower)) {
      throw new Error("name already used");
    }
    checkUrl("iris", input.iris?.url);
    checkUrl("timesketch", input.timesketch?.url);
    return { ...input, name };
  }

  private sealSet(set: ServerSet): ServerSet {
    const out: ServerSet = { ...set };
    if (set.iris) out.iris = { ...set.iris, apiKey: this.sealSecret(set.iris.apiKey) };
    if (set.timesketch)
      out.timesketch = { ...set.timesketch, password: this.sealSecret(set.timesketch.password) };
    return out;
  }

  private openSet(set: ServerSet): ServerSet {
    const out: ServerSet = { ...set };
    if (set.iris) out.iris = { ...set.iris, apiKey: this.openSecret(set.iris.apiKey) };
    if (set.timesketch)
      out.timesketch = { ...set.timesketch, password: this.openSecret(set.timesketch.password) };
    return out;
  }

  // An empty secret stays empty on disk, so "no key yet" needs no key to read.
  private sealSecret(v: string): string {
    return v ? seal(v, this.key) : "";
  }

  private openSecret(v: string): string {
    return v ? open(v, this.key) : "";
  }

  private readRaw(): ServerSet[] {
    const parsed = readJson<unknown>(this.setsPath, []);
    return Array.isArray(parsed) ? (parsed as ServerSet[]) : [];
  }

  private readLinks(): Links {
    return readLinksFile(this.linksPath);
  }

  private writeSets(sets: ServerSet[]): void {
    atomicWriteFileSync(this.setsPath, JSON.stringify(sets, null, 2));
  }

  private writeLinks(links: Links): void {
    atomicWriteFileSync(this.linksPath, JSON.stringify(links, null, 2));
  }
}

/**
 * The set a case is linked to, read from the store's links file alone (#3126). It opens no secret
 * and creates nothing, so a command-line script can resolve a case's set without the instance
 * secret. A missing store or links file means "not linked"; a malformed one throws, as the store does.
 */
export function readCaseSetId(dir: string, caseId: string): string | undefined {
  return linkedSetId(readLinksFile(join(dir, "links.json")), caseId);
}

function readLinksFile(path: string): Links {
  const l = readJson<Partial<Links>>(path, {});
  return { defaultId: l.defaultId, cases: l.cases && typeof l.cases === "object" ? l.cases : {} };
}

// Own keys only: a case id such as "constructor" must not read Object.prototype.
function linkedSetId(links: Links, caseId: string): string | undefined {
  const id = Object.hasOwn(links.cases, caseId) ? links.cases[caseId] : undefined;
  return typeof id === "string" ? id : undefined;
}

export function checkUrl(tool: string, url: string | undefined): void {
  if (!url) return;
  let ok = false;
  try {
    const p = new URL(url).protocol;
    ok = p === "http:" || p === "https:";
  } catch {
    ok = false;
  }
  if (!ok) throw new Error(`${tool} url must be http(s)`);
}

function readJson<T>(path: string, fallback: T): T {
  if (!existsSync(path)) return fallback;
  return JSON.parse(readFileSync(path, "utf8")) as T;
}
