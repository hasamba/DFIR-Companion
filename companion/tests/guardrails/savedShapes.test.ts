// GUARDRAIL: one field of an unexpected kind in a saved file does not cost the rest of the file.
//
// A hand edit, a sync conflict or an older version leaves a null or a number where a text belongs.
// The next load must not throw, and must not drop the other record or the record's other values.
// Every store in storeRecipes.ts that keeps JSON is given two records; then each field of the first
// is replaced on disk by each wrong kind and a fresh instance reads the files again.
//
// Two things no list excuses: the other record going, and the next write replacing the only copy of
// one the load could not read. savedShapesKnown.json lists the fields whose bad value drops its own
// record from what is shown (the schema refuses the row). It only shrinks.
import { existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { mkdir, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { STORES, type Recipe, type Store, type StoreEnv } from "./storeRecipes.js";

const KNOWN = JSON.parse(readFileSync(join(import.meta.dirname, "savedShapesKnown.json"), "utf8")) as {
  dropsTheRecord: Record<string, string>;
};
const KINDS: Readonly<Record<string, unknown>> = {
  null: null,
  number: 42,
  boolean: true,
  object: { nested: 1 },
  "empty string": "",
};
const TOKENS = ["tokenalpha", "tokenbravo"];
const OTHER = "the other record is lost";
const UNSAVED = "the next write destroys the record with no copy";

const roots: string[] = [];
afterAll(() => {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

const walk = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)],
  );

/** Every text, number and boolean in a value, with sets and maps opened. */
function leaves(value: unknown, out: string[] = []): string[] {
  if (value instanceof Set || value instanceof Map) return leaves([...value], out);
  if (value && typeof value === "object") for (const v of Object.values(value)) leaves(v, out);
  else if (value !== undefined && value !== null && value !== "") out.push(String(value));
  return out;
}

type Doc = Record<string, unknown>;

/** A file's JSON, or the JSON of its lines: a store's folder may hold a log beside it. */
function parsed(text: string): unknown {
  const value = (t: string): unknown => {
    try {
      return JSON.parse(t) as unknown;
    } catch {
      return null;
    }
  };
  return value(text) ?? text.split("\n").map(value);
}

/** The values of `clean` that `now` no longer has, beyond those the replaced field held itself. */
function lostBeyond(clean: readonly string[], now: readonly string[], own: readonly string[]): string[] {
  const takeFrom =
    (pool: string[]) =>
    (v: string): boolean => {
      const at = pool.indexOf(v);
      if (at >= 0) pool.splice(at, 1);
      return at < 0;
    };
  return clean.filter(takeFrom([...now])).filter(takeFrom([...own]));
}

/** The first object that holds the token as a value of its own: the stored record. */
function recordOf(value: unknown, token: string): Doc | null {
  if (!value || typeof value !== "object") return null;
  const own = Object.values(value);
  if (!Array.isArray(value) && own.some((v) => v === token)) return value as Doc;
  for (const v of own) {
    const found = recordOf(v, token);
    if (found) return found;
  }
  return null;
}

const holdsRecord = (value: unknown, rest: readonly [string, unknown][]): boolean => {
  if (!value || typeof value !== "object") return false;
  const own = value as Doc;
  if (rest.every(([k, v]) => JSON.stringify(own[k]) === JSON.stringify(v))) return true;
  return Object.values(own).some((v) => holdsRecord(v, rest));
};

async function open(name: string, recipe: Recipe, env: StoreEnv): Promise<Store> {
  const module = (await import(`../../src/${recipe.file.replace(/\.ts$/, ".js")}`)) as Record<
    string,
    new (...args: unknown[]) => Store
  >;
  return new module[name](...(recipe.args?.(env) ?? [env.cases]));
}

/** What goes wrong for one store; "" when every fault leaves the rest. */
async function check(name: string, recipe: Recipe, optional: Set<string>): Promise<string | null> {
  const base = await mkdtemp(join(tmpdir(), "dfir-saved-"));
  roots.push(base);
  const cases = new CaseStore(join(base, "cases"));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "alice", aiProvider: null });
  const env: StoreEnv = { cases, caseId: "c1", dir: join(base, "own") };
  await mkdir(env.dir);
  const id = recipe.global ? [] : [env.caseId];
  const read = async (): Promise<unknown> => {
    const store = await open(name, recipe, env);
    return recipe.read?.(store, env) ?? store.load(...id);
  };
  const writer = await open(name, recipe, env);
  for (const token of TOKENS) if (recipe.add) await recipe.add(writer, env, token);
  if (!recipe.add) return null; // load/save of a whole value: no records to tell apart
  const clean = leaves(await read());
  // A sound file is never copied aside: a loader that gives back less than it wrote would copy on
  // every write, and this check would then take any copy for the protection.
  const copies = walk(base).filter((p) => p.includes(".corrupt-"));
  const file = walk(base).find(
    (p) =>
      p.endsWith(".json") &&
      !p.endsWith("case.json") &&
      existsSync(p) &&
      readFileSync(p, "utf8").includes(recipe.single ? TOKENS[1] : TOKENS[0]),
  );
  if (!file) return null;
  const text = readFileSync(file, "utf8");
  const token = recipe.single ? TOKENS[1] : TOKENS[0];
  const record = recordOf(JSON.parse(text), token);
  if (!record) return null;
  const wrong = new Set<string>();
  if (copies.length) wrong.add("copies a sound file aside");
  for (const field of Object.keys(record)) {
    // Whether the store reads the record without this field at all: required, or only optional.
    const without = JSON.parse(text) as unknown;
    const bare = recordOf(without, token)!;
    const removed = leaves(bare[field]);
    delete bare[field];
    writeFileSync(file, JSON.stringify(without));
    const seen = await read().then(leaves, () => []);
    if (!lostBeyond(clean, seen, removed).length) optional.add(`${name}.${field}`);
    for (const [kind, value] of Object.entries(KINDS)) {
      const doc = JSON.parse(text) as unknown;
      const target = recordOf(doc, token)!;
      const old = leaves(target[field]);
      target[field] = value;
      writeFileSync(file, JSON.stringify(doc));
      try {
        const now = leaves(await read());
        const beyond = lostBeyond(clean, now, old);
        const other = !recipe.single && !old.includes(TOKENS[1]) && !now.includes(TOKENS[1]);
        if (other) wrong.add(`${OTHER} (${field}=${kind})`);
        if (beyond.length) wrong.add(`${field}=${kind} loses ${beyond.length} other value(s)`);
      } catch (err) {
        wrong.add(`${field}=${kind} makes the load throw ${(err as Error).name}`);
        continue;
      }
      // The next write must not destroy what the load could not read.
      if (recipe.single) continue;
      const damaged = readFileSync(file, "utf8");
      // Kept means: a copy of the damaged bytes, or the record still there with its other values.
      const rest = Object.entries(target).filter(([k]) => k !== field);
      await recipe.add?.(await open(name, recipe, env), env, "tokencharlie").catch(() => {});
      const after = walk(dirname(file)).map((p) => readFileSync(p, "utf8"));
      const kept = after.some((t) => t === damaged || holdsRecord(parsed(t), rest));
      if (!kept) wrong.add(`${UNSAVED} (${field}=${kind})`);
      for (const p of walk(dirname(file))) if (p.includes(".corrupt-")) rmSync(p);
    }
  }
  writeFileSync(file, text);
  return [...wrong].join("; ");
}

describe("a saved file with one field of the wrong kind", () => {
  it("still gives back the other record and the record's other values", async () => {
    const broken: Record<string, string> = {};
    let driven = 0;
    const optional = new Set<string>();
    for (const [name, entry] of Object.entries(STORES)) {
      if ("skip" in entry) continue;
      const what = await check(name, entry, optional);
      if (what === null) continue;
      driven++;
      if (what) broken[name] = what;
    }
    // The two that no list may excuse: another record, or the only copy of one, going for good.
    const grave = Object.entries(broken).filter(([, w]) => w.includes(OTHER) || w.includes(UNSAVED));
    expect(
      grave.map(([n, w]) => `${n}: ${w.split("; ").find((x) => x.includes(OTHER) || x.includes(UNSAVED))}`),
    ).toEqual([]);
    const fields = Object.entries(broken).flatMap(([name, what]) => [
      ...new Set(what.split("; ").map((w) => `${name}.${w.split(/[= ]/)[0]}`)),
    ]);
    const listed = Object.keys(KNOWN.dropsTheRecord);
    expect(fields.filter((f) => !listed.includes(f))).toEqual([]);
    expect(listed.filter((f) => !fields.includes(f))).toEqual([]);
    // The reason has to be true: "required" only for a field the store cannot read a record without.
    expect(listed.filter((f) => KNOWN.dropsTheRecord[f].startsWith("required") === optional.has(f))).toEqual(
      [],
    );
    expect(driven).toBeGreaterThan(10);
  }, 60_000);
});
