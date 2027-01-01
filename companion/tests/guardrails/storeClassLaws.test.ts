// GUARDRAIL: every class under src/ that writes a file keeps what it is given.
//
// The classes are found by walking the source, so a new one fails here until storeRecipes.ts says how
// to drive it (or why not). Four laws:
//   parallel     additions made at the same moment are all kept
//   round-trip   what is saved loads back, including keys such as __proto__ and constructor
//   damaged      a file that cannot be parsed is never replaced without a trace, and never reaches the
//                caller as a raw parser message
//   half-write   a write or rename that fails leaves the old file whole and no temp file behind
// storeLaws.known.json lists what fails today. It only shrinks: an entry that now passes fails.
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative, sep } from "node:path";
import ts from "typescript";
import { afterAll, describe, expect, it, vi } from "vitest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { timeBudget } from "../helpers/poll.js";
import { STORES, type Recipe, type Store, type StoreEnv } from "./storeRecipes.js";

const fault = vi.hoisted(() => ({ mode: "", hits: 0 }));

// A disk that fails halfway. EIO, because EPERM/EBUSY/EACCES are retried as Windows locks.
vi.mock("node:fs/promises", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs/promises")>();
  const fail = (): never => {
    fault.hits++;
    throw Object.assign(new Error("EIO: injected"), { code: "EIO" });
  };
  const half =
    (write: typeof real.writeFile) =>
    async (...args: Parameters<typeof real.writeFile>): Promise<void> => {
      if (fault.mode !== "write") return write(...args);
      const [path, data, options] = args;
      await write(path, String(data).slice(0, Math.floor(String(data).length / 2)), options);
      fail();
    };
  const mocked = {
    ...real,
    writeFile: half(real.writeFile),
    appendFile: half(real.appendFile as typeof real.writeFile),
    rename: async (from: string, to: string) => (fault.mode === "rename" ? fail() : real.rename(from, to)),
  };
  return { ...mocked, default: mocked };
});

const SRC = join(import.meta.dirname, "..", "..", "src");
const KNOWN = JSON.parse(readFileSync(join(import.meta.dirname, "storeLaws.known.json"), "utf8")) as Record<
  string,
  { broken: string; why: string }
>;
// Plain tokens for the parallel law: an odd key that gets dropped must not hide a lost update.
const TOKENS = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"].map((n) => `token${n}`);
const ODD_KEYS = ["__proto__", "constructor", "toString"];
const DAMAGE = '{"dfir-damaged": ';

const walk = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)],
  );

/** Exported classes, other than errors, in source files that write. */
function writingClasses(): { name: string; file: string }[] {
  return walk(SRC)
    .filter((path) => path.endsWith(".ts"))
    .flatMap((path) => {
      const text = readFileSync(path, "utf8");
      if (!/atomicWrite|writeFile|appendFile|publishNewFile|DatabaseSync/.test(text)) return [];
      const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
      return source.statements.filter(ts.isClassDeclaration).flatMap((node) => {
        const exported = ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
        const error = node.heritageClauses?.some((h) => /Error\b/.test(h.getText()));
        const file = relative(SRC, path).split(sep).join("/");
        return exported && !error && node.name ? [{ name: node.name.text, file }] : [];
      });
    });
}

const roots: string[] = [];
afterAll(() => {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

interface Subject {
  readonly env: StoreEnv;
  readonly base: string;
  readonly store: Store;
  add(token: string): Promise<unknown>;
  read(): Promise<unknown>;
}

/** The read-modify-write a load/save store is used for; `sample` stands in for an empty load. */
async function loadThenSave(store: Store, recipe: Recipe, id: string[]): Promise<unknown> {
  const loaded = await store.load(...id);
  return store.save(...id, recipe.sample ?? loaded);
}

async function subject(name: string, recipe: Recipe): Promise<Subject> {
  const base = await mkdtemp(join(tmpdir(), "dfir-laws-"));
  roots.push(base);
  const cases = new CaseStore(join(base, "cases"));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "alice", aiProvider: null });
  const dir = join(base, "own");
  mkdirSync(dir);
  const env: StoreEnv = { cases, caseId: "c1", dir };
  const module = (await import(`../../src/${recipe.file.replace(/\.ts$/, ".js")}`)) as Record<
    string,
    new (...args: unknown[]) => Store
  >;
  const store = new module[name](...(recipe.args?.(env) ?? [cases]));
  const id = recipe.global ? [] : [env.caseId];
  return {
    env,
    base,
    store,
    add: (token) => recipe.add?.(store, env, token) ?? loadThenSave(store, recipe, id),
    read: () => recipe.read?.(store, env) ?? store.load(...id),
  };
}

const snapshot = (base: string): Map<string, string> =>
  new Map(walk(base).map((path) => [path, readFileSync(path, "utf8")]));

const said = (err: unknown): string => (err instanceof Error ? `${err.name}: ${err.message}` : String(err));

/** Some stores lower-case their keys (toString → tostring), which loses nothing. */
const holds = (stored: string, token: string): boolean => stored.toLowerCase().includes(token.toLowerCase());

/** Every message below is a broken law; an empty answer means it holds. */
type Law = (name: string, recipe: Recipe) => Promise<string>;

const parallel: Law = async (name, recipe) => {
  const s = await subject(name, recipe);
  const answers = await Promise.allSettled(TOKENS.map((t) => s.add(t)));
  const refused = answers.flatMap((a, i) =>
    a.status === "rejected" ? [`${TOKENS[i]} (${said(a.reason)})`] : [],
  );
  if (refused.length) return `refused ${refused.join(", ")}`;
  const stored = JSON.stringify(await s.read());
  const lost = TOKENS.filter((t) => !holds(stored, t));
  return lost.length ? `lost ${lost.join(", ")}` : "";
};

const roundTrip: Law = async (name, recipe) => {
  const s = await subject(name, recipe);
  if (!recipe.add) {
    await s.store.save(s.env.caseId, recipe.sample);
    const back = await s.read();
    expect(back).toMatchObject(recipe.sample as object);
    return "";
  }
  const lost: string[] = [];
  for (const token of ODD_KEYS) {
    await s.add(token);
    if (!holds(JSON.stringify(await s.read()), token)) lost.push(token);
  }
  return lost.length ? `lost ${lost.join(", ")}` : "";
};

/** The files one addition creates or changes, outside case.json. */
async function written(s: Subject, token: string): Promise<string[]> {
  const before = snapshot(s.base);
  await s.add(token);
  return [...snapshot(s.base)]
    .filter(([path, text]) => before.get(path) !== text && !path.endsWith("case.json"))
    .map(([path]) => path);
}

const damaged: Law = async (name, recipe) => {
  const s = await subject(name, recipe);
  const files = await written(s, "tokenalpha");
  if (!files.length) return "the recipe wrote no file";
  for (const file of files) writeFileSync(file, DAMAGE);
  // A fresh instance: a cache would hide the damage.
  const module = (await import(`../../src/${recipe.file.replace(/\.ts$/, ".js")}`)) as Record<
    string,
    new (...args: unknown[]) => Store
  >;
  const again = new module[name](...(recipe.args?.(s.env) ?? [s.env.cases]));
  const id = recipe.global ? [] : [s.env.caseId];
  const attempt = async (run: () => Promise<unknown>): Promise<string> =>
    run().then(
      () => "",
      (err: unknown) => said(err),
    );
  const errors = [
    await attempt(() => recipe.read?.(again, s.env) ?? again.load(...id)),
    await attempt(() => recipe.add?.(again, s.env, "tokenbravo") ?? loadThenSave(again, recipe, id)),
  ];
  const raw = errors.find((e) => e.startsWith("SyntaxError")); // a typed error may quote the parser
  const kept = [...snapshot(s.base).values()].some((text) => text.includes("dfir-damaged"));
  if (!kept) return "the damaged file was replaced and no copy was kept";
  return raw ? `raw parser message: ${raw.slice(0, 80)}` : "";
};

const halfWrite: Law = async (name, recipe) => {
  const broken: string[] = [];
  for (const mode of recipe.appends ? ["write"] : ["write", "rename"]) {
    const s = await subject(name, recipe);
    await s.add("tokenalpha");
    const before = snapshot(s.base);
    fault.mode = mode;
    fault.hits = 0;
    let failed = false;
    try {
      await s.add("tokenbravo").catch(() => {
        failed = true;
      });
    } finally {
      fault.mode = "";
    }
    // A synchronous writer, or a second save with nothing new, never gets to the injected fault.
    if (!fault.hits) {
      broken.push(`${mode}: not reached`);
      continue;
    }
    if (!failed) broken.push(`${mode}: the failure was not reported`);
    const after = snapshot(s.base);
    // A log may keep half a line; what was there before must still be there, and still be read.
    const torn = [...before].filter(([path, text]) =>
      path.endsWith(".jsonl") ? !after.get(path)?.startsWith(text) : after.get(path) !== text,
    );
    if (torn.length) broken.push(`${mode}: the old file changed`);
    if ([...after.keys()].some((path) => path.endsWith(".tmp"))) broken.push(`${mode}: temp file left`);
    if (recipe.add && !recipe.single) {
      await s.add("tokencharlie");
      const stored = JSON.stringify(await s.read());
      const gone = ["tokenalpha", "tokencharlie"].filter((t) => !stored.includes(t));
      if (gone.length) broken.push(`${mode}: after the disk works again, ${gone.join(", ")} is lost`);
    }
  }
  return broken.join("; ");
};

const LAWS: Record<string, Law> = { parallel, "round-trip": roundTrip, damaged, "half-write": halfWrite };

const recipes = Object.entries(STORES).flatMap(([name, entry]) =>
  "skip" in entry ? [] : [[name, entry] as const],
);

describe("every class that writes a file", () => {
  const found = writingClasses();

  it("is in storeRecipes.ts", () => {
    const missing = found.filter((c) => STORES[c.name]?.file !== c.file).map((c) => `${c.name} (${c.file})`);
    expect(missing, "add a recipe, or skip() with the reason").toEqual([]);
    const gone = Object.keys(STORES).filter((name) => !found.some((c) => c.name === name));
    expect(gone, "no such class any more").toEqual([]);
  });

  it("has enough of them driven for the laws to mean something", () => {
    expect(recipes.length).toBeGreaterThanOrEqual(55);
  });

  describe.each(recipes)("%s", (name, recipe) => {
    const applies = Object.keys(LAWS).filter(
      (law) =>
        law === "damaged" ||
        law === "half-write" ||
        (recipe.add
          ? !recipe.single
          : law === "round-trip" && recipe.sample !== undefined && !recipe.partialSample),
    );
    it.each(applies)("%s", { timeout: timeBudget(20_000) }, async (law) => {
      const broken = await LAWS[law](name, recipe).catch((err: unknown) => `threw ${said(err)}`);
      const key = `${name}:${law}`;
      // A known failure is pinned to what it does today: a different break is a new one.
      const known = Object.hasOwn(KNOWN, key) ? KNOWN[key] : undefined;
      if (!known) expect(broken).toBe("");
      else expect(broken.slice(0, known.broken.length), `${key}: fixed or changed`).toBe(known.broken);
    });
  });
});
