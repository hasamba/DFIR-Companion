// GUARDRAIL: a store under a fault loses nothing and says so. It extends storeClassLaws.test.ts (the
// same classes, found in the source, driven by storeRecipes.ts) with what that file does not inject:
//   read-fails    a file that cannot be read (EIO, EACCES) is never taken as empty and saved over
//   wrong-shape   valid JSON of the wrong shape is never replaced without a copy
//   told          every copy of a damaged file is announced (onDamagedCopy), so the analyst hears it
//   second-write  a change that commits two files is, after a failed second write, old or new
// The laws watch the disk, so a store that hand-rolls its own read or write is judged like one that
// uses the shared helper. storeFaultLaws.known.json lists what fails today. It only shrinks.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { isCaseSecretPath } from "../../src/analysis/caseSecretPaths.js";
import { announceDamagedCopies } from "../../src/composition/damagedCopyNotice.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";
import { onDamagedCopy, replaceStateFile } from "../../src/storage/lenientRows.js";
import { pollFor, timeBudget } from "../helpers/poll.js";
import { STORES, type Recipe } from "./storeRecipes.js";
import {
  freshStore,
  loadThenSave,
  removeStoreRoots,
  snapshot,
  subject,
  type Subject,
} from "./storeSubject.js";

const fault = vi.hoisted(() => ({
  code: "",
  op: "",
  /** read: the files that cannot be read. */
  files: new Set<string>(),
  /** commit: how many commits have happened, and which one fails (0 = none). */
  commits: 0,
  failAt: 0,
  /** read: fail only the first read, as a passing fault does. */
  once: false,
  hits: 0,
}));

// A commit is what makes a change visible: the rename of atomicWrite, or an append.
vi.mock("node:fs/promises", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs/promises")>();
  const fail = (): never => {
    fault.hits++;
    throw Object.assign(new Error(`${fault.code}: injected`), { code: fault.code });
  };
  const reading =
    <A extends unknown[], R>(call: (...args: A) => Promise<R>) =>
    async (...args: A): Promise<R> => {
      const flags = typeof args[1] === "string" ? args[1] : "r";
      const reads = call !== (real.open as unknown) || flags.startsWith("r");
      if (fault.op === "read" && reads && fault.files.has(String(args[0])) && !(fault.once && fault.hits))
        return fail();
      return call(...args);
    };
  const committing =
    <A extends unknown[], R>(call: (...args: A) => Promise<R>) =>
    async (...args: A): Promise<R> => {
      if (fault.op === "commit" && ++fault.commits === fault.failAt) return fail();
      return call(...args);
    };
  const mocked = {
    ...real,
    readFile: reading(real.readFile as (...args: unknown[]) => Promise<unknown>),
    open: reading(real.open as (...args: unknown[]) => Promise<unknown>),
    rename: committing(real.rename),
    appendFile: committing(real.appendFile),
  };
  return { ...mocked, default: mocked };
});

const KNOWN = JSON.parse(
  readFileSync(join(import.meta.dirname, "storeFaultLaws.known.json"), "utf8"),
) as Record<string, { broken: string; why: string }>;
const DAMAGE = '{"dfir-damaged": ';

const told: string[] = [];
onDamagedCopy("store-fault-laws", (_path, copy) => told.push(copy));
afterAll(removeStoreRoots);

const id = (s: Subject, recipe: Recipe): string[] => (recipe.global ? [] : [s.env.caseId]);
const readAll = (s: Subject, recipe: Recipe, store: Subject["store"]): Promise<unknown> =>
  recipe.read?.(store, s.env) ?? store.load(...id(s, recipe));
const addOne = (s: Subject, recipe: Recipe, store: Subject["store"], token: string): Promise<unknown> =>
  recipe.add?.(store, s.env, token) ?? loadThenSave(store, recipe, id(s, recipe));

const outcome = (run: () => Promise<unknown>): Promise<boolean> =>
  run().then(
    () => true,
    () => false,
  );

/** The data files one addition creates or changes (not case.json, not a copy or a temp). */
function changed(before: Map<string, string>, after: Map<string, string>): string[] {
  return [...after]
    .filter(([path, text]) => before.get(path) !== text && !/case\.json$|\.corrupt-|\.tmp/.test(path))
    .map(([path]) => path);
}

type Law = (name: string, recipe: Recipe) => Promise<string>;

const readFails =
  (code: string): Law =>
  async (name, recipe) => {
    const s = await subject(name, recipe);
    const before = snapshot(s.base);
    await s.add("tokenalpha");
    const files = changed(before, snapshot(s.base));
    if (!files.length) return "the recipe wrote no file";
    const kept = snapshot(s.base);
    const again = await freshStore(name, recipe, s.env);
    Object.assign(fault, { op: "read", code, files: new Set(files), hits: 0 });
    let saved: boolean;
    try {
      saved = await outcome(() => addOne(s, recipe, again, "tokenbravo"));
    } finally {
      fault.op = "";
    }
    const now = snapshot(s.base);
    const untouched = files.every((f) => now.get(f) === kept.get(f));
    // Every old file is as it was: nothing was lost, whether or not the store tried to read it.
    if (untouched) return "";
    // It rewrote a file and never met the fault (it reads some other way): nothing was proved.
    if (!fault.hits && !recipe.appends && !recipe.single) return "not reached";
    if (!saved) return "the add failed, but the file changed";
    if (recipe.single) return "";
    const stored = JSON.stringify(await readAll(s, recipe, await freshStore(name, recipe, s.env)));
    return stored.toLowerCase().includes("tokenalpha") ? "" : "saved over a file it could not read";
  };

/**
 * One read fails and the next works. A store that answers that read with "empty" then saves over a
 * good file, and nothing later stops it: the change must be refused.
 */
const readFailsOnce: Law = async (name, recipe) => {
  const s = await subject(name, recipe);
  const before = snapshot(s.base);
  await s.add("tokenalpha");
  const files = changed(before, snapshot(s.base));
  if (!files.length) return "the recipe wrote no file";
  const again = await freshStore(name, recipe, s.env);
  Object.assign(fault, { op: "read", code: "EIO", files: new Set(files), hits: 0, once: true });
  let saved: boolean;
  try {
    saved = await outcome(() => addOne(s, recipe, again, "tokenbravo"));
  } finally {
    Object.assign(fault, { op: "", once: false });
  }
  return saved && fault.hits ? "a failed read was swallowed and the change was saved" : "";
};

/** A store's own file is never "damaged": no copy and no notice when nothing is wrong. */
const healthy: Law = async (name, recipe) => {
  // A partial sample is not a record the store itself would write.
  if (recipe.partialSample) return "";
  const s = await subject(name, recipe);
  told.length = 0;
  await s.add("tokenalpha");
  for (const token of ["tokenbravo", "tokencharlie"])
    await addOne(s, recipe, await freshStore(name, recipe, s.env), token);
  const copies = [...snapshot(s.base).keys()].filter((p) => p.includes(".corrupt-"));
  return copies.length || told.length
    ? `a healthy file was copied aside: ${basename(copies[0] ?? told[0])}`
    : "";
};

/** Valid JSON that no record of this file has: a bare string, and the other kind of container. */
const wrongShapes = (text: string): string[] => [
  '"dfir-damaged"',
  text.trimStart().startsWith("[") ? '{"dfir-damaged":1}' : '["dfir-damaged"]',
];

/** Damage every file the store wrote, use it again, and judge what is left. */
async function damage(name: string, recipe: Recipe, shape: (text: string) => string): Promise<string> {
  const s = await subject(name, recipe);
  const before = snapshot(s.base);
  await s.add("tokenalpha");
  const files = changed(before, snapshot(s.base)).filter((f) => !f.endsWith(".jsonl"));
  if (!files.length) return recipe.appends ? "" : "the recipe wrote no file";
  for (const f of files) writeFileSync(f, shape(readFileSync(f, "utf8")));
  const damaged = snapshot(s.base);
  told.length = 0;
  const again = await freshStore(name, recipe, s.env);
  await outcome(() => readAll(s, recipe, again));
  await outcome(() => addOne(s, recipe, again, "tokenbravo"));
  const after = snapshot(s.base);
  for (const file of files) {
    const old = damaged.get(file)!;
    if (after.get(file) === old) continue;
    const copy = [...after].find(([p, text]) => p.startsWith(`${file}.corrupt-`) && text === old);
    if (!copy) return `${basename(file)} was replaced and no copy was kept`;
    if (!told.some((t) => existsSync(t) && t.startsWith(`${file}.corrupt-`)))
      return `${basename(file)} was copied and nobody was told`;
  }
  return "";
}

const told_: Law = (name, recipe) => damage(name, recipe, () => DAMAGE);

const wrongShape: Law = async (name, recipe) => {
  for (const pick of [0, 1]) {
    const broken = await damage(name, recipe, (text) => wrongShapes(text)[pick]);
    if (broken) return `${pick ? "other container" : "bare string"}: ${broken}`;
  }
  return "";
};

/** How many commits one addition makes, so a store with two gets its second one failed. */
const twoFile = new Set<string>();

const secondWrite: Law = async (name, recipe) => {
  for (let failAt = 1; failAt <= 6; failAt++) {
    const s = await subject(name, recipe);
    await s.add("tokenalpha");
    const old = JSON.stringify(await s.read());
    const again = await freshStore(name, recipe, s.env);
    Object.assign(fault, { op: "commit", code: "ENOSPC", commits: 0, failAt, hits: 0 });
    let saved: boolean;
    try {
      saved = await outcome(() => addOne(s, recipe, again, "tokenbravo"));
    } finally {
      fault.op = "";
    }
    if (!fault.hits) return "";
    if (failAt > 1) twoFile.add(name);
    if (saved) return `write ${failAt}: the failure was not reported`;
    const now = JSON.stringify(await readAll(s, recipe, await freshStore(name, recipe, s.env)));
    if (now !== old && !now.includes("tokenbravo")) return `write ${failAt}: neither old nor new`;
  }
  return "";
};

const LAWS: Record<string, Law> = {
  "read-fails EIO": readFails("EIO"),
  "read-fails EACCES": readFails("EACCES"),
  "read-fails once": readFailsOnce,
  healthy,
  "damaged, told": told_,
  "wrong-shape": wrongShape,
  "second-write": secondWrite,
};

const recipes = Object.entries(STORES).flatMap(([name, entry]) =>
  "skip" in entry ? [] : [[name, entry] as const],
);

describe.each(recipes)("%s under faults", (name, recipe) => {
  it.each(Object.keys(LAWS))("%s", { timeout: timeBudget(20_000) }, async (law) => {
    const broken = await LAWS[law](name, recipe).catch((err: unknown) => `threw ${String(err)}`);
    const key = `${name}:${law}`;
    const known = Object.hasOwn(KNOWN, key) ? KNOWN[key] : undefined;
    if (!known) expect(broken).toBe("");
    else expect(broken.slice(0, known.broken.length), `${key}: fixed or changed`).toBe(known.broken);
  });
});

describe("the second-write law", () => {
  it("reaches at least one store that commits two files", () => {
    expect([...twoFile]).toContain("WatsonChatStore");
  });
});

describe("a damaged copy in a case", () => {
  it("is written to the case's activity log, so the analyst sees it", async () => {
    const scope: Recipe = { file: "analysis/scope.ts" };
    const s = await subject("ScopeStore", scope);
    const activity = new ActivityLogStore(s.env.cases);
    announceDamagedCopies(s.env.cases.casesRoot, activity);
    await s.add("tokenalpha");
    const file = join(s.env.cases.stateDir("c1"), "scope.json");
    writeFileSync(file, DAMAGE);
    await addOne(s, scope, await freshStore("ScopeStore", scope, s.env), "x").catch(() => undefined);
    await replaceStateFile(file, "{}", () => true);
    const entry = await pollFor("the activity entry", async () =>
      (await activity.load("c1")).find((e) => e.action === "state-file-damaged"),
    );
    expect(entry.detail).toContain("state/scope.json");
    expect(entry.detail).not.toContain(s.env.cases.casesRoot);
  });

  it("beside the cases folder is still logged", async () => {
    const s = await subject("ScopeStore", { file: "analysis/scope.ts" });
    const lines: string[] = [];
    const log = vi.spyOn(getServerLogger(), "info").mockImplementation((m: string) => void lines.push(m));
    announceDamagedCopies(s.env.cases.casesRoot, new ActivityLogStore(s.env.cases));
    const file = join(s.base, "global.json");
    writeFileSync(file, DAMAGE);
    await replaceStateFile(file, "{}", () => true);
    log.mockRestore();
    expect(lines.join("\n")).toContain("global.json");
  });

  it("of a secret file is kept out of case archives like the file itself", () => {
    expect(isCaseSecretPath("state/push-token.json.corrupt-2026-05-14T12-00-00-000Z")).toBe(true);
    expect(isCaseSecretPath("state/scope.json.corrupt-2026-05-14T12-00-00-000Z")).toBe(false);
  });
});
