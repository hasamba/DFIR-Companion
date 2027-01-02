// Shared by storeClassLaws.test.ts and storeFaultLaws.test.ts: which classes write a file (found in
// the source), and one instance of a store over a fresh case, driven by its storeRecipes.ts entry.
import { mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative, sep } from "node:path";
import ts from "typescript";
import { CaseStore } from "../../src/storage/caseStore.js";
import type { Recipe, Store, StoreEnv } from "./storeRecipes.js";

const SRC = join(import.meta.dirname, "..", "..", "src");

export const walk = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)],
  );

/** Exported classes, other than errors, in source files that write. */
export function writingClasses(): { name: string; file: string }[] {
  return walk(SRC)
    .filter((path) => path.endsWith(".ts"))
    .flatMap((path) => {
      const text = readFileSync(path, "utf8");
      if (!/atomicWrite|replaceStateFile|writeFile|appendFile|publishNewFile|DatabaseSync/.test(text))
        return [];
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
export function removeStoreRoots(): void {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}

export interface Subject {
  readonly env: StoreEnv;
  readonly base: string;
  readonly store: Store;
  add(token: string): Promise<unknown>;
  read(): Promise<unknown>;
}

/** A new instance over the same folder: nothing cached. */
export async function freshStore(name: string, recipe: Recipe, env: StoreEnv): Promise<Store> {
  const module = (await import(`../../src/${recipe.file.replace(/\.ts$/, ".js")}`)) as Record<
    string,
    new (...args: unknown[]) => Store
  >;
  return new module[name](...(recipe.args?.(env) ?? [env.cases]));
}

/** The read-modify-write a load/save store is used for; `sample` stands in for an empty load. */
export async function loadThenSave(store: Store, recipe: Recipe, id: string[]): Promise<unknown> {
  const loaded = await store.load(...id);
  return store.save(...id, recipe.sample ?? loaded);
}

export async function subject(name: string, recipe: Recipe): Promise<Subject> {
  const base = await mkdtemp(join(tmpdir(), "dfir-laws-"));
  roots.push(base);
  const cases = new CaseStore(join(base, "cases"));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "alice", aiProvider: null });
  const dir = join(base, "own");
  mkdirSync(dir);
  const env: StoreEnv = { cases, caseId: "c1", dir };
  const store = await freshStore(name, recipe, env);
  const id = recipe.global ? [] : [env.caseId];
  return {
    env,
    base,
    store,
    add: (token) => recipe.add?.(store, env, token) ?? loadThenSave(store, recipe, id),
    read: () => recipe.read?.(store, env) ?? store.load(...id),
  };
}

export const snapshot = (base: string): Map<string, string> =>
  new Map(walk(base).map((path) => [path, readFileSync(path, "utf8")]));
