// GUARDRAIL: every file or folder under a case's state/ folder is either restored by a state backup or
// listed as never restored with a reason (src/analysis/investigationStateFiles.ts). A file in neither
// list is silently left behind by a restore, so the case comes back half old and half new.
//
// The paths are found in the source: every join()/resolve() whose base is a state folder. A name this
// cannot resolve fails too, so a new way of building a state path cannot hide a file. A second pass
// drives the stores of storeRecipes.ts and checks the files they really create.
import { mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import ts from "typescript";
import { afterAll, describe, expect, it } from "vitest";
import {
  NEVER_RESTORED_STATE_FILES,
  SNAPSHOT_BINARY_STATE_FILES,
  SNAPSHOT_STATE_FILES,
} from "../../src/analysis/investigationStateFiles.js";
import { isCaseSecretPath } from "../../src/analysis/caseSecretPaths.js";
import { BackupManager } from "../../src/storage/backupManager.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { timeBudget } from "../helpers/poll.js";
import { STORES, type Store, type StoreEnv } from "../guardrails/storeRecipes.js";

const SRC = join(import.meta.dirname, "..", "..", "src");
const RESTORED: readonly string[] = [...SNAPSHOT_STATE_FILES, ...SNAPSHOT_BINARY_STATE_FILES];
const NEVER = Object.keys(NEVER_RESTORED_STATE_FILES);

/** Files that build a state path from a name held in a variable, and where that name comes from. */
const DYNAMIC: Readonly<Record<string, string>> = {
  "reports/reportLiteCache.ts": "reads the names in FILTERED_STATE_SIDE_FILES, each owned by a store",
  "storage/backupChangeMark.ts": "marks the names in SNAPSHOT_STATE_FILES",
  "storage/backupManager.ts": "copies the names in the snapshot lists",
  "storage/backupRestoreRollback.ts": "puts back the names a restore wrote",
};

const walk = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)],
  );

const sources = new Map(
  walk(SRC)
    .filter((p) => p.endsWith(".ts"))
    .map((p) => [p, ts.createSourceFile(p, readFileSync(p, "utf8"), ts.ScriptTarget.Latest, true)]),
);

const each = (node: ts.Node, visit: (n: ts.Node) => void): void => {
  visit(node);
  ts.forEachChild(node, (child) => each(child, visit));
};

/** The text of a constant string named `name` as `file` sees it: declared there, or imported. */
function constant(file: string, name: string, depth = 0): string | undefined {
  const source = sources.get(file);
  if (!source || depth > 4) return undefined;
  let found: string | undefined;
  each(source, (n) => {
    if (ts.isVariableDeclaration(n) && n.name.getText() === name && n.initializer) {
      const init = ts.isAsExpression(n.initializer) ? n.initializer.expression : n.initializer;
      if (ts.isStringLiteralLike(init)) found = init.text;
    }
  });
  if (found !== undefined) return found;
  for (const s of source.statements) {
    if (!ts.isImportDeclaration(s) && !ts.isExportDeclaration(s)) continue;
    const from = s.moduleSpecifier && (s.moduleSpecifier as ts.StringLiteral).text;
    if (!from?.startsWith(".")) continue;
    const bindings = ts.isImportDeclaration(s) ? s.importClause?.namedBindings : s.exportClause;
    if (!bindings || !(ts.isNamedImports(bindings) || ts.isNamedExports(bindings))) continue;
    const hit = bindings.elements.find((e) => e.name.text === name);
    if (hit) {
      const target = resolve(dirname(file), from.replace(/\.js$/, ".ts"));
      return constant(target, (hit.propertyName ?? hit.name).getText(), depth + 1);
    }
  }
  return undefined;
}

/** `x.stateDir(id)`, `stateDir`, `deps.stateDir`, or a variable this file filled from one. */
function isStateDir(node: ts.Expression, aliases: ReadonlySet<string>): boolean {
  const target = ts.isCallExpression(node) ? node.expression : node;
  const name = ts.isPropertyAccessExpression(target)
    ? target.name.text
    : ts.isIdentifier(target)
      ? target.text
      : "";
  return /stateDir$/i.test(name) || (ts.isIdentifier(node) && aliases.has(name));
}

interface Found {
  readonly file: string;
  readonly name: string | undefined;
  readonly at: string;
}

function statePaths(): Found[] {
  const found: Found[] = [];
  for (const [path, source] of sources) {
    const file = relative(SRC, path).split(sep).join("/");
    const aliases = new Set<string>();
    each(source, (n) => {
      if (!ts.isVariableDeclaration(n) || !n.initializer || !ts.isCallExpression(n.initializer)) return;
      if (isStateDir(n.initializer, aliases)) aliases.add(n.name.getText());
    });
    each(source, (n) => {
      if (!ts.isCallExpression(n) || !/^(path\.)?(join|resolve)$/.test(n.expression.getText())) return;
      const at = n.arguments.findIndex(
        (a) => isStateDir(a, aliases) || (ts.isStringLiteralLike(a) && a.text === "state"),
      );
      const next = n.arguments[at + 1];
      if (at < 0 || !next) return;
      const name = ts.isStringLiteralLike(next)
        ? next.text
        : ts.isIdentifier(next)
          ? constant(path, next.text)
          : undefined;
      const line = source.getLineAndCharacterOfPosition(n.getStart()).line + 1;
      found.push({ file, name, at: `${file}:${line} ${next.getText()}` });
    });
  }
  return found;
}

/** A database's side files belong to the database. */
const owner = (name: string): string => name.replace(/-(wal|shm|journal)$/, "");
const unclassified = (names: readonly string[]): string[] =>
  [...new Set(names.map(owner))].filter((n) => !RESTORED.includes(n) && !NEVER.includes(n)).sort();

const ADD_A_LINE =
  "add each to SNAPSHOT_STATE_FILES or to NEVER_RESTORED_STATE_FILES (with the reason) in " +
  "src/analysis/investigationStateFiles.ts";

const roots: string[] = [];
afterAll(() => {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

async function newCase(): Promise<{ base: string; cases: CaseStore }> {
  const base = await mkdtemp(join(tmpdir(), "dfir-state-classes-"));
  roots.push(base);
  const cases = new CaseStore(join(base, "cases"));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "alice", aiProvider: null });
  return { base, cases };
}

describe("every state file of a case", () => {
  const found = statePaths();

  it("is found: the walk reads the stores", () => {
    expect(new Set(found.map((f) => f.name)).size).toBeGreaterThan(90);
  });

  it("has a name the walk can resolve", () => {
    const hidden = found.filter((f) => f.name === undefined && !DYNAMIC[f.file]).map((f) => f.at);
    expect(hidden, "name the file with a string constant, or add the source file to DYNAMIC").toEqual([]);
    const stale = Object.keys(DYNAMIC).filter((f) => !found.some((x) => x.file === f && !x.name));
    expect(stale, "no dynamic state path left here: delete the DYNAMIC line").toEqual([]);
  });

  it("is restored, or never restored with a reason", () => {
    const names = found.flatMap((f) => (f.name === undefined ? [] : [f.name]));
    expect(unclassified(names), ADD_A_LINE).toEqual([]);
  });

  it("lists nothing twice, nothing unknown, and gives every reason", () => {
    const both = NEVER.filter((n) => RESTORED.includes(n));
    expect(both).toEqual([]);
    expect(new Set(RESTORED).size).toBe(RESTORED.length);
    const names = new Set(found.map((f) => f.name));
    // tags.json is reached through the database, super-timeline.json is read by name: all are joins.
    expect(
      [...RESTORED, ...NEVER].filter((n) => !names.has(n)),
      "no code uses these any more",
    ).toEqual([]);
    for (const [name, why] of Object.entries(NEVER_RESTORED_STATE_FILES))
      expect(why.length, name).toBeGreaterThan(10);
  });

  it("never restores a secret", () => {
    expect(RESTORED.filter((n) => isCaseSecretPath(`state/${n}`))).toEqual([]);
  });

  it("restores single files only, and parses only JSON into a bundle", () => {
    expect(SNAPSHOT_STATE_FILES.filter((n) => !/\.json$/.test(n))).toEqual([]);
  });

  it(
    "covers the files the stores really create",
    { timeout: timeBudget(60_000) },
    async () => {
      const created: string[] = [];
      let driven = 0;
      for (const [name, recipe] of Object.entries(STORES)) {
        if ("skip" in recipe || recipe.global) continue;
        const { base, cases } = await newCase();
        mkdirSync(join(base, "own"));
        const env: StoreEnv = { cases, caseId: "c1", dir: join(base, "own") };
        const module = (await import(`../../src/${recipe.file.replace(/\.ts$/, ".js")}`)) as Record<
          string,
          new (...args: unknown[]) => Store
        >;
        const store = new module[name](...(recipe.args?.(env) ?? [cases]));
        try {
          if (recipe.add) await recipe.add(store, env, "tokenalpha");
          else await store.save("c1", recipe.sample ?? (await store.load("c1")));
          driven++;
        } catch {
          continue; // storeClassLaws.test.ts owns a store that cannot be driven
        }
        created.push(...readdirSync(cases.stateDir("c1")));
      }
      expect(driven).toBeGreaterThan(40);
      expect(unclassified(created), ADD_A_LINE).toEqual([]);
    },
  );
});

describe("a restore and the restored list", () => {
  it("brings back an analyst file, and leaves one the backup predates alone", async () => {
    const { cases } = await newCase();
    const backups = new BackupManager(cases, { retain: 5, preSynthRetain: 1, intervalMs: 0, maxBytes: 0 });
    const state = cases.stateDir("c1");
    mkdirSync(state, { recursive: true });
    const put = (name: string, value: string) => writeFile(join(state, name), JSON.stringify({ value }));
    const get = async (name: string) =>
      (JSON.parse(await readFile(join(state, name), "utf8")) as { value: string }).value;

    await put("finding-outcome.json", "at backup");
    // An older server did not list finding-workflow.json: its bundle lacks it, as this one does.
    const { filename } = await backups.createBackup("c1", "interval");
    await put("finding-outcome.json", "later");
    await put("finding-workflow.json", "not in the backup");
    await put("containment.json", "done in the real world");

    const { restored } = await backups.restoreBackup("c1", filename);
    expect(restored).toContain("finding-outcome.json");
    expect(await get("finding-outcome.json")).toBe("at backup");
    expect(await get("finding-workflow.json")).toBe("not in the backup");
    expect(await get("containment.json")).toBe("done in the real world");
  });
});
