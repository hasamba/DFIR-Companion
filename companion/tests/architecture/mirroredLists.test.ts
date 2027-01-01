// GUARDRAIL: one list, one content.
//
// A constant list copied to a second file drifts: the whitelist rules and the manual entry both lacked
// the "sid" IOC type the exclude rules had, so a rule for SIDs silently became a rule for every type.
// Every upper-case literal list of three or more texts is read from the server, dashboard and extension
// source. Two that share a name and at least two thirds of their members must hold the same ones.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const ROOT = join(import.meta.dirname, "..", "..", "..");
const TREES = ["companion/src", "public/js", "extension/src"];

const sources = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === "vendor" ? [] : sources(path);
    return /\.(ts|js)$/.test(entry.name) && !/\.(d\.ts|min\.js)$/.test(entry.name) ? [path] : [];
  });

/** The texts of a literal list, also inside `new Set(...)`, `Object.freeze(...)` and `as const`. */
function members(node: ts.Expression): string[] | undefined {
  if (ts.isAsExpression(node) || ts.isSatisfiesExpression(node)) return members(node.expression);
  if (ts.isNewExpression(node) || ts.isCallExpression(node)) {
    const [first] = node.arguments ?? [];
    return first && /^(Set|Object\.freeze)$/.test(node.expression.getText()) ? members(first) : undefined;
  }
  if (!ts.isArrayLiteralExpression(node) || !node.elements.every(ts.isStringLiteral)) return undefined;
  return node.elements.map((e) => (e as ts.StringLiteral).text).sort();
}

interface List {
  name: string;
  file: string;
  items: string[];
}

function lists(): List[] {
  const found: List[] = [];
  for (const path of TREES.flatMap((tree) => sources(join(ROOT, tree)))) {
    const file = relative(ROOT, path).replaceAll("\\", "/");
    const visit = (node: ts.Node): void => {
      if (
        ts.isVariableDeclaration(node) &&
        node.initializer &&
        /^[A-Z][A-Z0-9_]+$/.test(node.name.getText())
      ) {
        const items = members(node.initializer);
        if (items && items.length >= 3) found.push({ name: node.name.getText(), file, items });
      }
      node.forEachChild(visit);
    };
    visit(ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true));
  }
  return found;
}

/** Lists of one name that differ on purpose. An entry whose lists agree again fails. */
const INTENDED: Readonly<Record<string, string>> = {
  SEVERITIES: "the hunt baseline grades only above Info",
  CONFIDENCES: "Athar rules have a fourth level, certain; clock skew does not",
  RELOADABLE_ENV_PREFIXES: "IRIS and Telegram are reloaded by their own controls, not by a Settings save",
  HOST_KEYS: "the Watson result reader has no nested System.Computer; not confirmed as intended",
};

const share = (a: string[], b: string[]) =>
  a.filter((x) => b.includes(x)).length / new Set([...a, ...b]).size;

describe("a list declared twice holds the same members", () => {
  const all = lists();

  it("finds the lists", () => {
    expect(all.length).toBeGreaterThan(200);
  });

  it("agrees between every copy, or says why not", () => {
    const drifted = new Map<string, string[]>();
    for (const [i, a] of all.entries())
      for (const b of all.slice(i + 1))
        if (a.name === b.name && a.items.join() !== b.items.join() && share(a.items, b.items) >= 2 / 3)
          drifted.set(a.name, [...new Set([...(drifted.get(a.name) ?? []), a.file, b.file])]);
    const unexplained = [...drifted].filter(([name]) => !Object.hasOwn(INTENDED, name));
    expect(unexplained).toEqual([]);
    expect(Object.keys(INTENDED).filter((name) => !drifted.has(name))).toEqual([]);
  });
});
