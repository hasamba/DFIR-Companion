// GUARDRAIL: when one door to a store cleans what it writes, every door does.
//
// A value saved through a second route without the first route's sanitizer reaches the file
// unbounded or malformed. Every call in src/routes that writes into a store is found. Where any
// call for one store method passes a value that came out of a sanitize*, parse*, normalize* or validate*
// function (or a schema's parse), all of them must. oneCleanerKnown.json lists the calls that do
// not today. It only shrinks.
import { readFileSync, readdirSync } from "node:fs";
import { join, relative, sep } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const ROUTES = join(import.meta.dirname, "..", "..", "src", "routes");
const KNOWN = JSON.parse(readFileSync(join(import.meta.dirname, "oneCleanerKnown.json"), "utf8")) as {
  uncleaned: string[];
};
const WRITE = /([A-Za-z]+Store)\??\.(add|addMany|save|upsert|update|create|set)$/;
const CLEANER = /(^|\.)(sanitize|parse|normalize|validate)[A-Z]?\w*$|\.safeParse$/;

const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    return e.isDirectory() ? files(path) : path.endsWith(".ts") ? [path] : [];
  });

interface Site {
  readonly method: string;
  readonly at: string;
  readonly cleaned: boolean;
}

/** Whether the expression, or the local it names, came out of a cleaner. */
function fromCleaner(node: ts.Expression, scope: ts.Node, depth = 0): boolean {
  if (depth > 4) return false;
  if (ts.isCallExpression(node)) return CLEANER.test(node.expression.getText());
  if (ts.isAwaitExpression(node) || ts.isNonNullExpression(node) || ts.isAsExpression(node))
    return fromCleaner(node.expression, scope, depth + 1);
  if (ts.isPropertyAccessExpression(node)) return fromCleaner(node.expression, scope, depth + 1);
  if (ts.isArrayLiteralExpression(node)) return node.elements.some((e) => fromCleaner(e, scope, depth + 1));
  if (!ts.isIdentifier(node)) return false;
  let found = false;
  const look = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && n.name.getText() === node.text && n.initializer)
      found ||= fromCleaner(n.initializer, scope, depth + 1);
    ts.forEachChild(n, look);
  };
  look(scope);
  return found;
}

function sites(path: string): Site[] {
  const source = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true);
  const file = relative(ROUTES, path).split(sep).join("/");
  const out: Site[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const match = WRITE.exec(node.expression.getText().replace(/\s+/g, ""));
      if (match && node.arguments.length) {
        let scope: ts.Node = node;
        while (scope.parent && !ts.isFunctionLike(scope)) scope = scope.parent;
        const route = (scope.parent as ts.CallExpression | undefined)?.arguments?.[0];
        const where = route && ts.isStringLiteral(route) ? route.text : "helper";
        out.push({
          method: `${match[1]}.${match[2]}`,
          at: `${file} ${where} ${match[1]}.${match[2]}`,
          cleaned: node.arguments.some((a) => fromCleaner(a, scope)),
        });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return out;
}

describe("every write into a store", () => {
  const all = files(ROUTES).flatMap(sites);

  it("cleans what it writes when another door does", () => {
    const cleaned = new Set(all.filter((s) => s.cleaned).map((s) => s.method));
    const bare = [...new Set(all.filter((s) => !s.cleaned && cleaned.has(s.method)).map((s) => s.at))].sort();
    expect(bare.filter((b) => !KNOWN.uncleaned.includes(b))).toEqual([]);
    expect(KNOWN.uncleaned.filter((b) => !bare.includes(b))).toEqual([]);
    expect(cleaned.size).toBeGreaterThan(3);
  });
});
