// GUARDRAIL: every function that escapes text for HTML or XML leaves no character that can end the
// place it was put: text, a double-quoted attribute or a single-quoted one.
//
// The escapers are found in the source (src/ and public/js): any function that rewrites "<" to
// "&lt;". There are many copies, and a template written later may put any of them inside quotes.
// htmlEscapersKnown.json lists the ones that leave a quote today, each used for text only. It only
// shrinks.
import { readFileSync, readdirSync } from "node:fs";
import { join, relative, sep } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const ROOT = join(import.meta.dirname, "..", "..", "..");
const KNOWN = JSON.parse(readFileSync(join(import.meta.dirname, "htmlEscapersKnown.json"), "utf8")) as {
  leaveAQuote: string[];
};

const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) return e.name === "vendor" ? [] : files(path);
    return /\.(ts|js|html)$/.test(e.name) && !/\.min\.js$/.test(e.name) ? [path] : [];
  });

/** The smallest function around each place that writes "&lt;". */
function escapers(path: string): { id: string; body: string }[] {
  const all = readFileSync(path, "utf8");
  if (!all.includes("&lt;")) return [];
  const text = path.endsWith(".html")
    ? [...all.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]).join("\n;\n")
    : all;
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const found = new Map<number, { id: string; body: string }>();
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && /\.replace(All)?$/.test(node.expression.getText())) {
      const [what, by] = node.arguments.map((a) => a.getText());
      // `.replace(/</g, "&lt;")`, or one pattern holding "<" with a table that has "&lt;".
      const table = what?.includes("<") && !by?.startsWith('"') && !by?.startsWith("'");
      if (what && (/&lt;/.test(by ?? "") || table)) {
        let fn: ts.Node = node;
        while (fn.parent && !ts.isFunctionLike(fn)) fn = fn.parent;
        const named = fn as ts.Node & { name?: ts.Node; parent: ts.Node & { name?: ts.Node } };
        const name = named.name?.getText() ?? named.parent?.name?.getText() ?? "anonymous";
        const file = relative(ROOT, path).split(sep).join("/");
        // A table kept outside the function is part of the escaper.
        const body = table ? `${fn.getText()}\n${text}` : fn.getText();
        if (!table || text.includes("&lt;")) found.set(fn.pos, { id: `${file} ${name}`, body });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return [...found.values()];
}

describe("every HTML escaper", () => {
  const all = [join(ROOT, "companion", "src"), join(ROOT, "public")].flatMap(files).flatMap(escapers);

  it("is found", () => expect(all.length).toBeGreaterThan(5));

  it("rewrites both quotes as well as < and &", () => {
    const open = all
      .filter(({ body }) => {
        const amp = body.includes("&amp;");
        const double = /&quot;|&#34;|&#x22;/.test(body);
        const single = /&#39;|&#x27;|&apos;/.test(body);
        return !(amp && double && single);
      })
      .map((e) => e.id);
    const ids = [...new Set(open)].sort();
    expect(ids.filter((i) => !KNOWN.leaveAQuote.includes(i))).toEqual([]);
    expect(KNOWN.leaveAQuote.filter((i) => !ids.includes(i))).toEqual([]);
  });
});
