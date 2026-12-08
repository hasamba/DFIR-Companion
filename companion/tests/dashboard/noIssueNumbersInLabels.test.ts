import { readdirSync, readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { dashboardScripts, scriptFromSource } from "../helpers/dashboardAst.js";

const PUBLIC_JS = new URL("../../../public/js/", import.meta.url);

// #3408: labels, hints and tooltips kept saying "(#63)", "(#1111)" and the like. An issue number is
// the developer's bookmark, not something the analyst can act on. They belong in code comments only.
//
// This reads markup with comments and <script> blocks removed, and in the scripts it reads only
// string and template-literal text (the parser keeps comments out of the tree), so a "(#NN)" in a
// comment never trips it.

const ISSUE_REF = /\(#\d+\)/;
const html = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");

/** The page's markup with HTML comments and script blocks removed. */
const markup = html.replace(/<!--[\s\S]*?-->/g, "").replace(/<script\b[^>]*>[\s\S]*?<\/script>/g, "");

/** Every string-literal and template-literal piece of text in one script. */
function stringsOf(sf: ts.SourceFile): string[] {
  const out: string[] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) out.push(n.text);
    else if (ts.isTemplateExpression(n)) {
      out.push(n.head.text);
      for (const span of n.templateSpans) out.push(span.literal.text);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

describe("no issue number shows in the dashboard's visible text (#3408)", () => {
  it("the markup has none outside comments and scripts", () => {
    const hits = markup
      .split("\n")
      .filter((l) => ISSUE_REF.test(l))
      .map((l) => l.trim().slice(0, 160));
    expect(hits).toEqual([]);
  });

  it("no string in any dashboard script carries one", () => {
    // The page's inline blocks plus EVERY file under public/js: some features are fetched lazily
    // and have no script tag, so the tagged list alone would miss them.
    const inline = dashboardScripts().filter((s) => s.name.startsWith("dashboard.html#"));
    const files = readdirSync(PUBLIC_JS, { recursive: true, encoding: "utf8" })
      .filter((f) => f.endsWith(".js"))
      .map((f) => scriptFromSource(`js/${f}`, readFileSync(new URL(f, PUBLIC_JS), "utf8")));
    const scripts = [...inline, ...files];
    expect(files.length).toBeGreaterThan(100); // guards the guard
    const hits = scripts.flatMap((s) =>
      stringsOf(s.ast)
        .filter((t) => ISSUE_REF.test(t))
        .map((t) => `${s.name}: ${t.slice(0, 160)}`),
    );
    expect(hits).toEqual([]);
  });

  it("the check itself sees a string and ignores a comment", () => {
    const sf = ts.createSourceFile(
      "probe.js",
      'const a = "Risk lens (#63)"; // note (#64)\nconst b = `x ${a} y (#65)`;',
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.JS,
    );
    expect(stringsOf(sf).filter((t) => ISSUE_REF.test(t))).toEqual(["Risk lens (#63)", " y (#65)"]);
  });
});
