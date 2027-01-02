// Every place the product reads a whole file into memory, and whether the same function looks at the
// size first.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import ts from "typescript";

const SRC = join(import.meta.dirname, "..", "..", "src");
/** A comparison with a size, or a limit handed on, before the read in the same function. */
const SIZE_LOOKED_AT = /\.size\s*(>|<=)|[<>]=?\s*\w+\.size\b|maxBytes|MAX_\w*BYTES|assertWithinSize/;

export interface WholeRead {
  file: string;
  line: number;
  path: string;
  capped: boolean;
}

const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = join(dir, e.name);
    if (e.isDirectory()) return files(full);
    return e.name.endsWith(".ts") && !e.name.endsWith(".d.ts") ? [full] : [];
  });

const calleeName = (call: ts.CallExpression): string => {
  const callee = call.expression;
  if (ts.isIdentifier(callee)) return callee.text;
  return ts.isPropertyAccessExpression(callee) ? callee.name.text : "";
};

export function wholeReads(): WholeRead[] {
  const out: WholeRead[] = [];
  for (const full of files(SRC)) {
    const file = relative(SRC, full).split(sep).join("/");
    const source = ts.createSourceFile(full, readFileSync(full, "utf8"), ts.ScriptTarget.Latest, true);
    const visit = (node: ts.Node, fn: ts.Node): void => {
      const scope = ts.isFunctionLike(node) ? node : fn;
      if (ts.isCallExpression(node) && /^readFile(Sync|NoFollow|SyncNoFollow)?$/.test(calleeName(node))) {
        const before = source.text.slice(scope.getStart(source), node.getStart(source));
        out.push({
          file,
          line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1,
          path: node.arguments[0]?.getText(source) ?? "(open file)",
          capped: SIZE_LOOKED_AT.test(before),
        });
      }
      ts.forEachChild(node, (child) => visit(child, scope));
    };
    visit(source, source);
  }
  return out;
}
