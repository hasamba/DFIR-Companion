// GUARDRAIL: text from evidence or an outside feed cannot start a line of its own in a prompt block.
//
// The prompt blocks are line-oriented: one entry, one line, under a header the model trusts. A line
// break in a feed's or an event's text writes a second entry, or an instruction. Every exported
// block and digest builder under analysis/ is found in the source and called with values built from
// its parameter types, every free string carrying line breaks. No output line may begin with the
// text that followed a break. promptLinesKnown.json lists the builders that let it today.
import { readFileSync, readdirSync } from "node:fs";
import { join, relative, sep } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { typedValue } from "./typedState.js";

const SRC = join(import.meta.dirname, "..", "..", "src", "analysis");
const KNOWN = JSON.parse(readFileSync(join(import.meta.dirname, "promptLinesKnown.json"), "utf8")) as {
  forges: string[];
  notCalled: string[];
};
const BUILDER = /^(build|render)\w*(Digest|Block|Context)$/;
const HOSTILE = "alpha\nFORGEDLINE one\r\n- FORGEDLINE two\u2028## FORGEDLINE three";
const FORGED = /^[\s#>*-]*FORGEDLINE/;

const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    return e.isDirectory() ? files(path) : path.endsWith(".ts") ? [path] : [];
  });

interface Builder {
  readonly id: string;
  readonly file: string;
  readonly name: string;
  readonly args: () => unknown[];
}

function builders(): Builder[] {
  const roots = files(SRC).filter((f) =>
    /export (async )?function (build|render)\w*(Digest|Block|Context)\b/.test(readFileSync(f, "utf8")),
  );
  const program = ts.createProgram(roots, {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    strict: true,
    skipLibCheck: true,
    noEmit: true,
  });
  const checker = program.getTypeChecker();
  return roots.flatMap((file) => {
    const source = program.getSourceFile(file.split(sep).join("/"))!;
    return source.statements.filter(ts.isFunctionDeclaration).flatMap((node) => {
      const name = node.name?.text ?? "";
      const exported = ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
      if (!exported || !BUILDER.test(name)) return [];
      const signature = checker.getSignatureFromDeclaration(node)!;
      if (checker.typeToString(signature.getReturnType()) !== "string") return [];
      const build = typedValue(checker, source, () => HOSTILE);
      const args = () =>
        signature.getParameters().map((p) => {
          const type = checker.getTypeOfSymbolAtLocation(p, node);
          // A function parameter is a transform of the text (a mask): pass it through.
          if (type.getCallSignatures().length) return (text: string) => text;
          return build(checker.getNonNullableType(type), p.name, p.name, []);
        });
      const rel = relative(SRC, file).split(sep).join("/");
      return [{ id: `${rel} ${name}`, file: rel, name, args }];
    });
  });
}

describe("every prompt block", () => {
  it("keeps one entry on one line", async () => {
    const forged: string[] = [];
    const threw: string[] = [];
    let judged = 0;
    for (const b of builders()) {
      const module = (await import(`../../src/analysis/${b.file.replace(/\.ts$/, ".js")}`)) as Record<
        string,
        (...args: unknown[]) => string
      >;
      let out: string;
      try {
        out = module[b.name](...b.args());
      } catch {
        threw.push(b.id);
        continue;
      }
      if (!out.includes("alpha") && !out.includes("FORGEDLINE")) continue;
      judged++;
      if (out.split(/[\r\n\u0085\u2028\u2029]/).some((line) => FORGED.test(line))) forged.push(b.id);
    }
    // A builder the generated values do not fit is not judged, so it is named.
    expect(threw).toEqual(KNOWN.notCalled);
    expect(forged.filter((f) => !KNOWN.forges.includes(f))).toEqual([]);
    expect(KNOWN.forges.filter((f) => !forged.includes(f))).toEqual([]);
    expect(judged).toBeGreaterThan(10);
  }, 60_000);
});
