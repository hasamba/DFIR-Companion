// The label of every AI call in the source (the fifth argument of callAiJson and analyzeRestored, the
// sixth of converseRestored), read with the TypeScript parser so a new call is a new label.
import ts from "typescript";
import { sourceFiles } from "./exitCase.js";

const LABEL_ARG: Readonly<Record<string, number>> = {
  callAiJson: 4,
  analyzeRestored: 4,
  converseRestored: 5,
};

export interface AiCallSites {
  /** Labels written as a string, or a const of the same file that is one. */
  readonly labels: ReadonlySet<string>;
  /** "file expression" for a call whose label is computed. */
  readonly computed: readonly string[];
}

export function aiCallSites(): AiCallSites {
  const labels = new Set<string>();
  const computed: string[] = [];
  for (const { file, text } of sourceFiles()) {
    const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
    const consts = new Map<string, string>();
    const calls: ts.CallExpression[] = [];
    const visit = (node: ts.Node): void => {
      if (ts.isVariableDeclaration(node) && node.initializer && ts.isStringLiteral(node.initializer))
        consts.set(node.name.getText(), node.initializer.text);
      if (ts.isCallExpression(node)) calls.push(node);
      node.forEachChild(visit);
    };
    visit(source);
    for (const call of calls) {
      const callee = call.expression;
      const name = ts.isPropertyAccessExpression(callee) ? callee.name.text : callee.getText();
      if (!Object.hasOwn(LABEL_ARG, name)) continue;
      // The bound forms take the context first.
      const shift = name !== "callAiJson" && /^(ctx|getCtx\(\))$/.test(call.arguments[0]?.getText() ?? "");
      const arg = call.arguments[LABEL_ARG[name] + (shift && file.endsWith("gateBindings.ts") ? 1 : 0)];
      if (!arg) computed.push(`${file} ${name}: default`);
      else if (ts.isStringLiteral(arg)) labels.add(arg.text);
      else if (consts.has(arg.getText())) labels.add(consts.get(arg.getText())!);
      else computed.push(`${file} ${arg.getText()}`);
    }
  }
  return { labels, computed: computed.sort() };
}
