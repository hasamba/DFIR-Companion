// GUARDRAIL: a script that runs the analysis is wired as the server wires it.
//
// `npm run synthesize` built its own pipeline from a hand list of stores, so it ignored the analyst's
// trust weights, dismissal patterns and hunt results; and the CLI wiring never passed the Presidio
// gate, so a script sent what the server would have held. The options are read from the source: a new
// one the server passes fails here until the CLI passes it too or says why not.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const ROOT = join(import.meta.dirname, "..", "..");

const parse = (file: string) =>
  ts.createSourceFile(file, readFileSync(join(ROOT, file), "utf8"), ts.ScriptTarget.Latest, true);

/** The option names of the object a file passes to `callee(...)`, spreads of conditionals included. */
function optionsPassed(file: string, callee: string): string[] {
  const names: string[] = [];
  const collect = (node: ts.Node): void => {
    if (ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node))
      names.push(node.name.getText());
    else if (!ts.isCallExpression(node)) node.forEachChild(collect);
  };
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && node.expression.getText() === callee) {
      const [options] = node.arguments;
      if (options && ts.isObjectLiteralExpression(options)) options.properties.forEach(collect);
    }
    node.forEachChild(visit);
  };
  visit(parse(file));
  return names.sort();
}

/** What only the running server has, each with why the maintenance scripts do without it. */
const SERVER_ONLY: Readonly<Record<string, string>> = {
  aiAuthoredStore: "buildRuntimePipeline builds it from the case store when none is given",
  presidioPendingStore: "buildRuntimePipeline builds it from the case store when none is given",
  analysisRunStore: "run records are kept for the dashboard's runs; a script records none",
  bulkImportSink: "scripts run no bulk Velociraptor import",
  incrementalMerge: "a server-side speed path for imports",
  lightProvider: "small calls fall back to the synthesis model",
  logger: "scripts print to the console",
  onState: "no dashboard to push to",
  onStateChanged: "no dashboard to push to",
  onSynth: "no notifications from a maintenance run",
  operationalMetrics: "a script keeps no operational metrics",
  safetyStopCapture: "an opt-in server diagnostic",
  secondOpinionModelLabel: "no script runs a second opinion",
  secondOpinionProvider: "no script runs a second opinion",
  secondOpinionStore: "no script runs a second opinion",
  referee: "no script runs a second opinion",
  stateLock: "one script, one run: nothing else writes through this process",
  synthesisModelLabel: "only the second opinion compares labels",
  synthesisFallback: "a safety stop ends a script run with its message",
  synthesisSafetyRetries: "the default retries",
  velociraptorProvider: "no script writes hunt queries",
};

/** Scripts that may construct a pipeline without the CLI wiring: they call no model. */
const NO_MODEL = /^(bench-.*|import-iris)\.ts$/;

describe("the scripts build the pipeline the server builds", () => {
  const server = optionsPassed("src/composition/aiRuntime.ts", "buildRuntimePipeline");
  const cli = optionsPassed("src/composition/cliAiRuntime.ts", "buildRuntimePipeline");

  it("reads both wirings", () => {
    expect(server.length).toBeGreaterThan(20);
    expect(cli).toContain("presidio");
  });

  it("passes the CLI every option the server passes, or says why not", () => {
    const missing = server.filter((name) => !cli.includes(name));
    expect(missing).toEqual(Object.keys(SERVER_ONLY).sort());
  });

  it("constructs no pipeline of its own in a script that reaches a model", () => {
    const own = readdirSync(join(ROOT, "scripts"))
      .filter((f) => f.endsWith(".ts") && !NO_MODEL.test(f))
      .filter((f) => /\b(new AnalysisPipeline|buildRuntimePipeline)\(/.test(parse(`scripts/${f}`).text));
    expect(own).toEqual([]);
  });
});
