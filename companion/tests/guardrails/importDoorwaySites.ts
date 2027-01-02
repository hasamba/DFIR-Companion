// Every call in src that brings evidence into a case, or finishes bringing it in. Found by walking the
// syntax tree, so a doorway added tomorrow is found the day it lands.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import ts from "typescript";

export const SRC = join(import.meta.dirname, "../../src");

/**
 * Calls that hand a file (or rows) to an importer, by the shape of their name: a new `ingest…` or
 * `…Import` wrapper is found without being listed here.
 */
export const ENTRY_NAME =
  /^(ingest([A-Z]\w*)?|dispatch\w*Import|commit\w*Import|run\w*(Import\w*|AndIngest)|runStored\w*|importFromHandle|importArtifactsUnderJob|importExternal\w*)$/;

/** Names of that shape which hand no evidence to an importer. */
export const NOT_EVIDENCE: Record<string, string> = {
  ingestCapture: "a screenshot, not an import",
  ingestDroppedImage: "a screenshot dropped in the folder",
  ingestCookies: "reads a Timesketch session",
  ingestInFlight: "asks whether an import is running",
  ingestNsrlFiles: "a global known-good list, no case",
  ingestRaw: "the global KEV list, no case",
  ingestRows: "counts the rows of a finished paste",
  runBatchedImport: "the AI extraction inside an importer",
  runInImportPreGrade: "runs an importer under the tagger's grader; the importer call is inside",
  runWithoutImportPreGrade: "the same, without the grader",
  runImportAttempt: "the drop folder's retry wrapper around its own ingest",
  runImportStage: "the cloud collector's stage, which calls its importer",
};

/** The one seam (importSettle.ts) and the named wrappers that reach it. */
export const SETTLES = [
  "settleForensicArtifact",
  "settleForensicImport",
  "settleHuntCollect",
  "settleImportOrRecover",
  "settleImportOrRecoverThenThrow",
  "settleStreamedImport",
] as const;

const SETTLE_SET: ReadonlySet<string> = new Set(SETTLES);

export interface Site {
  file: string;
  callee: string;
  /** "entry" hands evidence on, "writer" writes rows itself, "settle" crosses the seam. */
  role: "entry" | "writer" | "settle";
}

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? sources(join(dir, e.name)) : e.name.endsWith(".ts") ? [join(dir, e.name)] : [],
  );
}

function roleOf(call: ts.CallExpression): Omit<Site, "file"> | null {
  const target = call.expression;
  const owner = ts.isPropertyAccessExpression(target) ? target.expression.getText() : "";
  const name = ts.isPropertyAccessExpression(target)
    ? target.name.text
    : ts.isIdentifier(target)
      ? target.text
      : "";
  if (SETTLE_SET.has(name)) return { callee: name, role: "settle" };
  // The pipeline's own importers and the super-timeline appends: rows written without dispatchImport.
  if (/pipeline$/i.test(owner) && /^import[A-Z]/.test(name))
    return { callee: "pipeline.import*", role: "writer" };
  if (/superTimelineStore$/i.test(owner) && /^append/.test(name))
    return { callee: "superTimeline.append", role: "writer" };
  // A bare `ingest` is too common a word: only a function handed in through deps counts.
  if (name === "ingest" && !/(^|\.)deps$/.test(owner)) return null;
  return ENTRY_NAME.test(name) && !(name in NOT_EVIDENCE) ? { callee: name, role: "entry" } : null;
}

/** One row per file and callee: "routes/import.ts commitDedicatedImport". */
export function doorwaySites(): Site[] {
  const found = new Map<string, Site>();
  for (const path of sources(SRC)) {
    const file = relative(SRC, path).split(sep).join("/");
    const tree = ts.createSourceFile(file, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true);
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const site = roleOf(node);
        if (site) found.set(`${file} ${site.callee}`, { file, ...site });
      }
      ts.forEachChild(node, visit);
    };
    visit(tree);
  }
  return [...found.values()].sort((a, b) => `${a.file} ${a.callee}`.localeCompare(`${b.file} ${b.callee}`));
}

export interface Handler {
  file: string;
  path: string;
  /** The names the handler calls, callbacks included. */
  calls: Site[];
}

/** Every `app.post` / `app.put` handler in the routes, with what it calls. */
export function routeHandlers(): Handler[] {
  const handlers: Handler[] = [];
  for (const path of sources(join(SRC, "routes"))) {
    const file = relative(SRC, path).split(sep).join("/");
    const tree = ts.createSourceFile(file, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true);
    const visit = (node: ts.Node): void => {
      const route = ts.isCallExpression(node) && /^app\.(post|put)$/.test(node.expression.getText());
      const first = route ? node.arguments[0] : undefined;
      if (route && first && (ts.isStringLiteral(first) || ts.isTemplateLiteral(first))) {
        const calls: Site[] = [];
        const inside = (child: ts.Node): void => {
          if (ts.isCallExpression(child)) {
            const site = roleOf(child);
            if (site) calls.push({ file, ...site });
          }
          ts.forEachChild(child, inside);
        };
        node.arguments.slice(1).forEach(inside);
        handlers.push({ file, path: first.getText().slice(1, -1), calls });
      }
      ts.forEachChild(node, visit);
    };
    visit(tree);
  }
  return handlers;
}
