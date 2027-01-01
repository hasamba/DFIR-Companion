// Every call in src that brings evidence into a case, or finishes bringing it in. Found by walking the
// syntax tree, so a doorway added tomorrow is found the day it lands.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import ts from "typescript";

export const SRC = join(import.meta.dirname, "../../src");

/** Calls that hand a file (or rows) to an importer. */
export const ENTRIES = [
  "commitDedicatedImport",
  "dispatchImport",
  "importFromHandle",
  "ingest",
  "ingestBinary",
  "ingestDiskBatch",
  "ingestDiskFile",
  "ingestDropBinary",
  "ingestDropText",
  "ingestMacLoginItemStreamed",
  "ingestStreamed",
  "ingestTextBatch",
  "ingestWatsonPaste",
  "runDiskImport",
  "runDropToolAndIngest",
  "runStored",
  "runStoredFile",
  "runToolAndIngest",
] as const;

/** The one seam (importSettle.ts) and the named wrappers that reach it. */
export const SETTLES = [
  "settleForensicArtifact",
  "settleForensicImport",
  "settleHuntCollect",
  "settleImportOrRecover",
  "settleImportOrRecoverThenThrow",
  "settleStreamedImport",
] as const;

const ENTRY_SET: ReadonlySet<string> = new Set(ENTRIES);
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
  return ENTRY_SET.has(name) ? { callee: name, role: "entry" } : null;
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
