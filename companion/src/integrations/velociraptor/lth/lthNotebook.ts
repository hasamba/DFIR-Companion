// The LTH notebooks: each upstream notebooks/NN-*.md file is an ordered list of cells, written as
//
//   # LTH - 03 - Authentication and SSH Dashboard
//   ## Cell 1 (markdown)
//   …
//   ## Cell 2 (vql)
//   ```vql
//   LET HuntId <= "HUNT_ID"
//   ```
//
// The bundle builds one Velociraptor notebook per file, with the hunt it just launched filled in for
// the HUNT_ID and BASELINE_HUNT_ID placeholders. One hunt runs every main artifact, so the one hunt id
// is right for both (LTH-02's baseline source, LTH.SystemBaseline, is in the same hunt).

import { LTH_REPO } from "./lthRepo.js";

export type LthCellType = "markdown" | "vql";

export interface LthCell {
  type: LthCellType;
  text: string;
}

export interface LthNotebook {
  title: string;
  cells: LthCell[];
}

const HEADER = /^## Cell (\d+) \((markdown|vql)\)[ \t]*$/gm;
const VQL_FENCE = /^\s*```vql\n([\s\S]*)\n```\s*$/;
const HUNT_ID_RE = /^H\.[A-Za-z0-9]+$/;
const MAX_TITLE = 200;

/** Parse one notebook file. Throws, naming the cell, when a VQL cell is not a ```vql block. */
export function parseLthNotebook(source: string): LthNotebook {
  const md = source.replace(/\r\n?/g, "\n");
  const title = (md.split("\n")[0] ?? "")
    .replace(/^#+\s*/, "")
    .trim()
    .slice(0, MAX_TITLE);
  if (!title) throw new Error("notebook has no title line");
  const marks = [...md.matchAll(HEADER)];
  const cells = marks.map((m, i): LthCell => {
    const start = (m.index ?? 0) + m[0].length;
    const end = i + 1 < marks.length ? (marks[i + 1].index ?? md.length) : md.length;
    const body = md.slice(start, end).replace(/^\n+|\n+$/g, "");
    const type = m[2] as LthCellType;
    if (type === "markdown") return { type, text: body.trim() };
    const fence = VQL_FENCE.exec(body);
    if (!fence) throw new Error(`${title}: cell ${m[1]} is not a \`\`\`vql block`);
    return { type, text: fence[1].trim() };
  });
  if (!cells.length) throw new Error(`${title}: no cells`);
  return { title, cells };
}

/** Fill the hunt-id placeholders; BASELINE_HUNT_ID first, so HUNT_ID cannot match inside it. */
export function fillHuntId(text: string, huntId: string): string {
  return text.replaceAll("BASELINE_HUNT_ID", huntId).replace(/(?<![A-Z_])HUNT_ID/g, huntId);
}

const b64 = (s: string) => `base64decode(string='${Buffer.from(s, "utf8").toString("base64")}')`;

/** The notebook's name on the server: the upstream title plus the hunt it reads. */
export function lthNotebookName(nb: LthNotebook, huntId: string): string {
  return `${nb.title} (${huntId})`;
}

/**
 * The VQL program that creates one public notebook holding exactly the upstream cells, with the hunt
 * id filled in. Every upstream string travels base64-encoded, so no quote or brace in it can end the
 * literal it sits in. The last row reports the new notebook's id and how many cells it now holds.
 */
export function lthNotebookProgram(nb: LthNotebook, huntId: string, commit: string): string {
  if (!HUNT_ID_RE.test(huntId)) throw new Error(`not a hunt id: ${huntId}`);
  const description = `Imported by DFIR Companion from ${LTH_REPO} @ ${commit.slice(0, 7)} for hunt ${huntId}`;
  const lines = [
    `LET nb <= notebook_create(name=${b64(lthNotebookName(nb, huntId))}, description=${b64(description)}, public=TRUE)`,
    // notebook_create adds a starter cell; remove it so only the upstream cells remain. Its id is read
    // as `cell_metadata.cell_id` (a list): the metadata rows are not dicts, so foreach() over them
    // directly sees no cell_id at all (checked against a 0.77 server).
    "LET _starter <= SELECT notebook_update_cell(notebook_id=nb.notebook_id, cell_id=_value, delete=TRUE) AS R " +
      "FROM foreach(row=nb.cell_metadata.cell_id)",
    ...nb.cells.map(
      (c, i) =>
        `LET c${i} <= notebook_update_cell(notebook_id=nb.notebook_id, type='${c.type}', input=${b64(fillHuntId(c.text, huntId))})`,
    ),
    // notebook_update_cell returns the whole notebook, so the last one says how many cells it holds.
    `SELECT nb.notebook_id AS NotebookId, len(list=c${nb.cells.length - 1}.cell_metadata) AS Cells FROM scope()`,
  ];
  return lines.join("\n");
}
