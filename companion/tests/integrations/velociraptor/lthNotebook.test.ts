import { describe, expect, it } from "vitest";
import {
  fillHuntId,
  lthNotebookName,
  lthNotebookProgram,
  parseLthNotebook,
} from "../../../src/integrations/velociraptor/lth/lthNotebook.js";

// The upstream layout: a title line, a preamble, then "## Cell N (type)" sections.
const NOTEBOOK = [
  "# LTH - 02 - Users Dashboard",
  "",
  "Ordered notebook cell inputs. Replace HUNT_ID with the ID of the appropriate hunt.",
  "",
  "## Cell 1 (markdown)",
  "",
  "# Users",
  "",
  "Reads `LTH.UsersPrivileges`.",
  "",
  "## Cell 2 (vql)",
  "",
  "```vql",
  'LET HuntId <= "HUNT_ID"',
  'LET BaselineHuntId <= "BASELINE_HUNT_ID"',
  "SELECT * FROM hunt_results(hunt_id=HuntId, artifact='LTH.UsersPrivileges/Users')",
  "```",
  "",
].join("\n");

const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");

describe("parseLthNotebook", () => {
  it("reads the title and the cells in order, without the preamble", () => {
    const nb = parseLthNotebook(NOTEBOOK);
    expect(nb.title).toBe("LTH - 02 - Users Dashboard");
    expect(nb.cells).toEqual([
      { type: "markdown", text: "# Users\n\nReads `LTH.UsersPrivileges`." },
      {
        type: "vql",
        text: 'LET HuntId <= "HUNT_ID"\nLET BaselineHuntId <= "BASELINE_HUNT_ID"\nSELECT * FROM hunt_results(hunt_id=HuntId, artifact=\'LTH.UsersPrivileges/Users\')',
      },
    ]);
  });

  it("reads a file saved with Windows line endings the same way", () => {
    expect(parseLthNotebook(NOTEBOOK.replace(/\n/g, "\r\n"))).toEqual(parseLthNotebook(NOTEBOOK));
  });

  it("refuses a VQL cell that is not a ```vql block, naming the cell", () => {
    const bad = NOTEBOOK.replace("```vql", "```sql");
    expect(() => parseLthNotebook(bad)).toThrow(/cell 2 is not a ```vql block/);
  });

  it("refuses a file with no cells", () => {
    expect(() => parseLthNotebook("# LTH - 99 - Empty\n\nnothing here")).toThrow(/no cells/);
  });
});

describe("fillHuntId", () => {
  it("fills both placeholders, and never leaves BASELINE_ glued to a filled id", () => {
    expect(fillHuntId('"HUNT_ID" "BASELINE_HUNT_ID"', "H.ABC123")).toBe('"H.ABC123" "H.ABC123"');
  });

  it("leaves a longer name that only contains HUNT_ID alone", () => {
    expect(fillHuntId("MY_HUNT_ID HUNT_IDS", "H.X1")).toBe("MY_HUNT_ID H.X1S");
  });
});

describe("lthNotebookProgram", () => {
  const nb = parseLthNotebook(NOTEBOOK);

  it("creates a public notebook named for the hunt, and writes every cell with the id filled in", () => {
    const vql = lthNotebookProgram(nb, "H.ABC123", "a".repeat(40));
    expect(vql).toContain(
      `notebook_create(name=base64decode(string='${b64(lthNotebookName(nb, "H.ABC123"))}')`,
    );
    expect(vql).toContain("public=TRUE");
    expect(vql).toContain("delete=TRUE"); // the starter cell goes
    expect(vql).toContain(`type='markdown', input=base64decode(string='${b64(nb.cells[0].text)}')`);
    const filled = nb.cells[1].text
      .replaceAll("BASELINE_HUNT_ID", "H.ABC123")
      .replaceAll("HUNT_ID", "H.ABC123");
    expect(vql).toContain(`type='vql', input=base64decode(string='${b64(filled)}')`);
    expect(vql).toContain("FROM foreach(row=nb.cell_metadata.cell_id)");
    expect(vql).toMatch(/len\(list=c1\.cell_metadata\) AS Cells FROM scope\(\)$/);
  });

  it("keeps upstream quotes and braces out of the program text", () => {
    const hostile = { title: "x' } ) SELECT 1 --", cells: [{ type: "vql" as const, text: "'''} ; DROP" }] };
    const vql = lthNotebookProgram(hostile, "H.1", "b".repeat(40));
    expect(vql).not.toContain("DROP");
    expect(vql).not.toContain("SELECT 1 --");
  });

  it("refuses anything that is not a hunt id", () => {
    expect(() => lthNotebookProgram(nb, "H.1') + x", "c".repeat(40))).toThrow(/not a hunt id/);
  });
});
