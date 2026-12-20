// #3957: the closed-case drop note — wording per status, singular/plural, and the files it skips.
import { describe, expect, it } from "vitest";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { closedCaseDropNote } from "../../src/routes/dropClosedCase.js";

async function dropWith(files: string[]): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "dfir-drop-note-"));
  for (const f of files) {
    await mkdir(join(dir, f, ".."), { recursive: true });
    await writeFile(join(dir, f), "x");
  }
  return dir;
}

describe("closedCaseDropNote (#3957)", () => {
  it("says restore for an archived case, in the singular for one file", async () => {
    const dir = await dropWith(["one.csv"]);
    expect(await closedCaseDropNote("archived", dir)).toEqual({
      caseStatus: "archived",
      waitingCount: 1,
      warning: "Case is archived — 1 file waits in the drop folder; restore the case to import them",
    });
  });

  it("counts only files the sweep would import", async () => {
    const dir = await dropWith([
      "a.csv",
      "host/b.json",
      "_processed/done.csv",
      "_failed/bad.csv",
      "README.txt",
      ".partial",
      "drop-log.txt",
    ]);
    expect((await closedCaseDropNote("closed", dir))?.waitingCount).toBe(2);
  });

  it("is null for an open case, and for a closed case with nothing waiting", async () => {
    const dir = await dropWith(["a.csv"]);
    expect(await closedCaseDropNote("open", dir)).toBeNull();
    expect(await closedCaseDropNote(undefined, dir)).toBeNull();
    expect(await closedCaseDropNote("closed", await dropWith(["_processed/x.csv"]))).toBeNull();
  });
});
