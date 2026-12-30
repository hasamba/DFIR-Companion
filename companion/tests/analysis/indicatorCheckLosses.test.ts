import { describe, expect, it, vi } from "vitest";
import {
  NO_LOSSES,
  cutsFromNotes,
  notFoundText,
  type Coverage,
} from "../../src/analysis/indicatorCheckLosses.js";
import { overCapNote } from "../../src/analysis/ingest/overCapNote.js";
import { overCapKeptClause } from "../../src/analysis/overCapClause.js";
import { withOverCapRows } from "../../src/analysis/importOverCapScope.js";

const coverage = (over: Partial<Coverage> = {}): Coverage => ({
  status: "done",
  rowsForensic: 1,
  rowsSuperOnly: 2,
  changedDuringRun: false,
  losses: NO_LOSSES,
  ...over,
});

describe("cuts the import notes state (#4385)", () => {
  it("reads both variants the real writer builds, and the kept rows", () => {
    const plain = overCapNote({ groups: 2_100, kept: 2_000 });
    expect(plain).toContain("search the raw file");
    expect(cutsFromNotes([{ description: `Imported x${plain}` }])).toEqual({
      cutGroups: 100,
      cutRowsKept: 0,
    });
    const both = `Imported y, 7 group(s) over the cap (raise DFIR_MAX_EVENTS to keep them in the forensic timeline); ${overCapKeptClause(40)} (searchable)`;
    expect(cutsFromNotes([{ description: plain }, { description: both }, {}])).toEqual({
      cutGroups: 107,
      cutRowsKept: 40,
    });
  });

  it("reads the note a collecting import writes", async () => {
    vi.stubEnv("DFIR_SUPERTIMELINE_MAX", "0");
    const note = await withOverCapRows(async () => overCapNote({ groups: 5, kept: 2 }));
    expect(note).toContain("keep them in the forensic timeline");
    expect(cutsFromNotes([{ description: note }]).cutGroups).toBe(3);
    vi.unstubAllEnvs();
  });
});

describe("the Not found sentence (#4385)", () => {
  it("says what was searched when nothing is recorded lost", () => {
    expect(notFoundText(coverage(), false)).toBe("Not found in 3 rows (forensic 1, super-timeline only 2).");
  });

  it.each([
    [
      { ...NO_LOSSES, evictedRows: 9, evictedFrom: "2026-01-01", evictedTo: "2026-01-02" },
      "9 row(s) were removed by the super-timeline limit (the last removal held events from 2026-01-01 to 2026-01-02)",
    ],
    [{ ...NO_LOSSES, cutGroups: 100 }, "imports cut 100 group(s) at the import row limit"],
    [
      { ...NO_LOSSES, cutGroups: 4, cutRowsKept: 40 },
      "(40 row(s) of them are recorded as kept in the super-timeline)",
    ],
    [{ ...NO_LOSSES, filesNotImported: 2 }, "2 file(s) are waiting or failed to import"],
    [
      { ...NO_LOSSES, filesUnknown: true },
      "the import status file could not be read, so waiting or failed files are unknown",
    ],
  ])("never reads as clean with losses %o", (losses, clause) => {
    const text = notFoundText(coverage({ losses }), false);
    expect(text).toContain("This is not a clean result");
    expect(text).toContain(clause);
  });

  it.each([
    [coverage({ status: "cancelled" }), "the check was stopped"],
    [coverage({ status: "failed" }), "the check failed"],
    [coverage({ status: "interrupted" }), "the server stopped during the check"],
    [coverage({ changedDuringRun: true }), "the case changed during the check"],
  ])("says Not fully checked, never Not found: %#", (state, why) => {
    const text = notFoundText(state, false);
    expect(text).toContain("Not fully checked");
    expect(text).toContain(why);
    expect(text).not.toContain("Not found");
  });

  it("asks for a new check when the case changed afterwards", () => {
    expect(notFoundText(coverage(), true)).toContain("The case changed since this check. Check again.");
  });
});
