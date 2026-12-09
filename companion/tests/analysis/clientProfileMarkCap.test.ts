import { describe, expect, it } from "vitest";
import {
  MAX_MARKS,
  MarkCapError,
  applyMarks,
  markInputSchema,
  newProfile,
  type ClientProfile,
} from "../../src/analysis/clientProfile.js";
import { parseClientCsv } from "../../src/analysis/huntConfirmList.js";

// #3430: a save that would push a client past MAX_MARKS answers used to cut the newest marks off and
// still report success. It is now refused whole, saying how many answers were not saved.

const meta = { by: "admin", at: "2026-12-09T00:00:00Z", source: "client email 2026-12-09" };
const mark = (verdict: "approved" | "not-allowed" | "unknown", program: string) =>
  markInputSchema.parse({
    verdict,
    family: "program",
    program,
    pathPattern: "\\tools",
    sha256: ["c".repeat(64)],
  });

function profileWith(n: number): ClientProfile {
  const p = newProfile({ name: "Client A" }, "admin", "2026-01-01T00:00:00Z");
  const marks = Array.from({ length: n }, (_, i) => mark("not-allowed", `p${i}.exe`));
  return applyMarks(p, marks, meta);
}

describe("the client-profile mark cap (#3430)", () => {
  const near = profileWith(MAX_MARKS - 10);

  it("refuses a save that would pass the cap, naming the unsaved answers and the overflow", () => {
    const thirty = Array.from({ length: 30 }, (_, i) => mark("approved", `new${i}.exe`));
    let err: unknown;
    try {
      applyMarks(near, thirty, meta);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(MarkCapError);
    const cap = err as MarkCapError;
    expect({ unsaved: cap.unsaved, total: cap.total, over: cap.over, cap: cap.cap }).toEqual({
      unsaved: 30,
      total: MAX_MARKS + 20,
      over: 20,
      cap: MAX_MARKS,
    });
    expect(cap.message).toMatch(
      /^Nothing was saved: these 30 answer\(s\) would give the client 20020 answers/,
    );
    expect(cap.message).toMatch(/marked Unknown removes a saved answer/);
    expect(cap.message.endsWith(".")).toBe(false);
  });

  it("refuses the whole save, a replacement in it included, and leaves the profile untouched", () => {
    const before = JSON.stringify(near);
    const batch = [
      mark("approved", "p0.exe"),
      ...Array.from({ length: 11 }, (_, i) => mark("approved", `n${i}.exe`)),
    ];
    expect(() => applyMarks(near, batch, meta)).toThrow(MarkCapError);
    expect(JSON.stringify(near)).toBe(before);
  });

  it("lets a save land exactly on the cap, and a reset make room for an addition", () => {
    const ten = Array.from({ length: 10 }, (_, i) => mark("approved", `n${i}.exe`));
    const full = applyMarks(near, ten, meta);
    expect(full.baseline.marks).toHaveLength(MAX_MARKS);
    const swap = applyMarks(full, [mark("unknown", "p0.exe"), mark("approved", "extra.exe")], meta);
    expect(swap.baseline.marks).toHaveLength(MAX_MARKS);
    expect(swap.baseline.marks.some((m) => m.program === "extra.exe")).toBe(true);
    const replaced = applyMarks(full, [mark("approved", "p1.exe")], meta);
    expect(replaced.baseline.marks).toHaveLength(MAX_MARKS);
  });
});

describe("CSV rows past the read limit (#3430)", () => {
  it("reports answered rows past the limit instead of dropping them silently", () => {
    const head = "family,program,path_pattern,verdict";
    const rows = Array.from({ length: 5 }, (_, i) => `program,t${i}.exe,\\tools,Not allowed`);
    const r = parseClientCsv([head, ...rows].join("\n"), 3);
    expect(r.marks).toHaveLength(3);
    expect(r.skipped).toEqual([
      {
        line: 5,
        reason: "only the first 3 rows of a CSV are read; 2 answered row(s) from here on were not imported",
      },
    ]);
  });
});
