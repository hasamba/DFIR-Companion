import { describe, expect, it } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GRADES_KEPT, HuntInventoryStore } from "../../src/analysis/huntInventoryStore.js";
import { itemsTotalOf } from "../../src/analysis/huntReport.js";
import type { HuntGrade } from "../../src/analysis/huntEntries.js";

// The panel and the report keep only the GRADES_KEPT most severe hunt items; the stored total says
// how many the hunt flagged in all, so the analyst is told when the list is cut short.

const grade = (i: number): HuntGrade => ({
  itemKey: `k${i}`,
  kind: "download",
  severity: "Medium",
  label: `file${i}.exe`,
  reason: "r",
  hosts: ["WS-01"],
  firstSeen: "2026-01-01T00:00:00Z",
});
const grades = (n: number): HuntGrade[] => Array.from({ length: n }, (_, i) => grade(i));

async function storeWith(record: Record<string, unknown>): Promise<HuntInventoryStore> {
  const dir = await mkdtemp(join(tmpdir(), "dfir-hunt-total-"));
  await writeFile(join(dir, "hunt-inventory.json"), JSON.stringify(record));
  return new HuntInventoryStore({ stateDir: () => dir });
}

const inventory = { version: 1, items: {}, full: false, updatedAt: "" };

describe("the stored hunt items total", () => {
  it("loads a stored total", async () => {
    const s = await storeWith({ inventory, grades: grades(3), gradesTotal: 1873 });
    expect((await s.load("c1")).gradesTotal).toBe(1873);
  });

  it("ignores a total that is not a whole number or is below the kept count", async () => {
    for (const bad of ["9", -1, 1.5, 2]) {
      const s = await storeWith({ inventory, grades: grades(3), gradesTotal: bad });
      expect((await s.load("c1")).gradesTotal, String(bad)).toBeUndefined();
    }
  });
});

describe("itemsTotalOf", () => {
  it("uses the stored total when there is one", () => {
    expect(itemsTotalOf({ grades: grades(GRADES_KEPT), gradesTotal: 1873 })).toEqual({
      total: 1873,
      known: true,
    });
  });

  it("a record from before the total was stored, under the cap, is complete", () => {
    expect(itemsTotalOf({ grades: grades(12) })).toEqual({ total: 12, known: true });
  });

  it("a record from before the total was stored, at the cap, has an unknown total", () => {
    expect(itemsTotalOf({ grades: grades(GRADES_KEPT) })).toEqual({ total: GRADES_KEPT, known: false });
  });

  it("no record means nothing flagged", () => {
    expect(itemsTotalOf(null)).toEqual({ total: 0, known: true });
  });
});
