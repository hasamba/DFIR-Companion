// GUARDRAIL: a cap that cuts something never changes what the analyst or the model is told there is.
//   budgets   every prompt budget stays above zero, however large the fixed part of the prompt is:
//             zero means "no limit" to the trimming functions, which then send everything
//   totals    the state route sends a cut batch of a list with its true total; a dashboard module
//             that counts the batch reads that total too
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import * as budgets from "../../src/analysis/promptBudget.js";

const here = import.meta.dirname;
const source = (path: string): string => readFileSync(join(here, "../..", path), "utf8");

describe("caps", () => {
  it("never lets a prompt budget reach zero, which would lift the limit", () => {
    const fns = Object.entries(budgets).filter(
      (e): e is [string, (a: number, b: number) => number] =>
        /Budget$/.test(e[0]) && !/^(fit|batch)/.test(e[0]),
    );
    expect(fns.map(([name]) => name).sort()).toEqual([
      "halvedRowBudget",
      "inputTokenBudget",
      "remainingBudget",
    ]);
    const items = Array.from({ length: 50 }, (_, i) => i);
    for (const [name, fn] of fns) {
      // The window itself, not a share of it: 0 when the reply alone fills the context. Its readers
      // (watsonBudget, the deep pass's digest) set their own floor or batch by count.
      if (name === "inputTokenBudget") continue;
      const left = fn(10_000_000, 10);
      expect(left, name).toBeGreaterThan(0);
      expect(
        budgets.fitItemsToBudget(items, () => "x".repeat(4_000), left),
        name,
      ).toBe(1);
    }
  });

  it("counts a list the state route cut against the total it sends", () => {
    const route = source("src/routes/caseState.ts");
    const lists = [...route.matchAll(/\b(\w+)Total: \w+\.total\b/g)].map((m) => m[1]);
    expect(lists).toContain("forensicTimeline");
    const dir = "../public/js";
    const blind: string[] = [];
    let readers = 0;
    for (const file of readdirSync(join(here, "../..", dir)).filter((f) => f.endsWith(".js"))) {
      const code = source(`${dir}/${file}`).replace(/\/\/.*$/gm, "");
      for (const list of lists) {
        if (!new RegExp(`\\.${list}\\.length\\b`).test(code)) continue;
        readers++;
        if (!new RegExp(`\\.${list}Total\\b`).test(code)) blind.push(`${file}: ${list}`);
      }
    }
    expect(readers).toBeGreaterThan(1);
    expect(blind.filter((b) => !BATCH_ONLY.includes(b))).toEqual([]);
    expect(BATCH_ONLY.filter((b) => !blind.includes(b))).toEqual([]);
  });
});

/** Modules that mean the loaded batch itself, not the case. */
const BATCH_ONLY: readonly string[] = [];
