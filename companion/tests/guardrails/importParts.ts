import { readdirSync, readFileSync } from "node:fs";
import { expect } from "vitest";

/** The samples are shared out over several test files. A missing or wrong file would leave some unrun. */
export function expectEveryPart(stem: string, run: string): void {
  const dir = new URL(".", import.meta.url);
  const calls = readdirSync(dir)
    .filter((f) => new RegExp(`^${stem}\\d*\\.test\\.ts$`).test(f))
    .flatMap((f) => [
      ...readFileSync(new URL(f, dir), "utf8").matchAll(new RegExp(`^${run}\\((\\d+), (\\d+)\\);`, "gm")),
    ]);
  const of = Number(calls[0]?.[2]);
  expect(calls.map((c) => Number(c[2]))).toEqual(Array(of).fill(of));
  expect(calls.map((c) => Number(c[1])).sort((a, b) => a - b)).toEqual([...Array(of).keys()]);
}
