// GUARDRAIL: no regular-expression literal takes time that grows faster than the text it reads.
//
// Every literal of companion/src and public/js is run on long adversarial text (regexProbe.ts); an
// analyser library would be a new dependency. Evidence text is attacker-written, so one such pattern
// can stall the server on one row. A literal that fails is listed in regex-open.json with the text
// that shows it; an entry leaves with its literal. The work is split over four test files to keep each short.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { regexLiterals, slowOn, type Witness } from "./regexProbe.js";

const { open } = JSON.parse(readFileSync(new URL("./regex-open.json", import.meta.url), "utf8")) as {
  open: Record<string, Witness>;
};
export const SHARDS = 4;

export function regexSweep(shard: number): void {
  const all = regexLiterals();
  const mine = all.filter((_, i) => i % SHARDS === shard);

  describe(`regular-expression literals, part ${shard + 1} of ${SHARDS}`, () => {
    it(
      "stay linear on long text",
      () => {
        const unlisted = mine
          .filter((l) => !open[l.key])
          .flatMap((l) => {
            const on = slowOn(l.regex);
            return on ? [`${l.key} on ${JSON.stringify(on[0])} + ${JSON.stringify(on[1])}*n`] : [];
          });
        expect(unlisted).toEqual([]);
        expect(mine.length).toBeGreaterThan(1_000);
      },
      timeBudget(120_000),
    );

    // The key holds the pattern, so a literal that was rewritten or removed takes its entry with it.
    // Timing a listed one again would judge the runner: a pattern near the line came and went.
    it.runIf(shard === 0)("are listed only while the literal is in the source", () => {
      const keys = new Set(all.map((l) => l.key));
      expect(Object.keys(open).filter((k) => !keys.has(k))).toEqual([]);
    });
  });
}
