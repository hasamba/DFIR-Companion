// GUARDRAIL: no regular-expression literal takes time that grows faster than the text it reads.
//
// Every literal of companion/src and public/js is run on long adversarial text (regexProbe.ts); an
// analyser library would be a new dependency. Evidence text is attacker-written, so one such pattern
// can stall the server on one row. A literal that fails is listed in regex-open.json with the text
// that shows it; the list only shrinks. The work is split over four test files to keep each short.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { regexLiterals, slowOn, stillSlow, type Witness } from "./regexProbe.js";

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

    it(
      "are still slow where the list says so",
      () => {
        const listed = mine.filter((l) => open[l.key]);
        expect(listed.filter((l) => !stillSlow(l.regex, open[l.key])).map((l) => l.key)).toEqual([]);
        // An entry whose literal is gone or was rewritten comes out too.
        if (shard === 0) {
          const keys = new Set(all.map((l) => l.key));
          expect(Object.keys(open).filter((k) => !keys.has(k))).toEqual([]);
        }
      },
      timeBudget(120_000),
    );
  });
}
