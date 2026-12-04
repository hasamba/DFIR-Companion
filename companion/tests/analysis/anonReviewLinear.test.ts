import { describe, it, expect } from "vitest";
import { expectLinearScan } from "../helpers/growth.js";
import { timeBudget } from "../helpers/poll.js";
import {
  ALL_TOKEN_CATEGORIES,
  createAnonymizer,
  type AnonPolicy,
  type KnownEntities,
} from "../../src/analysis/anonymize.js";
import { tokenEnds } from "../../src/analysis/anonTokenLiterals.js";

// Two regressions found by review of PR #3163, both linear on master:
// - the card-cut text (#3117) was rebuilt once per cut start, on every candidates() call, even with
//   no saved user name: quadratic in the number of cards glued to a word;
// - aliasEnd() (#3071) scanned every alias minted so far, and the word-glued IPv4 guard (#3128) now
//   calls it once per match: quadratic in the number of aliases.
const ALL: AnonPolicy["categories"] = {
  IP: true,
  EMAIL: true,
  USER: true,
  HOST: true,
  DOMAIN: true,
  PATH: true,
  CMD: true,
  REG: true,
  CARD: true,
  PHONE: true,
  NATID: true,
};
const policy = (maskPublicIps: boolean): AnonPolicy => ({
  enabled: true,
  redactSecrets: true,
  maskPublicIps,
  categories: ALL,
});
const domain = ["corp", "example"].join(".");
const card = ["4111", "1111", "1111", "1111"].join(" ");
const FRESH: KnownEntities = { hosts: [], accounts: [], internalDomains: [], custom: [] };
const SEEDED: KnownEntities = {
  hosts: [`srv01.${domain}`],
  accounts: [],
  usernames: ["bob", "lee"],
  internalDomains: [domain],
  custom: [
    { value: domain, category: "DOMAIN" },
    { value: "lee", category: "USER" },
    { value: [10, 0, 0, 5].join("."), category: "IP" },
  ],
};
const HEAVY = 60_000; // per-test timeout: the full-size runs take seconds on a slow runner
const repeatTo = (unit: string, size: number) => unit.repeat(Math.ceil(size / unit.length));

describe("card cuts stay linear (PR #3163 review, #3117)", () => {
  const SHAPES: [string, KnownEntities, string][] = [
    ["cards glued to a word, no saved entities", FRESH, `${card}x `],
    ["cards glued to a saved user name", SEEDED, `${card}lee `],
  ];
  for (const [label, known, unit] of SHAPES) {
    const run = (size: number) => createAnonymizer(policy(false), known).apply(repeatTo(unit, size));

    it(`masks ${label} in linear time`, () => expectLinearScan(label, run, 50_000, 2), HEAVY);

    it(
      `masks ${label} at 400 KB within a generous budget, restoring exactly`,
      () => {
        const a = createAnonymizer(policy(false), known);
        const input = repeatTo(unit, 400_000);
        const t = performance.now();
        const out = a.apply(input);
        expect(performance.now() - t).toBeLessThan(timeBudget(6000));
        expect(a.restore(out)).toBe(input);
      },
      HEAVY,
    );
  }
});

describe("aliasEnd stays linear in the number of aliases (PR #3163 review, #3071/#3128)", () => {
  const TOKEN_SOURCE = `ANON_(?:${ALL_TOKEN_CATEGORIES.join("|")})_\\d+`;

  it(
    "looks an alias up instead of scanning every alias minted so far",
    () => {
      // k tokens spliced before a digit (each gets an alias), then aliasEnd at every one of them.
      const run = (k: number) => {
        const ends = tokenEnds(TOKEN_SOURCE, ALL_TOKEN_CATEGORIES);
        ends.start("", new Map());
        const spliced: string[] = [];
        for (let i = 1; i <= k; i++) spliced.push(ends.ended(`ANON_IP_${i}`, "v", 0, 1, "v7"));
        const text = spliced.join("7 ");
        let at = 0;
        let found = 0;
        for (const s of spliced) {
          if (ends.aliasEnd(text, at) === at + s.length) found++;
          at += s.length + 2;
        }
        return found;
      };
      expect(run(50)).toBe(50);
      expectLinearScan("aliasEnd over k aliases", run, 2_000, 2);
    },
    HEAVY,
  );

  // This shape grows a little faster than linear on master too, so it gets a wide absolute budget
  // (~1.7 s after the fix, ~9.7 s with the per-match alias scan); the test above is the tight guard.
  it(
    "masks aliases before word-glued addresses at 400 KB within a generous budget, restoring exactly",
    () => {
      const a = createAnonymizer(policy(true), SEEDED);
      const input = repeatTo(`a.::leefd00::abcd:bob${[8, 8, 8, 8].join(".")}`, 400_000);
      const t = performance.now();
      const out = a.apply(input);
      expect(performance.now() - t).toBeLessThan(timeBudget(7000));
      expect(a.restore(out)).toBe(input);
    },
    HEAVY,
  );
});
