import { describe, it, expect } from "vitest";
import { expectLinearScan } from "../helpers/growth.js";
import { createAnonymizer, type AnonPolicy } from "../../src/analysis/anonymize.js";

// #3152: the seeded account readers in anonTokenAccounts.ts let a minted token be read either as a
// token or one character at a time (and a two-digit token index either whole or with a digit handed
// back), so a run of masked tokens with no `@` or `\` made a failed match try 2^n readings. One log
// line stalled masking for seconds to minutes. Each guard below took 5–40 s before the fix.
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
const POLICY: AnonPolicy = { enabled: true, redactSecrets: false, maskPublicIps: false, categories: ALL };
const dom = (label: string) => [label, "example"].join(".");
const ONE = dom("a"); // minted ANON_DOMAIN_1
const MANY = Array.from({ length: 12 }, (_, i) => dom(`d${i}`)); // the last one is ANON_DOMAIN_12

function anonymizer(saved: string[]) {
  const a = createAnonymizer(POLICY, {
    hosts: [],
    accounts: [],
    internalDomains: [],
    custom: saved.map((value) => ({ value, category: "DOMAIN" as const })),
  });
  a.apply(saved.join(" ")); // mint every saved value in order
  return a;
}

// [label, saved values, repeated unit, guard size, growth-check size (null: guard only)]
const SHAPES: [string, string[], string, number, number | null][] = [
  ["a dotted run of a saved domain", [ONE], `${ONE}.`, 26, 150],
  ["an underscore run of a saved domain", [ONE], `${ONE}_x-`, 26, 150],
  ["a dotted run of a two-digit token", MANY, `${MANY[11]}.`, 18, 150],
  // The `é` ends every UPN run, so only the NETBIOS qualifier reads this one. Each `é` also starts a
  // new qualifier, which costs quadratic time on long runs, so only the exponential guard applies.
  ["a qualifier run of two-digit tokens", MANY, `${MANY[11]}.é.`, 26, null],
];

describe("seeded account readers stay linear on runs of masked tokens (#3152)", () => {
  for (const [label, saved, unit, n, growth] of SHAPES) {
    it(`masks ${label} without exponential backtracking`, () => {
      const a = anonymizer(saved);
      const text = (k: number) => `x ${unit.repeat(k)}\\ y`;
      a.apply(text(4)); // warm-up
      const t = performance.now();
      const out = a.apply(text(n));
      expect(performance.now() - t).toBeLessThan(1000);
      for (const value of saved) expect(out).not.toContain(value);
      expect(a.restore(out)).toBe(text(n));
      if (growth !== null) expectLinearScan(label, (k) => a.apply(text(k)), growth);
    });
  }
});
