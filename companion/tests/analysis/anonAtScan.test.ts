import { describe, it, expect } from "vitest";
import { expectLinearScan } from "../helpers/growth.js";
import { atAnchored, EMAIL_RE, GLUED_EMAIL_RE } from "../../src/analysis/anonAtScan.js";
import { UPN_ACCT } from "../../src/analysis/anonUsernames.js";
import { createAnonymizer, type AnonPolicy } from "../../src/analysis/anonymize.js";

// #3055: the account and e-mail patterns scanned every run of local-part characters once per word
// boundary in it, so a long run took quadratic time on every masked call.
const EMAIL_LIKE =
  /\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)*[A-Za-z0-9-]+(?:\.[A-Za-z]{2,}|\.xn--[A-Za-z0-9-]+)\b/g;
const AT = "@";
const DOM = ["corp", "local"].join(".");

let seed = 3055;
const rnd = () => {
  seed = (seed * 1103515245 + 12345) & 0x7fffffff;
  return seed / 0x7fffffff;
};
const ALPHABET = ["a", "b", "Z", "0", "7", ".", "-", "_", "%", "+", AT, AT, " ", "\\", "x", "n", "é", ":"];
const randomText = (len: number) =>
  Array.from({ length: len }, () => ALPHABET[Math.floor(rnd() * ALPHABET.length)]).join("");

describe("atAnchored — the same matches as the regex, read in linear time (#3055)", () => {
  it("returns exactly what String.replace with the regex returns", () => {
    const fn = (m: string, at: number) => `<${at}:${m}>`;
    for (const [re, min] of [
      [UPN_ACCT, 2],
      [EMAIL_LIKE, 1],
      [EMAIL_RE, 1],
      [GLUED_EMAIL_RE, 1],
    ] as const) {
      for (let i = 0; i < 3000; i++) {
        const t = randomText(1 + Math.floor(rnd() * 40));
        expect(t.replace(atAnchored(re, min), fn), t).toBe(t.replace(re, fn));
      }
    }
  });

  it("keeps the leftmost start the regex takes", () => {
    const fn = (m: string) => `[${m}]`;
    for (const t of [`_.bob${AT}x.com`, `..bob${AT}x.com`, `a_bob${AT}x.com`, `a${AT}b.com.x${AT}y.com`]) {
      expect(t.replace(atAnchored(EMAIL_LIKE, 1), fn)).toBe(t.replace(EMAIL_LIKE, fn));
      expect(t.replace(atAnchored(UPN_ACCT, 2), fn)).toBe(t.replace(UPN_ACCT, fn));
      expect(t.replace(atAnchored(GLUED_EMAIL_RE, 1), fn)).toBe(t.replace(GLUED_EMAIL_RE, fn));
    }
  });
});

describe("atAnchored lead options (#3076)", () => {
  const fn = (m: string) => `[${m}]`;
  const chained = atAnchored(EMAIL_RE, 1, { plus: true, lead: "chain" });
  it("takes the chain of local parts before a match into it", () => {
    expect(`x a${AT}b${AT}c1${AT}d.com y`.replace(chained, fn)).toBe(`x [a${AT}b${AT}c1${AT}d.com] y`);
    expect(`x -a${AT}c1${AT}d.com y`.replace(chained, fn)).toBe(`x -[a${AT}c1${AT}d.com] y`);
  });
  it("takes a + before a digit, never before a letter", () => {
    expect(`+12${AT}d.com`.replace(chained, fn)).toBe(`[+12${AT}d.com]`);
    expect(`+ab${AT}d.com`.replace(chained, fn)).toBe(`+[ab${AT}d.com]`);
  });
  it("skip leaves a match behind a chain as it is when a deferTo pattern reads it", () => {
    const skip = atAnchored(UPN_ACCT, 2, { lead: "skip", deferTo: [EMAIL_RE] });
    expect(`a${AT}c1${AT}${DOM} bb${AT}${DOM}`.replace(skip, fn)).toBe(`a${AT}c1${AT}${DOM} [bb${AT}${DOM}]`);
    const odd = ["corp", "1lan"].join(".");
    expect(`a${AT}c1${AT}${odd}`.replace(skip, fn)).toBe(`a${AT}[c1${AT}${odd}]`);
  });
});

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

describe("apply() stays linear on long local-part runs (#3055)", () => {
  const anonymizer = () =>
    createAnonymizer(
      { enabled: true, redactSecrets: true, maskPublicIps: true, categories: ALL },
      { hosts: [], accounts: [], internalDomains: [DOM], usernames: ["jdoe"] },
    );
  const shapes: Array<[string, (n: number) => string]> = [
    ["an e-mail domain of sk- runs", (n) => `x${AT}${"sk-".repeat(n)}`],
    ["an e-mail domain of dotted labels", (n) => `x${AT}${"ab.".repeat(n)}com`],
    ["a URL-encoded body with no @", (n) => "%41".repeat(n)],
    ["a dashed slug with no @", (n) => "a-".repeat(n)],
    ["a chain of local parts before an address (#3076)", (n) => `${"ab@".repeat(n)}x15${AT}${DOM}`],
    ["a chain of + digit runs (#3076)", (n) => `${"+12@".repeat(n)}${DOM}`],
    ["a chain of local parts with no address (#3076)", (n) => `${"ab@".repeat(n)}x`],
    ["a dotted domain with a digit glued after its TLD (#3100)", (n) => `x${AT}${"aa.".repeat(n)}aa5 y`],
  ];
  for (const [label, bait] of shapes) {
    it(label, () => {
      const a = anonymizer();
      expectLinearScan(`anonymizer ${label}`, (n) => a.apply(bait(n)), 1000);
    });
  }
});

describe("atAnchored defer (#3093)", () => {
  // Only a match on the domain `DOM` is changed, as the account reader changes only internal accounts.
  const fn = (m: string) => (m.endsWith(DOM) ? `[${m}]` : m);
  const deferred = atAnchored(UPN_ACCT, 2, { lead: "chain", defer: true });
  it("reads a match left as it is before another @ as the chain of the next match", () => {
    for (const lead of [["bob"], ["al", "bob"]]) {
      const chain = [...lead, "a.b15", DOM].join(AT);
      expect(`x ${chain} y`.replace(deferred, fn)).toBe(`x [${chain}] y`);
    }
    const behind = ["bob", "a.b15", "cd", DOM].join(AT);
    expect(`x ${behind} y`.replace(deferred, fn)).toBe(`x [${behind}] y`);
  });
  it("leaves a deferred match with no internal account after it as it is", () => {
    for (const t of [`x bob${AT}a.b15${AT} y`, `x bob${AT}a.b15${AT}c.d y`, `x bob${AT}a.b15${AT}${AT}x`])
      expect(t.replace(deferred, fn)).toBe(t);
  });
});

describe("apply() stays linear on deferred account chains with EMAIL off (#3093)", () => {
  const anonymizer = () =>
    createAnonymizer(
      { enabled: true, redactSecrets: true, maskPublicIps: true, categories: { ...ALL, EMAIL: false } },
      { hosts: [], accounts: [], internalDomains: [DOM], usernames: ["jdoe"] },
    );
  const shapes: Array<[string, (n: number) => string]> = [
    ["a run of dotted accounts glued by @", (n) => `${`a.b1${AT}`.repeat(n)}${DOM}`],
    [
      "dotted accounts with short names between them",
      (n) => `${`a.b1${AT}a.b1${AT}ab${AT}`.repeat(n)}${DOM}`,
    ],
    ["a chain of local parts before an address", (n) => `${`ab${AT}`.repeat(n)}x15${AT}${DOM}`],
  ];
  for (const [label, bait] of shapes) {
    it(label, () => {
      const a = anonymizer();
      expectLinearScan(`anonymizer ${label}`, (n) => a.apply(bait(n)), 1000);
    });
  }
});
