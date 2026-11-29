import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3093: a known internal domain or known host with digits glued after it (a log field run into the
// next value) stayed in clear: the exact-value matcher refused any digit after a known value. A value
// that ends in a letters-only TLD can never go on with a digit, so the digits are not part of it.
// Synthetic values only, built at runtime.

const DOM = ["internal", "example"].join(".");
const HOST = `srv01.${DOM}`;
const NANP = ["555", "010", "0123"].join("-");
const NATID = ["1234", "56782"].join("");
const CARD = ["4111", "1111", "1111", "1111"].join("");
const TEN = ["555", "010", "0123"].join("");

type Cats = Partial<AnonPolicy["categories"]>;
function policy(maskPublicIps: boolean, over: Cats = {}): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: false,
    maskPublicIps,
    categories: {
      ...{ IP: true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
      ...over,
    },
  };
}
const DOMAIN_KNOWN: KnownEntities = { hosts: [], accounts: [], internalDomains: [DOM] };
const HOST_KNOWN: KnownEntities = { hosts: [HOST], accounts: [], internalDomains: [DOM] };

/** The fresh output, then calls seeded from the same text and from each of `seeds`. */
function runs(text: string, mask: boolean, known: KnownEntities, seeds: string[] = [], over: Cats = {}) {
  const fresh = createAnonymizer(policy(mask, over), known);
  const out = fresh.apply(text);
  const all = [{ out, back: fresh.restore(out) }];
  for (const seed of [text, ...seeds]) {
    const first = createAnonymizer(policy(mask, over), known);
    first.apply(seed);
    const a = createAnonymizer(policy(mask, over), { ...known, custom: first.discoveries() });
    const o = a.apply(text);
    all.push({ out: o, back: a.restore(o) });
  }
  return all;
}

describe.each([true, false])(
  "a known domain with digits glued after it (#3093), maskPublicIps=%s",
  (mask) => {
    const glued = [
      [`x srv01.${DOM}${TEN} y`, TEN],
      [`x srv01.${DOM}5 y`, "5"],
      [`x srv01.${DOM}123 y`, "123"],
      [`x ${DOM}${TEN} y`, TEN],
    ];

    it.each(glued)("masks the domain in %j and keeps the digits", (text, digits) => {
      const all = runs(text, mask, DOMAIN_KNOWN, [`ref srv01.${DOM} end`]);
      for (const { out, back } of all) {
        expect(out).not.toContain(DOM);
        expect(out).toMatch(/ANON_DOMAIN_\d+/);
        expect(out).toContain(digits);
        expect(back).toBe(text);
      }
    });

    it("masks a dashed phone glued after the domain with its own token", () => {
      const text = `x srv01.${DOM}${NANP} y`;
      for (const { out, back } of runs(text, mask, DOMAIN_KNOWN, [`ref ${DOM} end`])) {
        expect(out).not.toContain(DOM);
        expect(out).not.toContain(NANP);
        expect(out).toMatch(/ANON_DOMAIN_\d+/);
        expect(out).toMatch(/ANON_PHONE_\d+/);
        expect(back).toBe(text);
      }
    });

    it.each([`srv01.${DOM}${NATID}|x`, `${DOM}${NATID}|x`])("keeps the national ID in %j masked", (text) => {
      for (const { out, back } of runs(text, mask, DOMAIN_KNOWN, [`ref ${DOM} end`])) {
        expect(out).not.toContain(DOM);
        expect(out).not.toContain(NATID);
        expect(out).toMatch(/ANON_NATID_\d+/);
        expect(back).toBe(text);
      }
    });

    it("masks a card glued after the domain with its own token", () => {
      const text = `srv01.${DOM}${CARD} x`;
      for (const { out, back } of runs(text, mask, DOMAIN_KNOWN, [`ref ${DOM} end`])) {
        expect(out).not.toContain(DOM);
        expect(out).not.toContain(CARD);
        expect(out).toMatch(/ANON_CARD_\d+/);
        expect(back).toBe(text);
      }
    });

    it.each([`x bob@${DOM}5 y`, `x bob@${DOM}${NATID}|x`])("still masks the user in %j", (text) => {
      for (const email of [true, false]) {
        for (const { out, back } of runs(text, mask, DOMAIN_KNOWN, [`ref ${DOM} end`], { EMAIL: email })) {
          expect(out).not.toContain("bob");
          expect(out).not.toContain(DOM);
          expect(back).toBe(text);
        }
      }
    });
  },
);

describe.each([true, false])("a known host with digits glued after it (#3093), maskPublicIps=%s", (mask) => {
  it.each([`x ${HOST}${TEN} y`, `x ${HOST}5 y`, `x \\\\${HOST}5\\share y`])(
    "masks the host in %j",
    (text) => {
      for (const { out, back } of runs(text, mask, HOST_KNOWN, [`ref ${HOST} end`])) {
        expect(out).not.toContain("srv01");
        expect(out).not.toContain(DOM);
        expect(out).toMatch(/ANON_HOST_\d+/);
        expect(back).toBe(text);
      }
    },
  );

  it("masks a card glued after the host with its own token", () => {
    const text = `${HOST}${CARD} x`;
    for (const { out, back } of runs(text, mask, HOST_KNOWN, [`ref ${HOST} end`])) {
      expect(out).not.toContain("srv01");
      expect(out).not.toContain(CARD);
      expect(out).toMatch(/ANON_HOST_\d+/);
      expect(out).toMatch(/ANON_CARD_\d+/);
      expect(back).toBe(text);
    }
  });

  it("a custom DOMAIN value with no internal domain list masks the glued domain too", () => {
    const text = `x ${HOST}${TEN} y`;
    const known = {
      hosts: [],
      accounts: [],
      internalDomains: [],
      custom: [{ value: DOM, category: "DOMAIN" }],
    };
    const a = createAnonymizer(policy(mask), known as KnownEntities);
    const out = a.apply(text);
    expect(out).not.toContain(DOM);
    expect(a.restore(out)).toBe(text);
  });
});

describe("what a glued digit must not change (#3093)", () => {
  const unchanged: Array<[string, string, KnownEntities, Cats]> = [
    ["a letter after the domain", `x ${DOM}x y`, DOMAIN_KNOWN, {}],
    [
      "a digit after a single-label host",
      "x srv015 y",
      { hosts: ["srv01"], accounts: [], internalDomains: [] },
      {},
    ],
    ["digits that go on into another domain", `x srv01.${DOM}5.other.example y`, DOMAIN_KNOWN, {}],
    ["digits that go on with a dash", `x srv01.${DOM}5-a y`, DOMAIN_KNOWN, {}],
    ["the DOMAIN category off", `x srv01.${DOM}${TEN} y`, DOMAIN_KNOWN, { DOMAIN: false }],
  ];
  it.each(unchanged)("%s stays as it is", (_label, text, known, over) => {
    for (const mask of [true, false]) {
      const a = createAnonymizer(policy(mask, over), known);
      expect(a.apply(text)).toBe(text);
    }
  });

  it("a domain with no digit after it is masked as before", () => {
    const a = createAnonymizer(policy(false), DOMAIN_KNOWN);
    expect(a.apply(`x srv01.${DOM} y`)).toBe("x srv01.ANON_DOMAIN_1 y");
    const h = createAnonymizer(policy(false), HOST_KNOWN);
    expect(h.apply(`x ${HOST} y`)).toBe("x ANON_HOST_1 y");
  });
});
