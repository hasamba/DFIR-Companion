import { describe, it, expect } from "vitest";
import {
  createAnonymizer,
  type AnonPolicy,
  type CustomEntity,
  type KnownEntities,
} from "../../src/analysis/anonymize.js";

// #3100: an address whose domain has three or more labels, with a number glued after its TLD, went out
// with its last label and the number in clear: the plain e-mail pattern backtracked to a shorter domain
// before the glued-address pass ran. A call seeded with the user name read it the same way, and a case
// that saved the cut address re-cut it on every later call. Synthetic values only, built at runtime.

const AT = "@";
const SUB = ["eu", "example"].join(".");
const EXT = `${SUB}.com`;
const NET = `${SUB}.net`;
const INT = ["eu", "lab", "example"].join(".");
const INT2 = ["lab", "example"].join(".");
const NANP = ["555", "010", "0123"].join("-");
const IL = ["050", "1234567"].join("");
const CARD = ["4111", "1111", "1111", "1111"].join("");
const NATID = ["1234", "56782"].join("");
const STALE: CustomEntity = { value: `bob${AT}${SUB}`, category: "EMAIL" };

type Cats = Partial<AnonPolicy["categories"]>;
function policy(maskPublicIps: boolean, over: Cats = {}, redactSecrets = false): AnonPolicy {
  return {
    enabled: true,
    redactSecrets,
    maskPublicIps,
    categories: {
      ...{ IP: true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
      ...over,
    },
  };
}
const BASE: KnownEntities = { hosts: [], accounts: [], internalDomains: [INT, INT2] };
const SEEDS: CustomEntity[][] = [
  [{ value: "bob", category: "USER" }],
  [{ value: INT, category: "DOMAIN" }],
  [{ value: ["a", "example"].join("."), category: "DOMAIN" }],
  [STALE],
];

function one(text: string, mask: boolean, over: Cats, custom: CustomEntity[] = [], secrets = false) {
  const a = createAnonymizer(policy(mask, over, secrets), { ...BASE, custom });
  const out = a.apply(text);
  return { out, back: a.restore(out) };
}

/** The fresh output, then calls seeded from the text, from `seeds`, and with each value of SEEDS. */
function runs(text: string, mask: boolean, seeds: string[] = [], over: Cats = {}) {
  const all = [one(text, mask, over)];
  for (const seed of [text, ...seeds]) {
    const first = createAnonymizer(policy(mask, over), BASE);
    first.apply(seed);
    all.push(one(text, mask, over, first.discoveries()));
  }
  for (const custom of SEEDS) all.push(one(text, mask, over, custom));
  return all;
}

function expectMasked(text: string, mask: boolean, secrets: string[], seeds: string[] = [], over: Cats = {}) {
  for (const { out, back } of runs(text, mask, seeds, over)) {
    for (const s of secrets) expect(out, out).not.toContain(s);
    expect(back).toBe(text);
  }
}

describe.each([true, false])(
  "an address with a 3+ label domain and a glued tail (#3100), mask=%s",
  (mask) => {
    it("masks the filed shape: one digit glued after the TLD", () => {
      const text = `x bob${AT}${EXT}5 y`;
      expectMasked(text, mask, ["bob", SUB, ".com"], [`x bob${AT}${EXT} y`]);
      expect(one(text, mask, {}).out).toMatch(/^x ANON_EMAIL_\d+\W?5 y$/u);
    });

    it("masks the filed shape: a NANP phone glued after the TLD", () => {
      const text = `x bob${AT}${NET}${NANP} y`;
      expectMasked(text, mask, ["bob", SUB, ".net", "555", "0123"], [`x ${NANP} y`]);
      expect(one(text, mask, {}).out).toMatch(/^x ANON_EMAIL_\d+\W?ANON_PHONE_\d+ y$/u);
    });

    it.each([
      ["an Israeli phone", IL, "PHONE", IL.slice(3)],
      ["a card", CARD, "CARD", CARD.slice(4)],
    ])("masks %s glued after the TLD", (_l, tail, cat, secret) => {
      const text = `x bob${AT}${EXT}${tail} y`;
      expectMasked(text, mask, ["bob", SUB, ".com", secret]);
      expect(one(text, mask, {}).out).toMatch(new RegExp(`^x ANON_EMAIL_\\d+\\W?ANON_${cat}_\\d+ y$`, "u"));
    });

    it("masks a national ID glued after the TLD", () => {
      const text = `x bob${AT}${EXT}${NATID}|x`;
      expectMasked(text, mask, ["bob", SUB, ".com", NATID]);
      expect(one(text, mask, {}).out).toMatch(/^x ANON_EMAIL_\d+\W?ANON_NATID_\d+\|x$/u);
    });

    it("masks the address before a glued `_`", () => {
      const text = `x bob${AT}${EXT}_ y`;
      expectMasked(text, mask, ["bob", SUB, ".com"]);
      expect(one(text, mask, {}).out).toMatch(/^x ANON_EMAIL_\d+_ y$/u);
    });

    it("masks a deeper subdomain and a two-part TLD", () => {
      for (const host of [`a.b.${EXT}`, `a.b.${EXT}.au`]) {
        const text = `x bob${AT}${host}5 y`;
        expectMasked(text, mask, ["bob", SUB, ".com", ".au"]);
        expect(one(text, mask, {}).out).toMatch(/^x ANON_EMAIL_\d+\W?5 y$/u);
      }
    });

    it.each([true, false])("masks a known internal 3-label domain, EMAIL=%s", (email) => {
      for (const tail of ["5", NANP]) {
        const text = `x bob${AT}${INT}${tail} y`;
        expectMasked(text, mask, ["bob", INT, ".example", "555"], [], { EMAIL: email });
        const out = one(text, mask, { EMAIL: email }, [{ value: "bob", category: "USER" }]).out;
        expect(out).toMatch(/^x ANON_USER_\d+@ANON_DOMAIN_\d+\W?(?:5|ANON_PHONE_\d+) y$/u);
      }
    });
  },
);

describe.each([true, false])(
  "a saved cut address does not re-cut a longer domain (#3100), EMAIL=%s",
  (email) => {
    const over = { EMAIL: email };
    it.each([
      ["one glued digit", `${EXT}5`],
      ["a glued phone", `${NET}${NANP}`],
      ["a glued card", `${EXT}${CARD}`],
      ["a glued `_`", `${EXT}_`],
      ["a longer domain before a dot", `${EXT}.5`],
      ["a longer domain before a comma", `${EXT},`],
    ])("masks the whole address with %s", (_l, rest) => {
      const text = `x bob${AT}${rest} y`;
      for (const [mask, secrets] of [
        [true, false],
        [false, false],
        [true, true],
        [false, true],
      ]) {
        const { out, back } = one(text, mask, over, [STALE], secrets); // the secret pass reads custom spans too
        for (const s of ["bob", SUB, ".com", ".net", "555", CARD.slice(4)]) expect(out, out).not.toContain(s);
        expect(back).toBe(text);
      }
    });

    it("still masks the saved value where it is the whole address", () => {
      const text = `x bob${AT}${SUB} y`;
      expect(one(text, true, over, [STALE]).out).toMatch(/^x ANON_EMAIL_\d+ y$/u);
    });
  },
);

describe("what a glued tail does not change (#3100)", () => {
  const seeded = (text: string) => [
    one(text, true, {}),
    one(text, true, {}, [{ value: "bob", category: "USER" }]),
  ];

  it("keeps a whole domain that only looks glued in the middle", () => {
    const text = `x bob${AT}a.example${NANP}.b.example y`;
    for (const { out, back } of seeded(text)) {
      expect(out).toMatch(/^x ANON_EMAIL_\d+ y$/u);
      expect(back).toBe(text);
    }
  });

  it.each([
    [`x bob${AT}${EXT}.5 y`, /^x ANON_EMAIL_\d+\.5 y$/u],
    [`x bob${AT}${EXT}, y`, /^x ANON_EMAIL_\d+, y$/u],
    [`x bob${AT}${EXT}5${AT}${INT2} y`, /^x ANON_EMAIL_\d+ANON_EMAIL_\d+ y$/u],
  ])("reads %j as before", (text, want) => {
    expect(one(text, true, {}).out).toMatch(want);
  });

  it("never hands a chain or a phone-led address's domain out in clear", () => {
    for (const lead of ["+15550100123", `123${AT}bob`, `alice${AT}5bob`, `alice${AT}bob`]) {
      const text = `x ${lead}${AT}${EXT}5 y`;
      for (const { out, back } of seeded(text)) {
        expect(out, out).not.toContain(SUB);
        expect(back).toBe(text);
      }
    }
  });
});
