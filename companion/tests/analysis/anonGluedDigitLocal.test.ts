import { describe, it, expect } from "vitest";
import {
  createAnonymizer,
  type AnonPolicy,
  type CustomEntity,
  type KnownEntities,
} from "../../src/analysis/anonymize.js";

// #3101: an address whose local part is a phone-style "+<digits>" (or any digit-led local part) and
// whose domain has a number glued after its TLD left the domain in clear: the glued-address pass
// refused every digit-led local part. Synthetic values only, built at runtime.

const AT = "@";
const LOCAL = ["+1", "555", "010", "0123"].join("");
const DOM = ["example", "com"].join(".");
const DOM3 = ["eu", "example", "com"].join(".");
const NANP = ["555", "010", "0123"].join("-");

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
const known = (custom: CustomEntity[] = []): KnownEntities => ({
  hosts: [],
  accounts: [],
  internalDomains: [],
  custom,
});

/** The fresh output and the output seeded from the text itself; both must restore exactly. */
function runs(text: string, mask: boolean, over: Cats = {}): string[] {
  const a = createAnonymizer(policy(mask, over), known());
  const fresh = a.apply(text);
  expect(a.restore(fresh)).toBe(text);
  const b = createAnonymizer(policy(mask, over), known(a.discoveries()));
  const seeded = b.apply(text);
  expect(b.restore(seeded)).toBe(text);
  return [fresh, seeded];
}

describe("a digit-led local part with a number glued after the TLD (#3101)", () => {
  for (const mask of [false, true])
    for (const phone of [true, false]) {
      const over = { PHONE: phone };
      it(`masks the whole address, 2 labels (mask ${mask}, PHONE ${phone})`, () => {
        for (const out of runs(`x ${LOCAL}${AT}${DOM}5 y`, mask, over))
          expect(out).toBe("x ANON_EMAIL_1·5 y");
      });
      it(`masks the whole address, 3 labels (mask ${mask}, PHONE ${phone})`, () => {
        for (const out of runs(`x ${LOCAL}${AT}${DOM3}5 y`, mask, over))
          expect(out).toBe("x ANON_EMAIL_1·5 y");
      });
    }

  it("masks a glued phone after the domain as its own value", () => {
    for (const mask of [false, true])
      for (const out of runs(`x ${LOCAL}${AT}${DOM}${NANP} y`, mask))
        expect(out).toBe("x ANON_EMAIL_1ANON_PHONE_1 y");
  });

  it("with PHONE off masks the address and leaves the glued phone to the policy", () => {
    for (const out of runs(`x ${LOCAL}${AT}${DOM}${NANP} y`, false, { PHONE: false }))
      expect(out).toBe(`x ANON_EMAIL_1·${NANP} y`);
  });

  it("masks the address after a timestamp or a number", () => {
    for (const lead of ["12:00:01 ", "1 "])
      for (const out of runs(`x ${lead}${LOCAL}${AT}${DOM}5 y`, false))
        expect(out).toBe(`x ${lead}ANON_EMAIL_1·5 y`);
  });

  it("masks a digit-led local part without the +, a short + local part and a card local part", () => {
    const card = ["4111", "1111", "1111", "1111"].join("");
    for (const local of [LOCAL.slice(1), LOCAL.slice(0, 5), card, NANP])
      for (const mask of [false, true])
        for (const out of runs(`x ${local}${AT}${DOM}5 y`, mask)) expect(out).toBe("x ANON_EMAIL_1·5 y");
  });

  it("re-reads a cut address a case saved before the fix", () => {
    const stale: CustomEntity = {
      value: `${LOCAL}${AT}${DOM3.slice(0, DOM3.lastIndexOf("."))}`,
      category: "EMAIL",
    };
    for (const mask of [false, true])
      for (const phone of [true, false]) {
        const a = createAnonymizer(policy(mask, { PHONE: phone }), known([stale]));
        const text = `x ${LOCAL}${AT}${DOM3}5 y`;
        const out = a.apply(text);
        expect(out).toBe("x ANON_EMAIL_1·5 y");
        expect(a.restore(out)).toBe(text);
      }
  });

  it("still leaves a number whose tail is the local part to the phone pass", () => {
    for (const lead of ["555 010 0123", "(555) 010-0123"]) {
      const text = `x ${lead}${AT}${DOM}5 y`;
      const [fresh, seeded] = runs(text, false);
      expect(fresh).toMatch(/^x ANON_PHONE_\d+@/); // read whole by the phone pass, as before
      expect(seeded).not.toMatch(/555|0123/);
    }
  });

  it("keeps EMAIL off unchanged: an unknown domain stays in clear", () => {
    const [fresh] = runs(`x ${LOCAL}${AT}${DOM}5 y`, false, { EMAIL: false });
    expect(fresh).toBe(`x ANON_PHONE_1${AT}${DOM}5 y`);
  });
});
