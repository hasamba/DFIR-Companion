import { describe, it, expect } from "vitest";
import {
  createAnonymizer,
  type AnonPolicy,
  type AnonTokenCategory,
  type KnownEntities,
} from "../../src/analysis/anonymize.js";

// #3127 (item 1): with a domain saved as DOMAIN or HOST and the EMAIL category on, a saved value inside a
// longer address domain, before a glued number that goes on into a label
// (`bob@<saved><phone>.<label>`), was minted first and cut the address: the e-mail pass then saw only
// `bob@ANON_DOMAIN_n` and the number's tail labels went out in clear. The saved value yields to the
// e-mail pass there, which reads the longer domain whole. Synthetic values only, built at runtime.

const A = ["a", "example"].join(".");
const B = ["b", "example"].join(".");
const NANP = ["555", "010", "0123"].join("-");
const IL = ["050", "1234567"].join("");
const CARD = ["4111", "1111", "1111", "1111"].join("");
const NATID = ["1234", "56782"].join("");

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
const none: KnownEntities = { hosts: [], accounts: [], internalDomains: [] };
const saved = (category: AnonTokenCategory): KnownEntities => ({ ...none, custom: [{ value: A, category }] });

/** The call seeded with `known`, then the same call seeded again with what it discovered. */
function runs(text: string, mask: boolean, known: KnownEntities, over: Cats = {}) {
  const fresh = createAnonymizer(policy(mask, over), known);
  const out = fresh.apply(text);
  const again = createAnonymizer(policy(mask, over), {
    ...known,
    custom: [...(known.custom ?? []), ...fresh.discoveries()],
  });
  const out2 = again.apply(text);
  return [
    { out, back: fresh.restore(out) },
    { out: out2, back: again.restore(out2) },
  ];
}

const SEEDS: AnonTokenCategory[] = ["DOMAIN", "HOST"];
const HEADS = ["bob@", "bob@mail.", "bob@x-"];
const TAILS = [NANP, IL, CARD, NATID];

describe.each([true, false])("a saved domain inside an address domain (#3127), maskPublicIps=%s", (mask) => {
  describe.each(SEEDS)("saved as %s", (category) => {
    it.each(HEADS.flatMap((h) => TAILS.map((t) => [h, t])))(
      "masks x %s<saved>%s.<label> y whole as one address",
      (head, tail) => {
        const text = `x ${head}${A}${tail}.${B} y`;
        for (const { out, back } of runs(text, mask, saved(category))) {
          expect(out).toMatch(/^x ANON_EMAIL_\d+ y$/);
          expect(back).toBe(text);
        }
      },
    );

    it("gives the same output as the unseeded call on the filed row", () => {
      const text = `x bob@${A}${NANP}.${B} y`;
      const [unseeded] = runs(text, mask, none);
      for (const { out } of runs(text, mask, saved(category))) expect(out).toBe(unseeded.out);
    });

    // #3093 guards: the saved value still claims its glued forms outside an address.
    it("keeps the domain and phone tokens with no @ before the value", () => {
      const text = `x ${A}${NANP}.${B} y`;
      for (const { out, back } of runs(text, mask, saved(category))) {
        expect(out).not.toContain(A);
        expect(out).not.toContain(NANP);
        expect(out).toMatch(new RegExp(`ANON_${category}_\\d+`));
        expect(back).toBe(text);
      }
    });

    it("keeps an address with a glued phone that ends the token", () => {
      const text = `x bob@${A}${NANP} y`;
      for (const { out, back } of runs(text, mask, saved(category))) {
        expect(out).toMatch(/^x ANON_EMAIL_\d+·?ANON_PHONE_\d+ y$/);
        expect(back).toBe(text);
      }
    });

    it("leaves the EMAIL-off output as it was: the value still claims its glued form", () => {
      const text = `x bob@${A}${NANP}.${B} y`;
      for (const { out, back } of runs(text, mask, saved(category), { EMAIL: false })) {
        expect(out).not.toContain(A);
        expect(out).not.toContain(NANP);
        expect(back).toBe(text);
      }
    });

    it("still masks the saved value in a plain address and alone", () => {
      const text = `x bob@${A} and ${A} y`;
      for (const { out, back } of runs(text, mask, saved(category))) {
        expect(out).not.toContain(A);
        expect(back).toBe(text);
      }
    });

    it("stays linear on a long run of saved values before glued numbers", () => {
      const text = `x bob@${`${A}${NANP}.`.repeat(5000)}${B} ${`${A}${NANP}.x `.repeat(5000)}y`;
      const t0 = performance.now();
      const [{ back }] = runs(text, mask, saved(category));
      expect(back).toBe(text);
      expect(performance.now() - t0).toBeLessThan(15000);
    });
  });
});
