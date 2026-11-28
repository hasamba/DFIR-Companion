import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";
import { phoneHeadFor } from "../../src/analysis/anonPhoneHead.js";

// #3102: on a seeded call, a saved dotted phone value ("100.100.5555") that ends a SID, IPv6 or
// shared-address run gave only its first number back to the run, so the seeded call left numbers in
// clear that a fresh call masks. Synthetic values only (fd00::/8, 2001:db8::/32, 100.64/10, a dummy SID).

const q = (...n: number[]) => n.join(".");
const CGNAT = q(100, 100, 100, 100);
const SID = ["S-1-5-21", "1111111111", "2222222222", "3333333333", "1001"].join("-");
const TAILS = [".5555", ".1234", ".1110.0.0.2", ".0100"];

function policy(maskPublicIps: boolean, PHONE = true): AnonPolicy {
  const off = {
    EMAIL: false,
    USER: false,
    HOST: false,
    DOMAIN: false,
    PATH: false,
    CMD: false,
    CARD: false,
    NATID: false,
  };
  return {
    enabled: true,
    redactSecrets: false,
    maskPublicIps,
    categories: { IP: true, REG: true, PHONE, ...off },
  };
}
const known = (custom: KnownEntities["custom"] = []): KnownEntities => ({
  hosts: [],
  accounts: [],
  internalDomains: [],
  custom,
});
const clearDigits = (s: string) => (s.replace(/ANON_[A-Z]+_\d+/g, "").match(/\d/g) ?? []).length;

/** Fresh output, and the output seeded with what a call on `seed` saved. */
function run(text: string, seed: string, mask: boolean, phone = true) {
  const fresh = createAnonymizer(policy(mask, phone), known()).apply(text);
  const first = createAnonymizer(policy(mask, phone), known());
  first.apply(seed);
  const a = createAnonymizer(policy(mask, phone), known(first.discoveries()));
  const seeded = a.apply(text);
  return { fresh, seeded, back: a.restore(seeded) };
}

describe("a saved dotted phone value gives the run as many numbers as it needs (#3102)", () => {
  it("splits a dotted value after enough leading numbers", () => {
    expect(phoneHeadFor(q(100, 100, 5555), "0.100.", 4)?.slice(1)).toEqual([q(100, 100), ".", "5555"]);
    expect(phoneHeadFor(q(100, 555, 100), ".0.0.", 4)?.slice(1)).toEqual(["100", ".", q(555, 100)]);
    expect(phoneHeadFor("100 555-0100", ".0.0.", 4)?.slice(1)).toEqual(["100", " ", "555-0100"]);
  });

  // The 24 rows #3099 made worse: a sibling run saves PHONE "100.100.<tail>", which cut this run.
  const v6Heads: Array<[string, boolean[]]> = [
    ["fd00::ab", [false, true]],
    ["fd00::abc", [false, true]],
    ["2001:db8::ab", [true]],
    ["2001:db8::abc", [true]],
  ];
  for (const [head, masks] of v6Heads)
    for (const mask of masks)
      for (const tail of TAILS)
        it(`${head}<CGNAT>${tail}, mask ${mask}, seeded from a longer sibling run`, () => {
          const text = `x ${head}${CGNAT}${tail} y`;
          const r = run(text, `x ${head}${CGNAT}.100${tail} y`, mask);
          expect(r.seeded).toMatch(/^x ANON_(?:EXT)?IP_\d+\.ANON_PHONE_\d+ y$/);
          expect(clearDigits(r.fresh)).toBe(0);
          expect(clearDigits(r.seeded)).toBe(clearDigits(r.fresh)); // as the fresh call, not just less
          expect(r.back).toBe(text);
        });

  // A head left in clear (public masking off): the hex last group and a glued run (clearHeadPhone).
  for (const head of ["2001:db8::a", "2001:db8::ab", "2001:db8::abc"])
    for (const tail of TAILS)
      it(`${head}<CGNAT>${tail}, mask off, seeded from a longer sibling run`, () => {
        const text = `x ${head}${CGNAT}${tail} y`;
        const r = run(text, `x ${head}${CGNAT}.100${tail} y`, false);
        expect(r.seeded).toBe(`x ${head}ANON_IP_1.ANON_PHONE_2 y`);
        expect(r.back).toBe(text);
      });

  // A SID with the address glued on, seeded from its own saved values (sidRun).
  for (const mask of [false, true])
    for (const tail of TAILS)
      it(`SID<CGNAT>${tail}, mask ${mask}, self-seeded`, () => {
        const text = `x ${SID}${CGNAT}${tail} y`;
        const r = run(text, text, mask);
        expect(r.seeded).not.toContain(`.${q(100, 100)}.`);
        expect(clearDigits(r.seeded)).toBeLessThanOrEqual(clearDigits(r.fresh));
        expect(r.back).toBe(text);
      });

  // A saved dotted-tail address followed by a lone long group (joinOne), PHONE on and off.
  const joinRows: Array<[string, boolean]> = [
    ["fd00::", false],
    ["fd00::", true],
    ["2001:db8::", true],
  ];
  for (const [head, mask] of joinRows)
    for (const phone of [false, true])
      for (const tail of TAILS)
        it(`${head}<CGNAT>${tail}, mask ${mask}, PHONE ${phone}, seeded from a longer sibling run`, () => {
          const text = `x ${head}${CGNAT}${tail} y`;
          const r = run(text, `x ${head}${CGNAT}.100${tail} y`, mask, phone);
          expect(clearDigits(r.seeded)).toBeLessThanOrEqual(clearDigits(r.fresh));
          expect(r.back).toBe(text);
        });

  // Seeded never masks less than fresh, self- and sibling-seeded, under every mask and PHONE setting.
  const heads = ["fd00::ab", "fd00::abc", "2001:db8::ab", "2001:db8::abc", SID];
  for (const head of heads)
    for (const mask of [false, true])
      for (const phone of [false, true])
        for (const tail of TAILS)
          it(`${head.slice(0, 12)}<CGNAT>${tail}, mask ${mask}, PHONE ${phone}: seeded masks no less`, () => {
            const text = `x ${head}${CGNAT}${tail} y`;
            for (const seed of [text, `x ${head}${CGNAT}.100${tail} y`]) {
              const r = run(text, seed, mask, phone);
              expect(clearDigits(r.seeded)).toBeLessThanOrEqual(clearDigits(r.fresh));
              expect(r.back).toBe(text);
            }
          });
});
