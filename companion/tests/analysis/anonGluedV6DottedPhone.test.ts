import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3089: a private IPv4 glued after an IPv6 address (or a word), with a dotted run after it whose
// last number has four digits ("…5.100.555.0100"). The word-glued reader refused a run with a long
// last number, so the IPv4 went in clear, on a fresh call as well as a seeded one. And a seeded call
// whose saved dotted phone value ("100.555.0100") follows a short dotted lead ("ff02::1.100.") left
// the lead in clear, where a fresh call masks the whole run.
// Synthetic values only (fd00::/8, ff02::1, 10/8, 555-01xx); built at runtime.

function policy(mask: boolean, PHONE = true): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: false,
    maskPublicIps: mask,
    categories: {
      IP: true,
      EMAIL: false,
      USER: false,
      HOST: false,
      DOMAIN: false,
      PATH: false,
      CMD: false,
      REG: false,
      CARD: false,
      PHONE,
      NATID: false,
    },
  };
}
const known = (custom: KnownEntities["custom"] = []): KnownEntities => ({
  hosts: [],
  accounts: [],
  internalDomains: [],
  custom,
});
type Run = { out: string; back: string };
function fresh(input: string, mask: boolean, PHONE = true): Run {
  const a = createAnonymizer(policy(mask, PHONE), known());
  const out = a.apply(input);
  return { out, back: a.restore(out) };
}
function seeded(first: string, input: string, mask: boolean, PHONE = true): Run {
  const seed = createAnonymizer(policy(mask, PHONE), known());
  seed.apply(first);
  const a = createAnonymizer(policy(mask, PHONE), known(seed.discoveries()));
  const out = a.apply(input);
  return { out, back: a.restore(out) };
}
/** An output with its token numbers dropped. */
const shape = (out: string) => out.replace(/(ANON_[A-Z]+_)\d+/g, "$1n");
/** The digits left in clear outside tokens. */
const clearDigits = (out: string) => out.replace(/ANON_[A-Z]+_\d+/g, "#").replace(/\D/g, "").length;

const PRIV = ["10", "0", "0", "5"].join(".");
const V6 = ["fd00", "", "beef"].join(":");
const SHORT = [".100", "555", "0100"].join(".");
const LONG = [".100", "100", "555", "0100"].join(".");
const MODES = [
  [false, true],
  [false, false],
  [true, true],
  [true, false],
] as const;

describe("#3089 A: a private IPv4 glued after an IPv6 address or a word, a long last number after it", () => {
  const shapes = [
    `x ${V6}${PRIV}${SHORT} y`,
    `x ${V6}${PRIV}.0100 y`,
    `x ab${PRIV}.0100 y`,
    `x ab${PRIV}${SHORT} y`,
  ];
  for (const input of shapes)
    for (const [mask, PHONE] of MODES)
      it(`masks the address in ${input} (mask ${mask}, PHONE ${PHONE}), fresh and seeded`, () => {
        const f = fresh(input, mask, PHONE);
        expect(f.out).not.toContain(PRIV);
        expect(f.back).toBe(input);
        const s = seeded(input, input, mask, PHONE);
        expect(s.out).not.toContain(PRIV);
        expect(clearDigits(s.out)).toBeLessThanOrEqual(clearDigits(f.out));
        expect(s.back).toBe(input);
      });
});

describe("#3089 shape 1: call 1 has one more number than call 2", () => {
  const first = `x ${V6}${PRIV}${LONG} y`;
  const input = `x ${V6}${PRIV}${SHORT} y`;
  for (const [mask, PHONE] of MODES)
    it(`masks the address on the seeded call (mask ${mask}, PHONE ${PHONE})`, () => {
      const s = seeded(first, input, mask, PHONE);
      expect(s.out).not.toContain(PRIV);
      expect(clearDigits(s.out)).toBeLessThanOrEqual(clearDigits(fresh(input, mask, PHONE).out));
      expect(s.back).toBe(input);
    });
});

describe("#3089 shape 1, masking on: five or more numbers after the glued address", () => {
  const input = `x ${V6}${PRIV}${LONG} y`;
  for (const PHONE of [true, false])
    it(`masks the address's first numbers (PHONE ${PHONE}), fresh and seeded`, () => {
      const f = fresh(input, true, PHONE);
      expect(f.out).not.toContain(PRIV.slice(0, 6));
      const s = seeded(input, input, true, PHONE);
      expect(s.out).not.toContain(PRIV.slice(0, 6));
      expect(clearDigits(s.out)).toBeLessThanOrEqual(clearDigits(f.out));
      expect(f.back).toBe(input);
      expect(s.back).toBe(input);
    });
});

describe("#3089 shape 2: a saved dotted phone value after a short dotted lead", () => {
  const first = `x ff02::1${SHORT} y`;
  const input = `x ff02::1${LONG} y`;
  for (const mask of [true, false])
    it(`masks no less than a fresh call (mask ${mask})`, () => {
      const f = fresh(input, mask);
      const s = seeded(first, input, mask);
      expect(clearDigits(s.out)).toBeLessThanOrEqual(clearDigits(f.out));
      expect(s.back).toBe(input);
    });
  it("masks the lead under public masking, as a fresh call does", () => {
    const s = seeded(first, input, true);
    expect(s.out).not.toContain(`1${LONG.slice(0, 5)}`);
    expect(shape(s.out)).toBe(shape(fresh(input, true).out));
    expect(s.back).toBe(input);
  });
});

describe("#3089 controls", () => {
  it("still splits a standalone address from the phone number after it", () => {
    const input = `x ${PRIV}${SHORT} y`;
    const r = fresh(input, true);
    expect(r.out).toMatch(/^x ANON_IP_\d+\.ANON_PHONE_\d+ y$/);
    expect(r.back).toBe(input);
  });
  it("still masks a word-glued run whose last number has three digits", () => {
    const input = `x ab${PRIV}${SHORT.slice(0, -1)} y`;
    const r = fresh(input, true);
    expect(r.out).toMatch(/^x abANON_IP_\d+ y$/);
    expect(r.back).toBe(input);
  });
});
