import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3073: a seeded call masked less than a fresh call on a dotted IPv6 tail.
// 1A. A saved IPv4 value (the last four numbers of "2001:db8::<a>.<b>.<c>.<d>.<e>") right after a
//     digit (a RID, or the "1" a REG token ends in) never took the fifth number: it went in clear.
// 1B. A saved dotted phone value ("100.555.0100") cut the dotted IPv4 tail of a masked IPv6 head:
//     the IPv4's middle numbers went in clear.
// 1C. The same before an IPv6 head left in clear (public masking off).
// 2.  The glued-IPv4 reading took four numbers in the middle of a longer dotted run, saved that
//     slice, and left the numbers in front of it in clear.
// Synthetic values only (2001:db8::/32, 203.0.113/24, 100.64/10, 10/8, 555-01xx); built at runtime.

function policy(mask: boolean, PHONE = true, REG = true): AnonPolicy {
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
      REG,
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
type Run = { out: string; back: string; savedIps: string[] };
const ipValues = (a: ReturnType<typeof createAnonymizer>) =>
  a
    .discoveries()
    .filter((e) => e.category === "IP" || e.category === "EXTIP")
    .map((e) => e.value);
function fresh(input: string, mask: boolean, PHONE = true, REG = true): Run {
  const a = createAnonymizer(policy(mask, PHONE, REG), known());
  const out = a.apply(input);
  return { out, back: a.restore(out), savedIps: ipValues(a) };
}
function seededWith(
  custom: KnownEntities["custom"],
  input: string,
  mask: boolean,
  PHONE = true,
  REG = true,
): Run {
  const a = createAnonymizer(policy(mask, PHONE, REG), known(custom));
  const out = a.apply(input);
  return { out, back: a.restore(out), savedIps: ipValues(a) };
}
function seeded(first: string, input: string, mask: boolean, PHONE = true, REG = true): Run {
  const seed = createAnonymizer(policy(mask, PHONE, REG), known());
  seed.apply(first);
  return seededWith(seed.discoveries(), input, mask, PHONE, REG);
}
/** The digits left in clear outside tokens. */
const clearDigits = (out: string) => out.replace(/ANON_[A-Z]+_\d+/g, "#").replace(/\D/g, "").length;

const SID = ["S-1-5-21", "1111111111", "2222222222", "3333333333", "1001"].join("-");
const CGNAT = ["100", "100", "100", "100"].join(".");
const PUB = ["203", "0", "113", "100"].join(".");
const PHONE_REST = [".555", "0100"].join(".");

describe("#3073 1A: a saved dotted tail after a digit takes the fifth number", () => {
  for (const lead of [SID, "1001"])
    for (const REG of [true, false]) {
      const input = `x ${lead}2001:db8::${CGNAT}.100 y`;
      it(`masks the fifth number (${lead === SID ? "SID" : "digits"}, REG ${REG ? "on" : "off"})`, () => {
        const f = fresh(input, true, false, REG);
        const s = seeded(input, input, true, false, REG);
        expect(s.out).not.toMatch(/ANON_[A-Z]+_\d+\.\d/);
        expect(clearDigits(s.out)).toBeLessThanOrEqual(clearDigits(f.out));
        expect(s.back).toBe(input);
        expect(f.back).toBe(input);
      });
    }
});

describe("#3073 1B: a saved dotted phone value after a masked IPv6 head's dotted tail", () => {
  for (const lead of ["", SID]) {
    const input = `x ${lead}2001:db8::${PUB}${PHONE_REST} y`;
    it(`masks the whole address (${lead ? "after a SID" : "alone"})`, () => {
      const f = fresh(input, true);
      const s = seeded(input, input, true);
      expect(s.out).toMatch(/ANON_EXTIP_\d+\.ANON_PHONE_\d+ y$/);
      expect(s.out).not.toContain("113");
      expect(clearDigits(s.out)).toBeLessThanOrEqual(clearDigits(f.out));
      expect(s.back).toBe(input);
    });
  }
});

describe("#3073 1C: a saved dotted phone value after an IPv6 head left in clear", () => {
  const PRIV = ["10", "0", "0", "100"].join(".");
  const input = `x 2001:db8::${PRIV}${PHONE_REST} y`;
  // The phone value a call on the address alone saves ("100.555.0100").
  const phoneSeed = () => {
    const a = createAnonymizer(policy(false), known());
    a.apply(`x ${PRIV}${PHONE_REST} y`);
    return a.discoveries().filter((e) => e.category === "PHONE");
  };
  it("masks the private address as a fresh call does", () => {
    const seed = phoneSeed();
    expect(seed.map((e) => e.value)).toContain(`100${PHONE_REST}`);
    const f = fresh(input, false);
    const s = seededWith(seed, input, false);
    expect(s.out).not.toContain(PRIV.slice(0, 6));
    expect(clearDigits(s.out)).toBeLessThanOrEqual(clearDigits(f.out));
    expect(s.back).toBe(input);
  });
});

describe("#3073 2: a glued-IPv4 reading in the middle of a longer dotted run", () => {
  const shapes = [
    ["1", ...CGNAT.split(".").slice(0, 3), "555", "0100"].join("."),
    ["9", "10", "0", "0", "5555"].join("."),
    ["1", "2", "3", "10", "0", "0", "1234"].join("."),
    ["7", "10", "0", "0", "300", "4"].join("."),
  ];
  for (const run of shapes)
    for (const mask of [false, true]) {
      const input = `x ${run} y`;
      it(`saves no slice of ${run} and masks the run (mask ${mask ? "on" : "off"})`, () => {
        const f = fresh(input, mask);
        // An address slice that starts inside the run never stands alone in the text.
        expect(f.savedIps.filter((v) => v.includes(".") && run.indexOf(v) > 0)).toEqual([]);
        const s = seeded(input, input, mask);
        expect(clearDigits(s.out)).toBeLessThanOrEqual(clearDigits(f.out));
        expect(f.back).toBe(input);
        expect(s.back).toBe(input);
      });
    }
  it("masks the whole run when the glued reading is private, public masking off", () => {
    const input = `x ${["9", "10", "0", "0", "5555"].join(".")} y`;
    const f = fresh(input, false);
    expect(f.out).toMatch(/^x ANON_IP_\d+ y$/);
    expect(f.back).toBe(input);
  });
  // A plain address saved from inside the run (the IPv4 pass's own reading on another call) must not
  // cut the run on a seeded call: it is read back as its value.
  const ADDR = ["10", "0", "0", "5"].join(".");
  for (const run of [`1234.${ADDR}.5555`, `1.2.3.4.${ADDR}.1234`, `9.${ADDR}.5555`])
    for (const mask of [false, true])
      for (const PHONE of [false, true])
        it(`masks ${run} no less when ${ADDR} is saved (mask ${mask}, PHONE ${PHONE})`, () => {
          const input = `x ${run} y`;
          const seed = [{ category: "IP" as const, value: ADDR }];
          const f = fresh(input, mask, PHONE);
          const s = seededWith(seed, input, mask, PHONE);
          const same = seeded(input, input, mask, PHONE);
          expect(clearDigits(s.out)).toBeLessThanOrEqual(clearDigits(f.out));
          expect(clearDigits(same.out)).toBeLessThanOrEqual(clearDigits(f.out));
          expect(s.back).toBe(input);
          expect(same.back).toBe(input);
          expect(f.back).toBe(input);
        });
  it("masks no less on a call seeded with a slice an older call saved", () => {
    const input = `x ${["9", "10", "0", "0", "5555"].join(".")} y`;
    const legacy = [{ category: "IP" as const, value: ["10", "0", "0", "5555"].join(".") }];
    const f = fresh(input, false);
    const s = seededWith(legacy, input, false);
    expect(clearDigits(s.out)).toBeLessThanOrEqual(clearDigits(f.out));
    expect(s.back).toBe(input);
  });
});

describe("#3073: a seeded call never masks less than a fresh call (sweep)", () => {
  const leads = [SID, "1001", ""];
  const heads = ["2001:db8::", "2001:db8::1:", "2a00:1450::"];
  const v4s = [PUB, CGNAT, ["8", "8", "8", "100"].join(".")];
  const tails = [".100", ".100.100", PHONE_REST, `.100${PHONE_REST}`];
  it("holds across leads, heads, tails and public masking", () => {
    const bad: string[] = [];
    for (const mask of [true, false])
      for (const PHONE of [true, false])
        for (const l of leads)
          for (const h of heads)
            for (const v of v4s)
              for (const t of tails) {
                const input = `x ${l}${h}${v}${t} y`;
                const f = fresh(input, mask, PHONE);
                const s = seeded(input, input, mask, PHONE);
                if (clearDigits(s.out) > clearDigits(f.out) || s.back !== input)
                  bad.push(`${input} ${s.out}`);
              }
    expect(bad).toEqual([]);
  }, 60_000);
});
