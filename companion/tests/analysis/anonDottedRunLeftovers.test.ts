import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3099: dotted runs that still left private octets in clear after #3097.
// Item 1 (C)  public masking on: the IPv4 pass masked the middle of an address glued after a word
//             ("ab" + address + ".7") before the word reader saw it, and the first number stayed in clear.
// F6          the word reader refused a four-digit number in the middle of the run after the address:
//             the whole address went out in clear.
// Items 3 (A) a cut dotted tail after an IPv6 head with a four-digit number after it was never joined.
// Items 4/5 (B) a four-hex last group took the glued address's first digits; the rest of the address
//             was left in clear (or saved as a junk public value).
// Synthetic values only (fd00::/8, 2001:db8::/32, 10/8, 172.16/12, 192.168/16, 555-01xx); built at runtime.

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
      REG: true,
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
const dot = (...p: Array<string | number>) => p.join(".");
type Saved = NonNullable<KnownEntities["custom"]>;
type Run = { out: string; back: string; saved: Saved };

function withSeed(custom: Saved, input: string, mask: boolean, PHONE = true): Run {
  const a = createAnonymizer(policy(mask, PHONE), known(custom));
  const out = a.apply(input);
  return { out, back: a.restore(out), saved: a.discoveries() };
}
const fresh = (input: string, mask: boolean, PHONE = true) => withSeed([], input, mask, PHONE);
const seedOf = (first: string, mask: boolean, PHONE = true) => fresh(first, mask, PHONE).saved;
// Digits left in clear, outside tokens.
const clear = (s: string) => s.replace(/ANON_[A-Z]+_\d+/g, "").replace(/\D/g, "").length;

const V6 = ["fd00", ""].join("::");
const DOC6 = ["2001:db8", ""].join("::");
const P10 = dot(10, 0, 0, 5);
const P192 = dot(192, 168, 1, 5);
const P172 = dot(172, 16, 0, 9);
const PHONE_RUN = dot("", 100, 555, "0100");
const MASKS = [false, true];
const PHONES = [true, false];

/** Fresh, self-seeded and sibling-seeded runs of `input`: all restore exactly, none masks less than fresh. */
function everyWay(input: string, mask: boolean, PHONE: boolean, sibling: string): Run[] {
  const f = fresh(input, mask, PHONE);
  const self = withSeed(f.saved, input, mask, PHONE);
  const sib = withSeed(seedOf(sibling, mask, PHONE), input, mask, PHONE);
  for (const r of [f, self, sib]) expect(r.back).toBe(input);
  for (const r of [self, sib]) expect(clear(r.out)).toBeLessThanOrEqual(clear(f.out));
  return [f, self, sib];
}

describe("#3099 item 1: an address glued after a word, public masking on", () => {
  const cases = [
    `x ab${P192}.7 y`,
    `x ab${P192}.1.12345 y`,
    `x ab${P192}${PHONE_RUN} y`,
    `x ab${P192}.100${PHONE_RUN} y`,
    `x srv01_${P172}.7 y`,
  ];
  for (const input of cases)
    for (const PHONE of PHONES)
      it(`masks the whole address as with masking off (${input}, PHONE ${PHONE})`, () => {
        const off = everyWay(input, false, PHONE, input.replace(" y", ".9 y"));
        const on = everyWay(input, true, PHONE, input.replace(" y", ".9 y"));
        expect(on[0].out).toMatch(/(ab|srv01_)ANON_IP_\d+/);
        for (const r of on) expect(clear(r.out)).toBeLessThanOrEqual(clear(off[0].out));
        for (const r of on) expect(r.out).not.toMatch(/\d\.ANON_EXTIP/);
        expect(on[0].saved.some((e) => e.category === "EXTIP")).toBe(false);
      });
  it("keeps a public address glued after a word as before", () => {
    const input = `x ab${dot(8, 8, 8, 8, 7)} y`;
    expect(fresh(input, true).out).toBe(`x ab8.ANON_EXTIP_1 y`);
    expect(fresh(input, false).out).toBe(input);
  });
  it("keeps the #3097 run reading", () => {
    expect(fresh(`x ${dot(9, 10, 0, 0, 5555)} y`, true).out).toBe("x ANON_IP_1 y");
  });
});

describe("#3099 F6: a four-digit number in the middle of the run after a word-glued address", () => {
  const cases = [`x ab${P10}.1110.0.0.2 y`, `x ab${P10}.5555.7 y`, `x ab${P192}.1110.0.0.2 y`];
  for (const input of cases)
    for (const mask of MASKS)
      for (const PHONE of PHONES)
        it(`masks the address and its run (${input}, mask ${mask}, PHONE ${PHONE})`, () => {
          for (const r of everyWay(input, mask, PHONE, input.replace(" y", ".9 y")))
            expect(r.out).toMatch(/^x abANON_IP_\d+ y$/);
        });
  it("masks it after an IPv6 head left in clear, masking off", () => {
    const input = `x ${DOC6}ab${P192}.1110.0.0.2 y`;
    expect(fresh(input, false).out).toBe(`x ${DOC6}abANON_IP_1 y`);
  });
  it("leaves a FILETIME-like run in clear", () => {
    const input = `x 133400000000000000${dot("", 1, 2, 3)} y`;
    for (const mask of MASKS) expect(fresh(input, mask).out).toBe(input);
  });
});

describe("#3099 item 3: a cut dotted tail then a four-digit number", () => {
  const cases = [
    `x ${V6}${P10}.1234 y`,
    `x ${V6}a${P10}.1234 y`,
    `x ${V6}f${P10}.0100 y`,
    `x ${V6}${P10}.1110.0.0.2 y`,
  ];
  for (const input of cases)
    for (const mask of MASKS)
      for (const PHONE of PHONES)
        it(`masks the run as one token (${input}, mask ${mask}, PHONE ${PHONE})`, () => {
          const runs = everyWay(input, mask, PHONE, input.replace(" y", ".9 y"));
          for (const r of runs) expect(r.out).toMatch(/^x ANON_IP_\d+ y$/);
          expect(runs[0].saved.some((e) => /\.\d{4}/.test(e.value))).toBe(false);
        });
  it("masks a public head's run no less with masking on", () => {
    const input = `x ${DOC6}a${P10}.5555 y`;
    const on = fresh(input, true);
    expect(clear(on.out)).toBeLessThanOrEqual(clear(fresh(input, false).out));
    expect(on.out).not.toContain(".0.0.5");
    expect(on.back).toBe(input);
  });
  it("keeps the #3018 and #3073 readings", () => {
    expect(fresh(`x ${P10}.1234 y`, false).out).toBe("x ANON_IP_1.1234 y");
    expect(fresh(`x ${V6}${P10}.555.0100 y`, false).out).toMatch(/^x ANON_IP_\d+ y$/);
  });
});

describe("#3099 items 4 and 5: a four-hex last group took the glued address's first digits", () => {
  const cases = [
    `x ${V6}ab${P192} y`,
    `x ${V6}abc${P192} y`,
    `x ${V6}abc${P10} y`,
    `x ${V6}ab${P192}.1110.0.0.2 y`,
    `x ${V6}ab${dot(198, 51, 100, 7)}${PHONE_RUN} y`,
  ];
  for (const input of cases)
    for (const mask of MASKS)
      for (const PHONE of PHONES)
        it(`leaves no address digit in clear (${input}, mask ${mask}, PHONE ${PHONE})`, () => {
          const runs = everyWay(input, mask, PHONE, input.replace(" y", ".9 y"));
          const publicOff = !mask && input.includes(dot(51, 100)); // a public address may stay in clear
          if (!publicOff) for (const r of runs) expect(r.out).not.toMatch(/ANON_IP_\d+·?\d|\.168\.|0\.0\.5/);
          const saved = runs[0].saved.map((e) => e.value);
          expect(saved.some((v) => /^\d{1,2}\.(168|0)\./.test(v))).toBe(false);
        });
  it("splits a phone number that crosses the run and keeps it saved", () => {
    const input = `x ${V6}ab${P192}${PHONE_RUN} y`;
    for (const mask of MASKS) {
      const runs = everyWay(input, mask, true, input.replace(" y", "1 y"));
      for (const r of runs) expect(r.out).toMatch(/^x ANON_IP_\d+\.ANON_PHONE_\d+ y$/);
      expect(runs[0].saved).toContainEqual(
        expect.objectContaining({ category: "PHONE", value: "100.555.0100" }),
      );
    }
  });
  it("splits a phone number that starts in the address's last number", () => {
    const input = `x ${V6}ab${dot(192, 168, 1, 100)} 555-0100 y`;
    for (const mask of MASKS)
      for (const r of everyWay(input, mask, true, input.replace(" y", "1 y")))
        expect(r.out).toMatch(/^x ANON_IP_\d+ ANON_PHONE_\d+ y$/);
  });
  it("leaves a group with no digits and an internal reading as before", () => {
    const words = `x ${DOC6}abcd${P10} y`;
    expect(fresh(words, false).out).toBe(`x ${DOC6}abcdANON_IP_1 y`);
    expect(fresh(`x ${V6}beef${P10} y`, false).out).toBe("x ANON_IP_1ANON_IP_2 y");
  });
  it("still masks fully with values an older build saved", () => {
    const old: Saved = [
      { category: "IP", value: `${V6}ab19` },
      { category: "EXTIP", value: dot(2, 168, 1, 5) },
      { category: "IP", value: `${V6}abc1` },
    ];
    for (const input of [`x ${V6}ab${P192} y`, `x ${V6}abc${P10} y`, `x ${V6}ab${P192}.1110.0.0.2 y`])
      for (const mask of MASKS) {
        const r = withSeed(old, input, mask);
        expect(r.out).not.toMatch(/ANON_IP_\d+·?\d|\.168\.|0\.0\.5/);
        expect(r.back).toBe(input);
      }
  });
});

describe("#3099 differential: seeded never less than fresh, mask on never less than off", () => {
  const heads = ["", "ab", V6, `${V6}a`, `${V6}ab`, `${V6}abc`, `${DOC6}a`];
  const quads = [P10, P192, P172];
  const tails = ["", ".1234", ".5555", ".1110.0.0.2", ".1.12345", ".7"];
  for (const PHONE of PHONES)
    it(`holds over the grid (PHONE ${PHONE})`, () => {
      for (const h of heads)
        for (const q of quads)
          for (const tail of tails) {
            const input = `x ${h}${q}${tail} y`;
            const sibling = `x ${h}${q}${tail}.9 y`;
            const off = everyWay(input, false, PHONE, sibling);
            const on = everyWay(input, true, PHONE, sibling);
            for (const r of on) expect(clear(r.out), input).toBeLessThanOrEqual(clear(off[0].out));
          }
    });
});
