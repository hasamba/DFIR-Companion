import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3097: a seeded call must never mask less than a fresh one, and public masking on must never mask
// less than masking off.
// 1.  A saved dotted phone value cut a dotted run after an IPv6 head whose last group is hex letters
//     then digits ("fd00::a10"); the same head left the IPv4's last three numbers in clear on a fresh
//     call too ("fd00::a10.0.0.5" -> "<ip>.0.0.5").
// 2/3. Public masking on: the IPv4 pass took a run's first four numbers (a public lead, then a
//     private quad) and left the rest of the run in clear; masking off masked the run whole.
// Related: a saved dotted phone value inside a mid-run read cut the run on a seeded call.
// Synthetic values only (fd00::/8, 2001:db8::/32, 10/8, 192.168/16, 100.64/10, 555-01xx).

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
const dot = (...p: string[]) => p.join(".");
type Saved = NonNullable<KnownEntities["custom"]>;
type Run = { out: string; back: string; saved: Saved };

function withSeed(custom: Saved, input: string, mask: boolean, PHONE = true): Run {
  const a = createAnonymizer(policy(mask, PHONE), known(custom));
  const out = a.apply(input);
  return { out, back: a.restore(out), saved: a.discoveries() };
}
const fresh = (input: string, mask: boolean, PHONE = true) => withSeed([], input, mask, PHONE);
function seeded(first: string, input: string, mask: boolean, PHONE = true): Run {
  return withSeed(fresh(first, mask, PHONE).saved, input, mask, PHONE);
}
/** Digits left in clear outside the tokens. */
const clear = (out: string) => out.replace(/ANON_[A-Z]+_\d+/g, "").replace(/\D/g, "").length;

const PRIV = dot("10", "0", "0", "5");
const PRIV2 = dot("192", "168", "1", "5");
const PHONE3 = dot("100", "555", "0100");

describe("#3097 item 1: a hex-letter IPv6 head before a dotted run", () => {
  const first = `x fd00::a${PRIV}.100.${PHONE3} y`;
  const input = `x fd00::a${PRIV}.${PHONE3} y`;
  for (const mask of [false, true]) {
    it(`a seeded call masks the run whole, like a fresh call (mask ${mask})`, () => {
      const f = fresh(input, mask);
      const s = seeded(first, input, mask);
      const own = withSeed(f.saved, input, mask);
      for (const r of [f, s, own]) {
        expect(r.back).toBe(input);
        expect(clear(r.out)).toBe(0);
      }
      expect(clear(s.out)).toBeLessThanOrEqual(clear(f.out));
    });
  }
});

describe("#3097 item 1b: a hex-letter head leaves no IPv4 numbers in clear on a fresh call", () => {
  const cases = [`x fd00::a${PRIV} y`, `x fd00::ab${PRIV} y`, `x fd00::a${PRIV2} y`, `x fd00::A${PRIV} y`];
  for (const mask of [false, true]) {
    for (const input of cases) {
      it(`${input} (mask ${mask})`, () => {
        const r = fresh(input, mask);
        expect(r.out).not.toContain(".0.0.5");
        expect(r.out).not.toContain(".168.1.5");
        expect(clear(r.out)).toBe(0);
        expect(r.back).toBe(input);
        const s = withSeed(r.saved, input, mask);
        expect(s.back).toBe(input);
        expect(clear(s.out)).toBeLessThanOrEqual(clear(r.out));
      });
    }
    it(`saves the joined value, like a numeric head (mask ${mask})`, () => {
      const values = fresh(`x fd00::a${PRIV} y`, mask).saved.map((e) => e.value);
      expect(values).toContain(`fd00::a${PRIV}`);
    });
    it(`values saved before the fix still mask every digit (mask ${mask})`, () => {
      const old: Saved = [
        { category: "IP", value: "fd00::a10" },
        { category: "PHONE", value: PHONE3 },
      ];
      for (const input of [`x fd00::a${PRIV}.${PHONE3} y`, `x fd00::a${PRIV} y`]) {
        const r = withSeed(old, input, mask);
        expect(clear(r.out)).toBe(0);
        expect(r.back).toBe(input);
      }
    });
  }
  it("2001:db8::a + a private IPv4, mask on: no IPv4 numbers in clear", () => {
    const input = `x 2001:db8::a${PRIV} y`;
    const r = fresh(input, true);
    expect(clear(r.out)).toBe(0);
    expect(r.back).toBe(input);
  });
});

describe("#3097 items 2/3: public masking on never masks a dotted run less than masking off", () => {
  const cases = [
    `x 9.${dot("10", "0", "0", "1110", "0", "0", "2")} y`,
    `x 9.${dot("10", "0", "0", "5555")} y`,
    `x 9.${dot("10", "0", "0", "1", "12345")} y`,
    `x 1.2.${PRIV}.5555 y`,
  ];
  for (const PHONE of [false, true]) {
    for (const input of cases) {
      it(`${input} (PHONE ${PHONE})`, () => {
        const on = fresh(input, true, PHONE);
        const off = fresh(input, false, PHONE);
        expect(clear(on.out)).toBe(0);
        expect(clear(on.out)).toBeLessThanOrEqual(clear(off.out));
        expect(on.back).toBe(input);
        expect(off.back).toBe(input);
        const values = on.saved.map((e) => e.value);
        expect(values.some((v) => /\d{4,}$/.test(v) && /^\d+(?:\.\d+)+$/.test(v))).toBe(false);
        const s = withSeed(on.saved, input, true, PHONE);
        expect(s.back).toBe(input);
        expect(clear(s.out)).toBeLessThanOrEqual(clear(on.out));
      });
    }
  }
});

describe("#3097 controls: the #3018 pins and public-only runs are unchanged", () => {
  for (const mask of [false, true]) {
    for (const [input, want] of [
      [`x ${PRIV}.1234 y`, "x ANON_IP_1.1234 y"],
      [`x ${PRIV2}.1234 y`, "x ANON_IP_1.1234 y"],
      [`x ${dot("10", "1", "2", "3")}.4444 y`, "x ANON_IP_1.4444 y"],
    ]) {
      it(`${input} -> ${want} (mask ${mask})`, () => {
        const r = fresh(input, mask);
        expect(r.out).toBe(want);
        expect(r.back).toBe(input);
      });
    }
  }
  it("a run that reads only as public addresses keeps its tail, mask on", () => {
    const input = `x ${dot("8", "8", "8", "8")}.5555 y`;
    expect(fresh(input, true).out).toBe("x ANON_EXTIP_1.5555 y");
    expect(fresh(input, false).out).toBe(input);
  });
  for (const mask of [false, true]) {
    it(`a 4-hex head keeps its two-address reading (mask ${mask})`, () => {
      const input = `x fd00::beef${PRIV}.${PHONE3} y`;
      const r = fresh(input, mask);
      expect(r.out).toBe("x ANON_IP_1ANON_IP_2 y");
      expect(r.back).toBe(input);
    });
  }
});

describe("#3097 related: a saved dotted phone value inside a mid-run read", () => {
  const first = `x 1.2.${dot("100", "100", "100")}.${PHONE3} y`;
  const input = `x 1.2.${dot("100", "100", "100", "100")}.${PHONE3} y`;
  for (const mask of [false, true]) {
    it(`a seeded call never masks less than a fresh one (mask ${mask})`, () => {
      const f = fresh(input, mask);
      const s = seeded(first, input, mask);
      expect(s.back).toBe(input);
      expect(f.back).toBe(input);
      expect(clear(s.out)).toBeLessThanOrEqual(clear(f.out));
    });
  }
  it("a public lead then a private glued reading, seeded with a phone, mask on", () => {
    const input = `x 9.${dot("100", "100", "100", "100", "1110", "0", "0", "2")} y`;
    const s = seeded(`x ${PHONE3} y`, input, true);
    expect(s.out).not.toContain(".0.0.2");
    expect(s.back).toBe(input);
    expect(clear(s.out)).toBeLessThanOrEqual(clear(fresh(input, true).out));
  });
});

describe("#3097 differential: seeded <= fresh and mask on <= mask off", () => {
  const leads = ["", "9.", "1.2.", "fd00::a", "fd00::ab"];
  const tails = [`${PRIV}`, `${PRIV}.${PHONE3}`, `${dot("10", "0", "0", "5555")}`, `${PRIV2}`];
  for (const lead of leads) {
    for (const tail of tails) {
      for (const PHONE of [false, true]) {
        const input = `x ${lead}${tail} y`;
        it(`${input} (PHONE ${PHONE})`, () => {
          const on = fresh(input, true, PHONE);
          const off = fresh(input, false, PHONE);
          expect(clear(on.out)).toBeLessThanOrEqual(clear(off.out));
          for (const [mask, f] of [
            [true, on],
            [false, off],
          ] as const) {
            expect(f.back).toBe(input);
            const s = withSeed(f.saved, input, mask, PHONE);
            expect(s.back).toBe(input);
            expect(clear(s.out)).toBeLessThanOrEqual(clear(f.out));
          }
        });
      }
    }
  }
});
