import { describe, expect, it } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3072 — a bare (separator-less) card run of 13-19 digits glued directly before an INTERNAL address
// went out in clear together with the address. Each part now gets its own token. Before a public
// address a bare run is still never cut into a card window (#3062). Cards and addresses are built at
// runtime.

function policy(maskPublicIps = true, over: Partial<AnonPolicy["categories"]> = {}): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: true,
    maskPublicIps,
    categories: {
      ...{ IP: true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
      ...over,
    },
  };
}
const known: KnownEntities = { hosts: [], accounts: [], internalDomains: [], usernames: [], suppressed: [] };
const ip = (...parts: Array<number | string>) => parts.join(".");

function luhnOk(digits: string): boolean {
  let sum = 0;
  for (let i = digits.length - 1, alt = false; i >= 0; i--, alt = !alt) {
    let d = Number(digits[i]);
    if (alt && (d *= 2) > 9) d -= 9;
    sum += d;
  }
  return sum % 10 === 0;
}
/** `body` plus the one check digit that makes it pass Luhn. */
function withCheck(body: string): string {
  for (let d = 0; d < 10; d++) if (luhnOk(body + d)) return body + d;
  throw new Error("unreachable");
}
/** A Luhn-valid card of `len` digits that starts with `lead`, whose 16-digit prefix fails Luhn. */
function cardOf(len: number, lead: string): string {
  for (let fill = 1; fill < 10; fill++) {
    const c = withCheck((lead + String(fill).repeat(len)).slice(0, len - 1));
    if (len <= 16 || !luhnOk(c.slice(0, 16))) return c;
  }
  throw new Error("no fixture");
}

const CARDS = [cardOf(13, "4"), cardOf(15, "37"), cardOf(17, "5"), cardOf(18, "6"), cardOf(19, "4")];
const ADDRS = [ip(10, 0, 0, 5), ip(192, 168, 1, 7), ip(172, 16, 0, 9), ip(127, 0, 0, 1)];
const PAIR = /^a ANON_CARD_\d+ANON_IP_\d+ b$/;

describe("a bare card run glued before an internal address (#3072)", () => {
  it("gets one card token and one address token, with public masking on and off", () => {
    for (const pub of [true, false])
      for (const c of CARDS)
        for (const addr of ADDRS) {
          const a = createAnonymizer(policy(pub), known);
          const text = `a ${c}${addr} b`;
          const out = a.apply(text);
          expect(out, text).toMatch(PAIR);
          const found = a.discoveries().map((d) => d.value);
          expect(found).toContain(c);
          expect(found).toContain(addr);
          expect(a.restore(out)).toBe(text);
        }
  });

  it("works with no text around the run", () => {
    const [c, addr] = [CARDS[2], ADDRS[0]];
    const a = createAnonymizer(policy(), known);
    const out = a.apply(`${c}${addr}`);
    expect(out).toMatch(/^ANON_CARD_\d+ANON_IP_\d+$/);
    expect(a.restore(out)).toBe(`${c}${addr}`);
  });

  it("with IP off, the card gets its token and the address stays in clear", () => {
    for (const c of CARDS)
      for (const addr of ADDRS) {
        const a = createAnonymizer(policy(true, { IP: false }), known);
        const text = `a ${c}${addr} b`;
        const out = a.apply(text);
        expect(out, text).not.toContain(c);
        expect(out, text).toMatch(new RegExp(`^a ANON_CARD_\\d+\\D?${addr.replace(/\./g, "\\.")} b$`));
        expect(a.restore(out)).toBe(text);
      }
  });

  it("a seeded later call gives the same tokens and restores exactly", () => {
    const text = `a ${CARDS[3]}${ADDRS[1]} b`;
    const first = createAnonymizer(policy(), known);
    const out1 = first.apply(text);
    const later = createAnonymizer(policy(), { ...known, custom: first.discoveries() });
    const out2 = later.apply(text);
    expect(out2).toBe(out1);
    expect(later.restore(out2)).toBe(text);
  });

  it("a suppressed address stays verbatim, the card is masked, and restore is exact", () => {
    for (const pub of [true, false]) {
      const text = `a ${CARDS[2]}${ADDRS[0]} b`;
      const a = createAnonymizer(policy(pub), { ...known, suppressed: [ADDRS[0]] });
      const out = a.apply(text);
      expect(out).not.toContain(CARDS[2]);
      expect(out).toContain(ADDRS[0]);
      expect(a.restore(out)).toBe(text);
    }
  });

  it("a SID in front gets its REG token", () => {
    const text = `a S-1-5-21-1111-2222-3333-${CARDS[2]}${ADDRS[0]} b`;
    const a = createAnonymizer(policy(), known);
    const out = a.apply(text);
    expect(out).toMatch(/^a ANON_REG_\d+ANON_CARD_\d+ANON_IP_\d+ b$/);
    expect(a.restore(out)).toBe(text);
  });
});

describe("a bare run that reads both whole and split (#3072)", () => {
  /** A Luhn card of `len` digits whose run with `octet` glued after it also passes Luhn (a two-digit
   * first octet can never: appending "10" adds 2 to the Luhn sum). */
  function bothWays(len: number, octet: string): string {
    for (let n = 1; n < 1000; n++) {
      const c = withCheck("5" + String(n).padStart(len - 2, "3"));
      if (luhnOk(c + octet)) return c;
    }
    throw new Error("no fixture");
  }

  it("is masked whole as one card token, with IP on and off, and a seeded later call hides it too", () => {
    for (const c of [bothWays(13, "192"), bothWays(16, "192")]) {
      const text = `a ${c}${ADDRS[1]} b`;
      for (const over of [{}, { IP: false }]) {
        const a = createAnonymizer(policy(true, over), known);
        const out = a.apply(text);
        expect(out, text).toMatch(/^a ANON_CARD_\d+ b$/);
        expect(a.restore(out)).toBe(text);
        const later = createAnonymizer(policy(true, over), { ...known, custom: a.discoveries() });
        const again = later.apply(text);
        expect(again).toMatch(/^a ANON_CARD_\d+ b$/);
        expect(later.restore(again)).toBe(text);
      }
    }
  });
});

describe("bare runs that stay in clear (#3072 bounds)", () => {
  it("a long bare run before a public address is never cut (#3062)", () => {
    const a = createAnonymizer(policy(), known);
    const n = withCheck("4" + "1".repeat(17)) + "7";
    const text = `t ${n}${ip(".", 1, 2, 3).slice(1)} x`;
    expect(a.apply(text)).toBe(text);
  });

  it("a run starting with 1 or 2 (FILETIME-like), or failing its checksum, is left alone", () => {
    const bad = CARDS[2].slice(0, -1) + ((Number(CARDS[2].slice(-1)) + 1) % 10);
    for (const n of ["1334567890123456789", "2334567890123456789", bad]) {
      const a = createAnonymizer(policy(), known);
      const text = `a ${n}${ADDRS[0]} b`;
      expect(a.apply(text), text).toBe(text);
    }
  });
});
