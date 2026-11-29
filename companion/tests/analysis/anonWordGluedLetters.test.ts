import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3128: an IPv4 address glued after a word and followed by letters ("ab" + address + "abc") went out
// whole in clear under both public-masking settings: the word-glued reader refused any word character
// after the address. Letters may now follow; a digit, "_" or ".digit" still may not. The address is
// graded as a standalone address: an internal one always, a public one only with public masking on.
// Synthetic values only (private and documentation ranges), built at runtime.

const NONE: KnownEntities = { hosts: [], accounts: [], internalDomains: [] };
const dotted = (...parts: number[]) => parts.join(".");
const INNER = dotted(10, 0, 0, 5);
const LAN = dotted(192, 168, 1, 5);
const MID = dotted(172, 16, 0, 9);
const PUB = dotted(8, 8, 8, 8);
const CLEAR = /10\.0\.0|192\.168|172\.16/;

function policy(maskPublicIps: boolean): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: true,
    maskPublicIps,
    categories: {
      ...{ IP: true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
    },
  };
}
function call(input: string, p: AnonPolicy, known: KnownEntities = NONE) {
  const a = createAnonymizer(p, known);
  const out = a.apply(input);
  return { out, back: a.restore(out), saved: a.discoveries() };
}
/** A fresh call, then a call seeded with the fresh call's own discoveries. */
function both(input: string, p: AnonPolicy) {
  const fresh = call(input, p);
  return [fresh, call(input, p, { ...NONE, custom: fresh.saved })];
}

describe("an IPv4 address glued between a word and letters (#3128)", () => {
  const masked: Array<[string, string]> = [
    [`x ab${LAN}.7abc y`, "x abANON_IP_1abc y"],
    [`x ab${INNER}abc y`, "x abANON_IP_1abc y"],
    [`x srv${INNER}ms y`, "x srvANON_IP_1ms y"],
    [`x ab${MID}abc y`, "x abANON_IP_1abc y"],
    [`x ab${INNER}x y`, "x abANON_IP_1x y"],
    [`x ab${INNER}.6x y`, "x abANON_IP_1x y"],
    [`x ab${INNER}.7.8abc y`, "x abANON_IP_1abc y"],
  ];
  describe.each([false, true])("public masking %s", (mask) => {
    it.each(masked)("masks %s, fresh and seeded", (input, want) => {
      for (const r of both(input, policy(mask))) {
        expect(r.out).toBe(want);
        expect(r.out).not.toMatch(CLEAR);
        expect(r.back).toBe(input);
      }
    });
  });

  it("grades a public address as a standalone one: masked only with public masking on", () => {
    const input = `x ab${PUB}abc y`;
    for (const r of both(input, policy(true))) {
      expect(r.out).toBe("x abANON_EXTIP_1abc y");
      expect(r.back).toBe(input);
    }
    for (const r of both(input, policy(false))) expect(r.out).toBe(input);
  });
});

describe("unchanged around #3128", () => {
  it.each([false, true])("an underscore after the address still stops the reader (mask %s)", (mask) => {
    const input = `x ab${INNER}_ y`;
    expect(call(input, policy(mask)).out).toBe(input);
  });
  it.each([false, true])("digits glued on the last part are still masked with it (mask %s)", (mask) => {
    const input = `x ab${INNER}5 y`;
    const r = call(input, policy(mask));
    expect(r.out).toBe("x abANON_IP_1 y");
    expect(r.back).toBe(input);
  });
  it.each([false, true])("a FILETIME-sized first number is still left as it is (mask %s)", (mask) => {
    const input = `x 133400000000000000.${dotted(1, 2, 3)} y`;
    expect(call(input, policy(mask)).out).toBe(input);
  });
});
