import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3107: with the IP category on and public masking off, a custom value that is exactly a public IPv6
// address went out in clear: the address was set aside alone and then put back unmasked. A custom value
// that covers the whole address now wins over the public-masking policy, as it does for IPv4 and with
// IP off. A custom value strictly inside a public address is not changed here.
// Synthetic values only (documentation ranges), built at runtime.

const V6 = ["2001", "db8", "", "1"].join(":");
const MAPPED = "::ffff:" + [8, 8, 8, 8].join(".");
type Custom = NonNullable<KnownEntities["custom"]>;

function policy(mask: boolean, IP = true, secrets = false): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: secrets,
    maskPublicIps: mask,
    categories: {
      ...{ IP, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
    },
  };
}
const known = (custom: Custom): KnownEntities => ({ hosts: [], accounts: [], internalDomains: [], custom });
function call(input: string, p: AnonPolicy, custom: Custom) {
  const a = createAnonymizer(p, known(custom));
  const out = a.apply(input);
  return { out, back: a.restore(out), saved: a.discoveries() };
}
function both(input: string, p: AnonPolicy, custom: Custom) {
  const fresh = call(input, p, custom);
  return [fresh, call(input, p, [...custom, ...fresh.saved])];
}

describe("a custom value that is a public IPv6 address, public masking off (#3107)", () => {
  const shapes = (v: string) => [`x ${v} y`, `[${v}]:443`, `src=${v},`];
  describe.each(["IP", "OTHER", "HOST", "USER"] as const)("custom category %s", (category) => {
    for (const v of [V6, MAPPED])
      it.each(shapes(v))("masks %s, fresh and seeded", (input) => {
        for (const secrets of [false, true])
          for (const r of both(input, policy(false, true, secrets), [{ value: v, category }])) {
            expect(r.out).not.toContain(v);
            expect(r.back).toBe(input);
          }
      });
  });
  it("matches the custom value case-insensitively, as with the IP category off", () => {
    for (const r of both(`x ${V6.toUpperCase()} y`, policy(false), [{ value: V6, category: "OTHER" }])) {
      expect(r.out).toMatch(/^x ANON_OTHER_\d+ y$/);
      expect(r.back).toBe(`x ${V6.toUpperCase()} y`);
    }
  });
});

describe("unchanged around #3107", () => {
  it("an EXTIP custom value stays visible with public masking off (the redacted export's policy)", () => {
    expect(call(`x ${V6} y`, policy(false), [{ value: V6, category: "EXTIP" }]).out).toBe(`x ${V6} y`);
  });
  it("an address with no custom value stays visible with public masking off", () => {
    expect(call(`x ${V6} y`, policy(false), []).out).toBe(`x ${V6} y`);
  });
  it("an internal address equal to a custom value keeps its IP token", () => {
    expect(call("x fd00::5 y", policy(false), [{ value: "fd00::5", category: "HOST" }]).out).toBe(
      "x ANON_IP_1 y",
    );
  });
  it("public masking on still gives the EXTIP token", () => {
    expect(call(`x ${V6} y`, policy(true), [{ value: V6, category: "HOST" }]).out).toBe("x ANON_EXTIP_1 y");
  });
  it("the IP category off still masks it as the custom category", () => {
    expect(call(`x ${V6} y`, policy(false, false), [{ value: V6, category: "HOST" }]).out).toBe(
      "x ANON_HOST_1 y",
    );
  });
  it("a saved discovery never hides a public address: seeded equals fresh", () => {
    const input = `user ace logged in from ${["2001", "db8", "", "ace"].join(":")}`;
    const p = policy(false);
    const [fresh, seeded] = both(input, p, []);
    expect(seeded.out).toBe(fresh.out);
    expect(seeded.out).toContain(["2001", "db8", "", "ace"].join(":"));
  });
  it("a custom range still masks an address with a glued IPv4 tail whole", () => {
    const input = `x ${V6}192.168.1.5 y`;
    const range = [
      { value: ["2001", "db8", ":/32"].join(":"), category: "IP" as const, match: "pattern" as const },
    ];
    for (const r of both(input, policy(false), range)) {
      expect(r.out).toMatch(/^x ANON_IP_\d+ y$/);
      expect(r.back).toBe(input);
    }
  });
  it("a custom public IPv4 is masked with public masking off (control)", () => {
    const v4 = [8, 8, 8, 8].join(".");
    expect(call(`x ${v4} y`, policy(false), [{ value: v4, category: "HOST" }]).out).toBe("x ANON_HOST_1 y");
  });
});

// #3128: the scanner reads "<custom value>:10.0.0.5" as the address "<custom value>:10" with ".0.0.5"
// cut off. The custom value was only a prefix of that reading, so with masking off it went back in
// clear on a fresh call. It is the whole address before the ":", so it now gets its own token and the
// IPv4 address after the ":" is masked by the IPv4 pass. Only rows that would otherwise stay in clear
// change.
describe("a custom IPv6 value read as the head of a longer address, public masking off (#3128)", () => {
  const INNER = [10, 0, 0, 5].join(".");
  const shapes = [`x ${V6}:${INNER} y`, `x ${V6}:${INNER}:443 y`, `[${V6}:${INNER}]:443`];
  describe.each(["IP", "OTHER", "HOST"] as const)("custom category %s", (category) => {
    it.each(shapes)("masks %s, fresh and seeded", (input) => {
      for (const secrets of [false, true]) {
        const [fresh, seeded] = both(input, policy(false, true, secrets), [{ value: V6, category }]);
        for (const r of [fresh, seeded]) {
          expect(r.out).not.toContain(V6);
          expect(r.out).not.toContain(INNER);
          expect(r.out).not.toContain("2001");
          expect(r.back).toBe(input);
        }
        expect(fresh.out).toMatch(new RegExp(`ANON_${category}_\\d+:ANON_IP_\\d+`));
      }
    });
  });
  it("public masking on keeps the one EXTIP token", () => {
    for (const r of both(`x ${V6}:${INNER} y`, policy(true), [{ value: V6, category: "HOST" }]))
      expect(r.out).toBe("x ANON_EXTIP_1 y");
  });
  it("an internal address keeps its one IP token", () => {
    const custom = [{ value: "fd00::1", category: "HOST" as const }];
    for (const r of both(`x fd00::1:${INNER} y`, policy(false), custom)) expect(r.out).toBe("x ANON_IP_1 y");
  });
  it("with no custom value only the IPv4 address is masked, as before", () => {
    expect(call(`x ${V6}:${INNER} y`, policy(false), []).out).toBe(`x ${V6}:ANON_IP_1 y`);
  });
  it.each([`x ${V6}:abcd y`, `x ${V6}:10 y`])(
    "a custom value strictly inside a different public address is left as it was: %s",
    (input) => {
      expect(call(input, policy(false), [{ value: V6, category: "HOST" }]).out).toBe(input);
    },
  );
});
