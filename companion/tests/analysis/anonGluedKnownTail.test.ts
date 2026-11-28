import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3116: a known internal domain or known host with a glued ISO date, an underscore or a dotted quad
// after it went out in clear: the #3093 glued tail took only a bare number, so `-`, `_` and `.` after the
// glued digits kept the strict guard. The glued address in a dotted quad gets its own IP/EXTIP token.
// Synthetic values only, built at runtime.

const DOM = ["internal", "example"].join(".");
const LAB = ["lab", "example"].join(".");
const HOST = `srv01.${DOM}`;
const DATE = ["2026", "11", "28"].join("-");
const STAMP = `${DATE}T10:00:00Z`;
const PRIV = ["10", "0", "0", "5"].join(".");
const PUB = ["8", "8", "8", "8"].join(".");
const CARD = ["4111", "1111", "1111", "1111"].join("");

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
const DOMAIN_KNOWN: KnownEntities = { hosts: [], accounts: [], internalDomains: [DOM, LAB] };
const HOST_KNOWN: KnownEntities = { hosts: [HOST], accounts: [], internalDomains: [DOM, LAB] };
const SETS: [string, KnownEntities][] = [
  ["domain known", DOMAIN_KNOWN],
  ["host known", HOST_KNOWN],
];

/** The fresh output, then calls seeded from the same text and from a plain mention of the values. */
function runs(text: string, mask: boolean, known: KnownEntities, over: Cats = {}) {
  const fresh = createAnonymizer(policy(mask, over), known);
  const out = fresh.apply(text);
  const all = [{ out, back: fresh.restore(out) }];
  for (const seed of [text, `ref ${HOST} ${DOM} ${LAB} end`]) {
    const first = createAnonymizer(policy(mask, over), known);
    first.apply(seed);
    const a = createAnonymizer(policy(mask, over), { ...known, custom: first.discoveries() });
    const o = a.apply(text);
    all.push({ out: o, back: a.restore(o) });
  }
  return all;
}

function expectMasked(out: string, back: string, text: string, hostKnown: boolean) {
  expect(out).not.toContain(DOM);
  expect(out).not.toContain(LAB);
  if (hostKnown) expect(out).not.toContain("srv01");
  expect(back).toBe(text);
}

describe.each([true, false])("a known domain or host with a glued tail (#3116), maskPublicIps=%s", (mask) => {
  describe.each(SETS)("%s", (_label, known) => {
    const hostKnown = known.hosts.length > 0;
    const token = hostKnown ? /ANON_HOST_\d+/ : /ANON_DOMAIN_\d+/;

    it.each([
      [`x ${HOST}${DATE} y`, DATE],
      [`x ${DOM}${DATE} y`, DATE],
      [`x ${HOST}${STAMP} y`, STAMP],
      [`x ${LAB}${STAMP} y`, STAMP],
    ])("item 1: masks the value in %j and keeps the date", (text, date) => {
      for (const { out, back } of runs(text, mask, known)) {
        expectMasked(out, back, text, hostKnown);
        expect(out).toMatch(text.includes(HOST) ? token : /ANON_DOMAIN_\d+/);
        expect(out).toContain(date);
      }
    });

    it("item 2: masks a domain with an underscore glued after it", () => {
      for (const text of [`x ${DOM}_5 y`, `x ${LAB}_5 y`]) {
        for (const { out, back } of runs(text, mask, known)) {
          expectMasked(out, back, text, hostKnown);
          expect(out).toMatch(/^x ANON_DOMAIN_\d+_5 y$/);
        }
      }
    });

    it("item 2: masks a host with an underscore glued after it", () => {
      const text = `x ${HOST}_5 y`;
      for (const { out, back } of runs(text, mask, known)) {
        expectMasked(out, back, text, hostKnown);
        expect(out).toMatch(hostKnown ? /^x ANON_HOST_\d+_5 y$/ : /^x srv01\.ANON_DOMAIN_\d+_5 y$/);
      }
    });

    it.each([`x ${DOM}${PRIV} y`, `x ${HOST}${PRIV} y`, `x ${LAB}${PRIV} y`])(
      "item 3: masks the value and the glued private address in %j",
      (text) => {
        for (const { out, back } of runs(text, mask, known)) {
          expectMasked(out, back, text, hostKnown);
          expect(out).not.toContain(PRIV);
          expect(out).toMatch(/ANON_IP_\d+/);
        }
      },
    );

    it("item 3: keeps the port after a glued address", () => {
      const text = `x ${DOM}${PRIV}:445 y`;
      for (const { out, back } of runs(text, mask, known)) {
        expectMasked(out, back, text, hostKnown);
        expect(out).not.toContain(PRIV);
        expect(out).toMatch(/^x ANON_DOMAIN_\d+ANON_IP_\d+:445 y$/);
      }
    });

    it("item 3: grades a glued public address as a standalone one", () => {
      const text = `x ${DOM}${PUB} y`;
      for (const { out, back } of runs(text, mask, known)) {
        expectMasked(out, back, text, hostKnown);
        expect(out).toMatch(/ANON_DOMAIN_\d+/);
        if (mask) {
          expect(out).not.toContain(PUB);
          expect(out).toMatch(/ANON_EXTIP_\d+/);
        } else {
          expect(out).toContain(PUB);
          expect(out).not.toMatch(/ANON_EXTIP_/);
        }
      }
    });

    it("item 4 (by design): masks the domain before a 32-digit run and keeps the run", () => {
      const text = `x ${DOM}${CARD}${CARD} y`;
      for (const { out, back } of runs(text, mask, known)) {
        expectMasked(out, back, text, hostKnown);
        expect(out).toMatch(/ANON_DOMAIN_\d+/);
        expect(out).toContain(`${CARD}${CARD}`);
      }
    });

    it.each([
      `x ${DOM}5.other.example y`,
      `x ${DOM}x y`,
      `x ${DOM}5-a y`,
      `x ${DOM}${PRIV}.other.example y`,
      `x ${DOM}${DATE}.x y`,
      `x ${DOM}${CARD}a y`,
    ])("keeps the #3093 guard: %j is unchanged", (text) => {
      for (const { out, back } of runs(text, mask, known)) {
        expect(out).toBe(text);
        expect(back).toBe(text);
      }
    });

    it.each([`x ${DOM}${DATE} y`, `x ${DOM}_5 y`, `x ${DOM}${PRIV} y`])(
      "leaves %j's domain alone with DOMAIN and HOST off",
      (text) => {
        for (const { out, back } of runs(text, mask, known, { DOMAIN: false, HOST: false })) {
          expect(out).toContain(DOM);
          expect(back).toBe(text);
        }
      },
    );
  });

  it("keeps the host guard: a longer name than a known host is unchanged", () => {
    const text = "x srv015 y";
    const known: KnownEntities = { hosts: ["srv01"], accounts: [], internalDomains: [DOM] };
    for (const { out, back } of runs(text, mask, known)) {
      expect(out).toBe(text);
      expect(back).toBe(text);
    }
  });
});
