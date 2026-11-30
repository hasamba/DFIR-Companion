import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3127 item 4: a known internal domain or host after a glued "_" went out in clear. The lead guard refused
// any word character, "_" included, so a PingCastle report name (`ad_hc_<domain>.xml`) or a collection
// archive (`<HOST>_<domain>.zip`) kept the domain. A "_" is never part of a hostname label, so it is a
// separator on the lead side as #3116 made it on the tail side. A letter or digit still blocks the match.
// Synthetic values only, built at runtime.

const DOM = ["internal", "example"].join(".");
const HOST = `dc01.${DOM}`;
const USER = ["b", "o", "b"].join("");

function policy(maskPublicIps: boolean): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: false,
    maskPublicIps,
    categories: {
      ...{ IP: true, EMAIL: true, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
    },
  };
}
const DOMAIN_KNOWN: KnownEntities = { hosts: [], accounts: [], internalDomains: [DOM] };
const SAVED_DOMAIN: KnownEntities = {
  hosts: [],
  accounts: [],
  internalDomains: [],
  custom: [{ value: DOM, category: "DOMAIN" }],
};

/** The fresh output, then a call seeded with the first call's discoveries. */
function runs(text: string, mask: boolean, known: KnownEntities) {
  const fresh = createAnonymizer(policy(mask), known);
  const out = fresh.apply(text);
  const seeded = createAnonymizer(policy(mask), {
    ...known,
    custom: [...(known.custom ?? []), ...fresh.discoveries()],
  });
  const o = seeded.apply(text);
  return [
    { out, back: fresh.restore(out) },
    { out: o, back: seeded.restore(o) },
  ];
}

describe.each([true, false])("a known domain after a glued underscore (#3127), maskPublicIps=%s", (mask) => {
  describe.each([
    ["internal domain", DOMAIN_KNOWN],
    ["saved custom DOMAIN", SAVED_DOMAIN],
  ] as const)("%s", (_label, known) => {
    it.each([
      [`x ad_hc_${DOM}.xml y`, /^x ad_hc_ANON_DOMAIN_\d+\.xml y$/],
      [`x ad_hc_${DOM}.html y`, /^x ad_hc_ANON_DOMAIN_\d+\.html y$/],
      [`x my_${DOM}_5 y`, /^x my_ANON_DOMAIN_\d+_5 y$/],
      [`x svc_${DOM} y`, /^x svc_ANON_DOMAIN_\d+ y$/],
      [`x ${DOM}_${DOM} y`, /^x (ANON_DOMAIN_\d+)_\1 y$/],
    ])("masks the domain in %j", (text, shape) => {
      for (const { out, back } of runs(text, mask, known)) {
        expect(out).not.toContain(DOM);
        expect(out).toMatch(shape);
        expect(back).toBe(text);
      }
    });

    it("masks the domain in a collection archive path", () => {
      const text = `x C:\\kape\\DC01_${DOM}.zip y`;
      for (const { out, back } of runs(text, mask, known)) {
        expect(out).not.toContain(DOM);
        expect(out).toMatch(/ANON_DOMAIN_\d+\.zip/);
        expect(back).toBe(text);
      }
    });

    it.each([`x big${DOM} y`, `x 5${DOM} y`])(
      "keeps the letter/digit lead guard: %j is unchanged",
      (text) => {
        for (const { out, back } of runs(text, mask, known)) {
          expect(out).toBe(text);
          expect(back).toBe(text);
        }
      },
    );
  });

  it("masks a known host after an underscore as one HOST token", () => {
    const text = `x ws_${HOST} y`;
    const known: KnownEntities = { hosts: [HOST], accounts: [], internalDomains: [DOM] };
    for (const { out, back } of runs(text, mask, known)) {
      expect(out).toMatch(/^x ws_ANON_HOST_\d+ y$/);
      expect(back).toBe(text);
    }
  });

  it("keeps a known user name after an underscore unchanged", () => {
    const text = `x my_${USER} y`;
    const known: KnownEntities = { hosts: [], accounts: [USER], internalDomains: [DOM] };
    for (const { out, back } of runs(text, mask, known)) {
      expect(out).toBe(text);
      expect(back).toBe(text);
    }
  });
});
