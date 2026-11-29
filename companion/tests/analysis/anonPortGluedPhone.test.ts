import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3094: a "+<phone>" glued after an address token followed by a port, after a bracketed IPv6 with a
// port, or after a raw dotted quad the policy leaves in clear, went to the AI in clear. Each case runs
// fresh and seeded, restores exactly, and the seeded call never masks less than the fresh one.
// Synthetic values only, built at runtime.

const PHONE = ["+1", "555", "0100123"].join("");
const PHONE_IL = ["+972", "50", "1234567"].join("");
const PRIV = ["10", "0", "0", "5"].join(".");
const PUB = ["8", "8", "8", "8"].join(".");
const V6 = ["fd00", "", "1"].join(":");
const HOST = ["srv", "01"].join("");
const DOM = ["corp", "local"].join(".");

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
const KNOWN: KnownEntities = { hosts: [HOST], accounts: [], internalDomains: [DOM] };

const tokens = (s: string) => (s.match(/ANON_[A-Z]+_\d+/g) ?? []).length;

/** The fresh output, then the output of a call seeded with the first call's discoveries. */
function runs(text: string, mask: boolean, over: Cats = {}) {
  const fresh = createAnonymizer(policy(mask, over), KNOWN);
  const out = fresh.apply(text);
  const seeder = createAnonymizer(policy(mask, over), KNOWN);
  seeder.apply(text);
  const seeded = createAnonymizer(policy(mask, over), { ...KNOWN, custom: seeder.discoveries() });
  const sOut = seeded.apply(text);
  return [
    { out, back: fresh.restore(out) },
    { out: sOut, back: seeded.restore(sOut) },
  ];
}

/** The phone is hidden on both calls, both restore exactly, and the seeded call hides no less. */
function expectPhoneMasked(text: string, mask: boolean, shape: RegExp, phone = PHONE, over: Cats = {}) {
  const [fresh, seeded] = runs(text, mask, over);
  for (const { out, back } of [fresh, seeded]) {
    expect(out, out).not.toContain(phone.slice(1));
    expect(out, out).toMatch(shape);
    expect(back).toBe(text);
  }
  expect(tokens(seeded.out)).toBeGreaterThanOrEqual(tokens(fresh.out));
}

function expectUnchanged(text: string, mask: boolean, over: Cats = {}) {
  for (const { out, back } of runs(text, mask, over)) {
    expect(out).toBe(text);
    expect(back).toBe(text);
  }
}

describe.each([true, false])("a phone glued after a token and a port (#3094), maskPublicIps=%s", (mask) => {
  it("masks the phone after a private IP token with a port", () => {
    expectPhoneMasked(`x ${PRIV}:443${PHONE} y`, mask, /^x ANON_IP_\d+:443ANON_PHONE_\d+ y$/u);
  });

  it("masks a longer phone after a private IP token with another port", () => {
    expectPhoneMasked(`x ${PRIV}:8080${PHONE_IL} y`, mask, /^x ANON_IP_\d+:8080ANON_PHONE_\d+ y$/u, PHONE_IL);
  });

  it("masks the phone after a bracketed IPv6 token with a port", () => {
    expectPhoneMasked(`x [${V6}]:443${PHONE} y`, mask, /^x \[ANON_IP_\d+\]:443ANON_PHONE_\d+ y$/u);
  });

  it("masks the phone after a host token with a port", () => {
    expectPhoneMasked(`x ${HOST}:443${PHONE} y`, mask, /^x ANON_HOST_\d+:443ANON_PHONE_\d+ y$/u);
  });

  it("masks the phone after a host and domain with a port", () => {
    expectPhoneMasked(`x ${HOST}.${DOM}:443${PHONE} y`, mask, /:443ANON_PHONE_\d+ y$/u);
  });
});

describe("a phone glued after a public IP (#3094)", () => {
  it("masks the phone after a public IP token with a port (masking on)", () => {
    expectPhoneMasked(`x ${PUB}:443${PHONE} y`, true, /^x ANON_EXTIP_\d+:443ANON_PHONE_\d+ y$/u);
  });

  it("masks the phone after a raw public quad left in clear (masking off)", () => {
    expectPhoneMasked(`x ${PUB}${PHONE} y`, false, new RegExp(`^x ${PUB}ANON_PHONE_\\d+ y$`, "u"));
  });

  it("masks the phone after a raw public quad and port left in clear (masking off)", () => {
    expectPhoneMasked(`x ${PUB}:443${PHONE} y`, false, new RegExp(`^x ${PUB}:443ANON_PHONE_\\d+ y$`, "u"));
  });
});

describe.each([true, false])(
  "a phone glued after an address with IP off (#3094), maskPublicIps=%s",
  (mask) => {
    const off: Cats = { IP: false };

    it("masks the phone after a raw private quad", () => {
      expectPhoneMasked(
        `x ${PRIV}${PHONE} y`,
        mask,
        new RegExp(`^x ${PRIV}ANON_PHONE_\\d+ y$`, "u"),
        PHONE,
        off,
      );
    });

    it("masks the phone after a raw private quad and port", () => {
      const shape = new RegExp(`^x ${PRIV}:443ANON_PHONE_\\d+ y$`, "u");
      expectPhoneMasked(`x ${PRIV}:443${PHONE} y`, mask, shape, PHONE, off);
    });

    it("masks the phone after a raw bracketed IPv6 and port", () => {
      const shape = new RegExp(`^x \\[${V6}\\]:443ANON_PHONE_\\d+ y$`, "u");
      expectPhoneMasked(`x [${V6}]:443${PHONE} y`, mask, shape, PHONE, off);
    });
  },
);

describe.each([true, false])("what stays unchanged (#3094), maskPublicIps=%s", (mask) => {
  it.each([
    ["a module offset", `x ${["kernel32", "dll"].join(".")}+1245184 y`],
    ["a three-part version build stamp", `x ${["1", "0", "0"].join(".")}+20130313144700 y`],
    ["a dotted run with a non-octet part", `x ${["10", "0", "19041", "1"].join(".")}+2023010112 y`],
    ["an array index with a colon", "x arr[5]:10+1234567 y"],
    ["a two-digit array index with a colon", "x arr[10]:10+1234567 y"],
  ])("leaves %s alone", (_label, text) => {
    expectUnchanged(text, mask);
  });

  // With masking on the glued IPv4 reader already tokenizes this run (pre-existing), so only mask off.
  it.runIf(!mask)("leaves a five-part dotted run alone", () => {
    expectUnchanged(`x ${["1", "2", "3", "4", "5"].join(".")}+2023010112 y`, mask);
  });

  it("leaves the phone alone with PHONE off", () => {
    for (const { out, back } of runs(`x ${PUB}:443${PHONE} y`, mask, { PHONE: false })) {
      expect(out).toContain(PHONE);
      expect(back).toBe(`x ${PUB}:443${PHONE} y`);
    }
  });

  // Item 3 of #3094 (not reproduced): a whole phone glued into an IPv6 is fully masked.
  it("masks a whole phone glued in front of an IPv6", () => {
    const text = `x ${PHONE}::1 y`;
    for (const { out, back } of runs(text, mask)) {
      expect(out).not.toContain(PHONE.slice(1));
      expect(back).toBe(text);
    }
  });
});
