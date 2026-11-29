import { describe, it, expect } from "vitest";
import {
  createAnonymizer,
  deriveKnownEntities,
  type AnonPolicy,
  type KnownEntities,
} from "../../src/analysis/anonymize.js";
import { emptyState } from "../../src/analysis/stateTypes.js";

// #3079: an address with a long number glued after its TLD, a phone glued after a learned username
// with the USER category off, and a phone glued after an IP token went out in clear. Each value gets
// its own token, on a fresh and on a seeded call, and restores exactly. Synthetic values only, built
// at runtime.

const AT = "@";
const EXT = ["internal", "example"].join(".");
const DOM = ["corp", "local"].join(".");
const NANP = ["555", "010", "0123"];
const E164 = ["+1", "555", "0100123"].join("");
const IL = ["050", "1234567"].join("");
const NATID = ["1234", "56782"].join("");
const CARD = ["4111", "1111", "1111", "1111"].join("");
const USER = ["some", "user"].join("");
// Saves the qualifier `Corp` alone: a seeded call meets `<user>@ANON_DOMAIN_n.<tld><number>` (#3069).
const QUALIFIER = "a Corp\\zed x";
const TLD = DOM.split(".")[1];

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
const BASE: KnownEntities = { hosts: [], accounts: [], internalDomains: [DOM] };

/** The fresh output, then the output of calls seeded three ways: the same text, `alone`, `tail`. */
function runs(text: string, mask: boolean, seeds: string[], over: Cats = {}, known = BASE) {
  const fresh = createAnonymizer(policy(mask, over), known);
  const out = fresh.apply(text);
  const all = [{ out, back: fresh.restore(out) }];
  for (const seed of [text, ...seeds]) {
    const first = createAnonymizer(policy(mask, over), known);
    first.apply(seed);
    const a = createAnonymizer(policy(mask, over), { ...known, custom: first.discoveries() });
    const o = a.apply(text);
    all.push({ out: o, back: a.restore(o) });
  }
  return all;
}

function expectMasked(text: string, mask: boolean, secrets: string[], seeds: string[], over: Cats = {}) {
  for (const { out, back } of runs(text, mask, seeds, over)) {
    for (const s of secrets) expect(out, out).not.toContain(s);
    expect(back).toBe(text);
  }
}

describe.each([true, false])("a long number glued after an address (#3079), maskPublicIps=%s", (mask) => {
  const addr = `bob${AT}${EXT}`;
  const internal = `bob${AT}${DOM}`;

  it.each(["-", ".", " "])("masks the address and a NANP phone joined by %j", (sep) => {
    const tail = NANP.join(sep);
    const text = `x ${addr}${tail} y`;
    expectMasked(text, mask, ["bob", EXT, NANP[0], NANP[2]], [`x ${addr} y`, `x ${tail} y`]);
    expect(runs(text, mask, [])[0].out).toMatch(/^x ANON_EMAIL_\d+.?ANON_PHONE_\d+ y$/u);
  });

  it("masks the address and an Israeli phone", () => {
    const text = `x ${addr}${IL} y`;
    expectMasked(text, mask, ["bob", EXT, IL.slice(3)], [`x ${addr} y`, `x ${IL} y`]);
  });

  it("masks the address and keeps a bare ten-digit run as it is", () => {
    const digits = NANP.join("");
    for (const a of [addr, internal]) {
      const text = `x ${a}${digits} y`;
      expectMasked(text, mask, ["bob", EXT, DOM], [`x ${a} y`]);
      expect(runs(text, mask, [])[0].out).toContain(digits);
    }
  });

  it("masks an internal address and a national ID glued to it", () => {
    const text = `zed${AT}${DOM}${NATID}|x`;
    expectMasked(text, mask, ["zed", TLD, NATID], [`a zed${AT}${DOM} b`, `a ${NATID} b`, QUALIFIER]);
  });

  it("masks an internal address and a card glued to it", () => {
    const text = `zed${AT}${DOM}${CARD} x`;
    const seeds = [`a zed${AT}${DOM} b`, `a ${CARD} b`, QUALIFIER];
    expectMasked(text, mask, ["zed", TLD, CARD.slice(4, 12)], seeds);
  });

  it.each([
    ["a NANP phone", NANP.join("-"), [NANP[0], NANP[2]]],
    ["a spaced NANP phone", NANP.join(" "), [NANP[0], NANP[2]]],
    ["a national ID", NATID, [NATID]],
    ["a bare ten-digit run", NANP.join(""), []],
  ])("masks an internal account with %s glued on, EMAIL off or the domain saved", (_l, tail, parts) => {
    const text = `x ${internal}${tail} y`;
    const seeds = [`ref ${DOM} end`, `x ${internal} y`, `x ${tail} y`, QUALIFIER];
    expectMasked(text, mask, ["bob", TLD, ...parts], seeds, { EMAIL: false });
    expectMasked(text, mask, ["bob", TLD, ...parts], seeds);
  });

  it("masks the phone with its category gate: PHONE off keeps it, the address is still masked", () => {
    const text = `x ${addr}${NANP.join("-")} y`;
    expectMasked(text, mask, ["bob", EXT], [], { PHONE: false });
  });
});

describe.each([true, false])(
  "a phone glued after a learned name, USER off (#3079), maskPublicIps=%s",
  (mask) => {
    const s = emptyState("c1");
    s.forensicTimeline = [
      {
        id: "e1",
        timestamp: "2026-01-01T00:00:00Z",
        description: `Logon by CORP\\${USER} from ws01`,
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
      },
    ];
    const known = { ...deriveKnownEntities(s), internalDomains: [DOM] };
    const off = { USER: false };

    it.each([
      ["the bare name", `x ${USER}${E164} y`, new RegExp(`^x ${USER}ANON_PHONE_\\d+ y$`)],
      ["a qualified name", `x CORP\\${USER}${E164} y`, new RegExp(`\\\\${USER}ANON_PHONE_\\d+ y$`)],
    ])("masks the phone after %s and keeps the name (its category is off)", (_l, text, shape) => {
      const all = runs(text, mask, [`a ${E164} b`], off, known);
      expect(all[0].out).toMatch(shape);
      for (const { out, back } of all) {
        expect(out).not.toContain(E164.slice(1));
        expect(back).toBe(text);
      }
    });

    it.each([
      `x x${USER}${E164} y`,
      `x ${USER}.dll${E164} y`,
      `x kernel32.dll${["+", "1245184"].join("")} y`,
      `x 1.0.0${["+", "20130313144700"].join("")} y`,
    ])("leaves a + after a word that is not a learned name as it is: %j", (text) => {
      const a = createAnonymizer(policy(mask, off), known);
      expect(a.apply(text)).toBe(text);
    });
  },
);

describe.each([true, false])("a phone glued after an IP token (#3079), maskPublicIps=%s", (mask) => {
  const ips = [["10", "0", "0", "5"].join("."), ["fd00", "", "1"].join(":")];
  if (mask) ips.push(["8", "8", "8", "8"].join("."));
  it.each(ips)("masks the phone after %s", (ip) => {
    const text = `x ${ip}${E164} y`;
    const all = runs(text, mask, [`a ${ip} b`, `a ${E164} b`]);
    expect(all[0].out).toMatch(/^x ANON_(?:EXT)?IP_\d+ANON_PHONE_\d+ y$/);
    for (const { out, back } of all) {
      expect(out).not.toContain(E164.slice(1));
      expect(back).toBe(text);
    }
    const fresh = createAnonymizer(policy(mask), BASE);
    fresh.apply(text);
    expect(fresh.pairs().some((p) => p.token.startsWith("ANON_PHONE_") && p.value === E164)).toBe(true);
  });
});
