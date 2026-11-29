import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3076: in a double-@ address (`<user>@<name>N@<domain>`) the e-mail and account readers failed at the
// first "@" and read only the address behind it, so `<user>@` went out in clear, seeded or not. And a
// `+<digits>` glued to `@<domain>` kept its "+" outside the token on a first-time call. Synthetic
// values only, built at runtime.

const at = (...parts: string[]) => parts.join("@");
const EXT = ["internal", "example"].join(".");
const DOM = ["corp", "local"].join(".");
const PHONE = ["+972", "501234567", "5"].join("");
const NANP = ["555", "010", "0123"].join("-");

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
const FRESH: KnownEntities = { hosts: [], accounts: [], internalDomains: [] };
const KNOWN: KnownEntities = { hosts: [], accounts: [], internalDomains: [DOM] };

/** The fresh output, then calls seeded from the same text and from each of `seeds`. */
function runs(text: string, mask: boolean, known: KnownEntities, seeds: string[] = [], over: Cats = {}) {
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

describe.each([true, false])("the local part of a double-@ address (#3076), maskPublicIps=%s", (mask) => {
  const middles = ["other.example15", "other.example1", "other.example1234", "other.ex4mple", "host15"];

  it.each(middles)("masks the whole address with the middle %j", (middle) => {
    const text = `x ${at("bob", middle, EXT)} y`;
    const all = runs(text, mask, FRESH, [`ref ${at("bob", "other.example")} end`]);
    expect(all[0].out).toMatch(/^x ANON_EMAIL_\d+ y$/);
    for (const { out, back } of all) {
      expect(out).not.toContain("bob");
      expect(out).not.toContain(middle);
      expect(back).toBe(text);
    }
  });

  it.each(middles)("masks the user on an internal domain with the middle %j", (middle) => {
    const text = `x ${at("bob", middle, DOM)} y`;
    for (const { out, back } of runs(text, mask, KNOWN, [`ref ${DOM} end`, `a ${at("jdoe", DOM)}1 b`])) {
      expect(out).not.toContain("bob");
      expect(out).not.toMatch(/ANON_USER_\d+@ANON_/);
      expect(back).toBe(text);
    }
  });

  it("masks every user of a triple chain", () => {
    const text = `x ${at("alice", "bob", "other.example15", EXT)} y`;
    for (const { out, back } of runs(text, mask, FRESH)) {
      expect(out).not.toContain("alice");
      expect(out).not.toContain("bob");
      expect(back).toBe(text);
    }
  });

  it("masks a double-@ address with a phone glued after its TLD", () => {
    const text = `x ${at("bob", "other.example15", EXT)}${NANP} y`;
    for (const { out, back } of runs(text, mask, FRESH, [`x ${NANP} y`])) {
      expect(out).not.toContain("bob");
      expect(out).not.toContain("0123");
      expect(back).toBe(text);
    }
  });

  it("keeps the readings of a first half that is a whole address", () => {
    const text = `x ${at("bob", "other.example", EXT)} y`;
    expect(runs(text, mask, FRESH)[0].out).toMatch(/^x ANON_EMAIL_\d+@internal\.example y$/);
    const known = runs(text, mask, KNOWN);
    for (const { back } of known) expect(back).toBe(text);
  });

  it("keeps the account reading behind the second @ with EMAIL off", () => {
    const text = `x ${at("bob", "host15", DOM)} y`;
    for (const { out, back } of runs(text, mask, KNOWN, [], { EMAIL: false })) {
      expect(out).not.toContain(DOM);
      expect(out).not.toContain("host15");
      expect(back).toBe(text);
    }
  });

  it("keeps the account reading behind a chain no e-mail pattern reads, EMAIL on", () => {
    const odd = ["corp", "1lan"].join("."); // a TLD with a digit: the e-mail patterns never read it
    const text = `x ${at("bob", "host15", odd)} y`;
    const known = { ...KNOWN, internalDomains: [odd] };
    for (const { out, back } of runs(text, mask, known)) {
      expect(out).not.toContain("host15");
      expect(out).not.toContain(odd);
      expect(back).toBe(text);
    }
  });
});

describe.each([true, false])("a + glued before @<domain> (#3076), maskPublicIps=%s", (mask) => {
  it.each([
    ["line start, unknown domain", `${at(PHONE, EXT)}`, FRESH],
    ["after a space, unknown domain", `x ${at(PHONE, EXT)} y`, FRESH],
    ["line start, internal domain", `${at(PHONE, DOM)}`, KNOWN],
    ["after a space, internal domain", `x ${at(PHONE, DOM)} y`, KNOWN],
  ])("keeps the + inside the token (%s)", (_l, text, known) => {
    for (const phone of [true, false])
      for (const { out, back } of runs(text, mask, known, [], { PHONE: phone })) {
        expect(out).not.toContain("+");
        expect(out).not.toMatch(/\d{4}/);
        expect(out).not.toContain(EXT);
        expect(out).not.toContain(DOM);
        expect(back).toBe(text);
      }
  });

  it("keeps an address whose local part holds a + as one token", () => {
    const text = `x ${at(`a${PHONE}`, EXT)} y`;
    expect(runs(text, mask, FRESH)[0].out).toMatch(/^x ANON_EMAIL_\d+ y$/);
  });

  it("leaves a + before a letter outside the token", () => {
    const text = `x ${at("+bob", EXT)} y`;
    const all = runs(text, mask, FRESH);
    expect(all[0].out).toMatch(/^x \+ANON_EMAIL_\d+ y$/);
    for (const { back } of all) expect(back).toBe(text);
  });
});
