import { describe, it, expect } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";

// #3093: with the EMAIL category off and USER on, a double-@ account on an internal domain
// (`<user>@<name>N@<domain>`) kept its lead names in clear. The account reader took the first "@" as
// an external account, left it as it was and moved past it, so the account behind the second "@" was
// read without its chain (or not at all). Every lead name is a user name now, fresh and seeded alike.
// Synthetic values only, built at runtime.

const at = (...parts: string[]) => parts.join("@");
const DOM = ["internal", "example"].join(".");

type Cats = Partial<AnonPolicy["categories"]>;
function policy(maskPublicIps: boolean, over: Cats = {}): AnonPolicy {
  return {
    enabled: true,
    redactSecrets: false,
    maskPublicIps,
    categories: {
      ...{ IP: true, EMAIL: false, USER: true, HOST: true, DOMAIN: true, PATH: true },
      ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
      ...over,
    },
  };
}
const KNOWN: KnownEntities = { hosts: [], accounts: [], internalDomains: [DOM] };

function apply(text: string, mask: boolean, seed?: string, over: Cats = {}) {
  let known = KNOWN;
  if (seed !== undefined) {
    const first = createAnonymizer(policy(mask, over), KNOWN);
    first.apply(seed);
    known = { ...KNOWN, custom: first.discoveries() };
  }
  const a = createAnonymizer(policy(mask, over), known);
  const out = a.apply(text);
  return { out, back: a.restore(out) };
}

describe.each([true, false])("a double-@ account with EMAIL off (#3093), maskPublicIps=%s", (mask) => {
  const chains: Array<[string, string[]]> = [
    [at("bob", "other.example15", DOM), ["bob", "other.example15"]],
    [at("alice", "bob", "other.example15", DOM), ["alice", "bob", "other.example15"]],
    [at("bob", "host15", DOM), ["bob", "host15"]],
    [at("bob", "other.example", DOM), ["bob", "other.example"]], // fail closed: an address in the chain too
  ];

  it.each(chains)("masks every lead name of %j, fresh and seeded", (chain, names) => {
    const text = `x ${chain} y`;
    const fresh = apply(text, mask);
    const runs = [
      fresh,
      ...[`ref ${DOM} end`, text, `a ${at("bob", DOM)} b`].map((s) => apply(text, mask, s)),
    ];
    for (const { out, back } of runs) {
      for (const n of names) expect(out).not.toContain(n);
      expect(out).not.toContain(DOM);
      expect(out).toMatch(/^x (?:ANON_USER_\d+@)+ANON_DOMAIN_\d+ y$/);
      expect(back).toBe(text);
    }
    expect(fresh.out.split("@")).toHaveLength(names.length + 1);
    expect(apply(text, mask, `ref ${DOM} end`).out).toBe(fresh.out); // the domain alone saved: the same text
  });

  it.each([
    [at("bob", "other.example15", `${DOM}5`), ["bob", "other.example15"]],
    [at("bob", "host15", `${DOM}5`), ["bob", "host15"]],
  ])("masks every lead name of %j with a digit glued after the domain", (chain, names) => {
    const text = `x ${chain} y`;
    const fresh = apply(text, mask);
    for (const { out, back } of [fresh, apply(text, mask, `ref ${DOM} end`), apply(text, mask, text)]) {
      for (const n of names) expect(out).not.toContain(n);
      expect(out).not.toContain(DOM);
      expect(out).toMatch(/^x (?:ANON_USER_\d+@)+ANON_DOMAIN_\d+·5 y$/);
      expect(back).toBe(text);
    }
    expect(apply(text, mask, `ref ${DOM} end`).out).toBe(fresh.out);
  });

  it("leaves the chain to the domain pass with USER off", () => {
    const text = `x ${at("bob", "other.example15", DOM)} y`;
    expect(apply(text, mask, undefined, { USER: false }).out).toBe(
      `x ${at("bob", "other.example15")}@ANON_DOMAIN_1 y`,
    );
  });

  it("leaves a chain on an external domain as it is", () => {
    const text = `x ${at("bob", "other.example15", "other.example")} y`;
    expect(apply(text, mask).out).toBe(text);
  });

  it("with EMAIL on the chain is still one e-mail token", () => {
    const text = `x ${at("bob", "other.example15", DOM)} y`;
    expect(apply(text, mask, undefined, { EMAIL: true }).out).toMatch(/^x ANON_EMAIL_\d+ y$/);
  });
});
