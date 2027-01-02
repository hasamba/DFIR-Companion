// GUARDRAIL: every masking setting does what it says, over every line of anonCarriers.ts.
//   one category off   the values of every OTHER category, and every password, are still masked
//   public addresses   masked when public masking is on; left exactly as written when it is off
//   custom entries     an analyst's own value is masked whatever the public rule says, also when two
//                      entries overlap or one is a pattern or a range
//   removed values     a value the analyst removed from masking is left alone
//
// OPEN lists what fails today. It may only shrink.
import { describe, expect, it } from "vitest";
import { createAnonymizer, type AnonPolicy, type KnownEntities } from "../../src/analysis/anonymize.js";
import { POLICY, seededRandom } from "./anonymizerFuzzCases.js";
import {
  CARRIERS,
  decoded,
  generateLines,
  knownFromCase,
  render,
  VALUES,
  type Line,
  type Value,
  type ValueType,
} from "./anonCarriers.js";

type Category = keyof AnonPolicy["categories"];

/** The switches under which a value of each type may be masked: with one of them off, it may show. */
const SWITCHES: Readonly<Record<ValueType, readonly Category[]>> = {
  user: ["USER"],
  account: ["USER"],
  email: ["EMAIL", "USER", "DOMAIN"],
  host: ["HOST"],
  fqdn: ["HOST", "DOMAIN"],
  ip: ["IP"],
  ipv6: ["IP"],
  phone: ["PHONE"],
  sid: ["USER", "REG"],
  winpath: ["PATH", "USER"],
  nixpath: ["PATH", "USER"],
  password: [],
  apikey: [],
};

// Assigned public addresses (resolvers), not documentation ranges.
const PUBLIC: Readonly<Record<"ip" | "ipv6", readonly string[]>> = {
  ip: ["8.8.4.4", "9.9.9.9"],
  ipv6: ["2606:4700:4700::1111", "2001:4860:4860::8888"],
};

const KNOWN = knownFromCase();
const LINES = generateLines(seededRandom(20270102));
const read = (text: string): string => decoded(text).toLowerCase();
const masked = (text: string, policy: AnonPolicy, known: KnownEntities = KNOWN): string =>
  createAnonymizer(policy, known).apply(text);
const shows = (out: string, value: Value): boolean =>
  value.parts.some((p) => read(out).includes(p.toLowerCase()));

/** Every carrier slot that takes an address, with a public address in it. */
const publicLines = (): { line: Line; address: string }[] =>
  CARRIERS.flatMap((carrier) =>
    Object.entries(carrier.slots).flatMap(([slot, types]) =>
      (["ip", "ipv6"] as const)
        .filter((type) => types.includes(type))
        .flatMap((type) =>
          PUBLIC[type].map((address) => {
            const pick = Object.fromEntries(
              Object.entries(carrier.slots).map(([name, allowed]) => [
                name,
                { type: allowed[0], value: VALUES[allowed[0]][0] },
              ]),
            );
            pick[slot] = { type, value: { text: address, parts: [address] } };
            return { line: render(carrier, pick), address };
          }),
        ),
    ),
  );

/** Failures by "law|carrier|type" (the setting is in the law), the first input and output of each. */
type Found = Map<string, string>;
const note = (found: Found, key: string, line: string, out: string): void => {
  if (!found.has(key)) found.set(key, `in  ${line}\n  out ${out}`);
};

const OPEN: readonly string[] = [
  // The phone detector matches the number without its country code, which is not the removed text.
  "removed|phone",
];

const holds = (law: string, found: Found): void => {
  expect(
    [...found].filter(([key]) => !OPEN.includes(key)).map(([key, detail]) => `${key}\n  ${detail}`),
  ).toEqual([]);
  expect(OPEN.filter((key) => key.startsWith(`${law}|`) && !found.has(key))).toEqual([]);
};

describe("masking settings", () => {
  it("has a rule here for every category switch and every kind of value", () => {
    const named = new Set(Object.values(SWITCHES).flat());
    expect([...named].filter((c) => !(c in POLICY.categories))).toEqual([]);
    expect(Object.keys(VALUES).filter((t) => !(t in SWITCHES))).toEqual([]);
  });

  it("keeps masking everything else with any one category off", () => {
    const found: Found = new Map();
    // What leaks with everything on is anonCarrierLaws' question.
    const clean = LINES.flatMap((line) => {
      const out = masked(line.text, POLICY);
      return [{ line, placed: line.placed.filter((p) => !shows(out, p.value)) }];
    });
    for (const off of Object.keys(POLICY.categories) as Category[]) {
      const policy = { ...POLICY, categories: { ...POLICY.categories, [off]: false } };
      for (const { line, placed } of clean) {
        const held = placed.filter((p) => !SWITCHES[p.type].includes(off));
        if (!held.length) continue;
        const out = masked(line.text, policy);
        for (const { type, value } of held)
          if (shows(out, value)) note(found, `off-${off}|${line.carrier.id}|${type}`, line.text, out);
      }
    }
    holds("off", found);
  }, 60_000);

  it("masks a public address when public masking is on, and leaves it when it is off", () => {
    const found: Found = new Map();
    const lines = publicLines();
    expect(lines.length).toBeGreaterThan(20);
    for (const { line, address } of lines) {
      const on = masked(line.text, POLICY);
      if (read(on).includes(address)) note(found, `public-on|${line.carrier.id}|${address}`, line.text, on);
      const off = masked(line.text, { ...POLICY, maskPublicIps: false });
      if (!read(off).includes(address))
        note(found, `public-off|${line.carrier.id}|${address}`, line.text, off);
    }
    holds("public-on", found);
    holds("public-off", found);
  }, 60_000);

  it("masks an analyst's own value whatever the public rule says", () => {
    const found: Found = new Map();
    const own = (value: string, match?: "pattern") => ({
      value,
      category: "OTHER" as const,
      ...(match ? { match } : {}),
    });
    const values = [
      ...Object.values(PUBLIC).flat(),
      "files.attacker.example",
      "Project Nightfall",
      ...Object.values(VALUES).map((v) => v[0].text),
    ];
    const forms = (v: string): string[] => [
      v,
      `connected to ${v} at 03:14`,
      `{"target":${JSON.stringify(v)}}`,
      `https://${v}/upload`,
      v.includes("::") ? `[${v}]:8443` : `${v}:8443`,
    ];
    for (const maskPublicIps of [true, false]) {
      const policy = { ...POLICY, maskPublicIps };
      for (const value of values)
        for (const [i, line] of forms(value).entries()) {
          const out = masked(line, policy, { ...KNOWN, custom: [own(value)] });
          if (read(out).includes(read(value)))
            note(found, `custom|public-${maskPublicIps}|${i} ${value}`, line, out);
        }
      for (const [pattern, value] of [
        ["8.8.4.0/24", "8.8.4.4"],
        ["*.attacker.example", "files.attacker.example"],
        ["Project *", "Project Nightfall"],
      ]) {
        const line = `connected to ${value} at 03:14`;
        const range = {
          ...own(pattern, "pattern"),
          category: pattern.includes("/") ? ("IP" as const) : ("OTHER" as const),
        };
        const out = masked(line, policy, { ...KNOWN, custom: [range] });
        if (read(out).includes(read(value)))
          note(found, `custom|public-${maskPublicIps}|${pattern}`, line, out);
      }
    }
    holds("custom", found);
  }, 60_000);

  it("leaves no part of two overlapping entries, exact or pattern", () => {
    const found: Found = new Map();
    const line = "copy from kestrel-vault-07.bin done";
    const entries = [
      ["kestrel-vault", "vault-07"],
      ["kestrel-*", "vault-07"],
      ["kestrel-vault", "vault-*"],
    ];
    for (const pair of entries) {
      const custom = pair.map((value) => ({
        value,
        category: "OTHER" as const,
        ...(value.includes("*") ? { match: "pattern" as const } : {}),
      }));
      const out = masked(line, POLICY, { ...KNOWN, custom });
      if (/kestrel|vault|07/.test(out.replace(/ANON_\w+_\d+/g, "")))
        note(found, `overlap|${pair.join("+")}`, line, out);
    }
    holds("overlap", found);
  });

  // Masking off is the callers' switch, not the anonymizer's: anonExits.test.ts runs it.
  it("leaves a removed value alone", () => {
    const found: Found = new Map();
    for (const [type, [value]] of Object.entries(VALUES) as [ValueType, readonly Value[]][]) {
      const line = `seen: ${value.text} here`;
      if (!SWITCHES[type].length) continue; // a password is redacted whatever is removed
      // Known by that value alone: a domain or account inside it is its own entry, and stays masked.
      const alone = { ...KNOWN, hosts: [], accounts: [], usernames: [], internalDomains: [], custom: [] };
      const out = masked(line, POLICY, { ...alone, suppressed: [value.text.toLowerCase()] });
      // A person's name inside a path is its own entry.
      const kept = /path$/.test(type) ? out.replace(/ANON_USER_\d+/g, "alice") : out;
      if (kept !== line) note(found, `removed|${type}`, line, out);
    }
    holds("removed", found);
  });
});
