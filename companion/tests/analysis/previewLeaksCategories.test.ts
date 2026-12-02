import { describe, expect, it } from "vitest";
import { possibleLeaks, type LooksLike } from "../../src/analysis/ai/previewLeaks.js";
import { createAnonymizer, israeliIdValid, type AnonPolicy } from "../../src/analysis/anonymize.js";

// #3213 — the preview's "possible leak" marks follow the case's masking policy: card, phone and
// national-ID marks come from the anonymizer's own passes, and every kind is marked only when its
// category is on. Synthetic values only (reserved 555-01xx numbers, a public test card number).

type Cat = keyof AnonPolicy["categories"];
const CATS: Cat[] = ["IP", "EMAIL", "USER", "HOST", "DOMAIN", "PATH", "CMD", "REG", "CARD", "PHONE", "NATID"];

function policy(over: Partial<Record<Cat, boolean>> = {}, maskPublicIps = true): AnonPolicy {
  const categories = Object.fromEntries(CATS.map((c) => [c, true])) as Record<Cat, boolean>;
  return { enabled: true, redactSecrets: true, maskPublicIps, categories: { ...categories, ...over } };
}

const marks = (masked: string, pol = policy()) =>
  possibleLeaks(masked, pol).map((w) => [masked.slice(w.m[0], w.m[1]), w.looksLike] as [string, LooksLike]);

const CARD = "4111 1111 1111 1111"; // the public Visa test number: Luhn-valid
const NATID = "123456782"; // check digit valid
const NANP = "555-010-0123";
const E164 = "+15550100123";
const IL = "052-1234567";

describe("phone, card and national-ID marks (#3213)", () => {
  it("fixture sanity: the national ID passes the anonymizer's check, its neighbour does not", () => {
    expect(israeliIdValid(NATID)).toBe(true);
    expect(israeliIdValid("123456789")).toBe(false);
  });

  it.each([NANP, E164, IL])("marks a phone left in clear: %s", (phone) => {
    expect(marks(`caller ${phone} rang twice`)).toEqual([[phone, "phone"]]);
  });

  it("marks a Luhn-valid card, not a Luhn-invalid one", () => {
    expect(marks(`paid with ${CARD} today`)).toEqual([[CARD, "card"]]);
    expect(marks("paid with 4111 1111 1111 1112 today")).toEqual([]);
  });

  it("marks a valid national ID, not a nine-digit number that fails the check", () => {
    expect(marks(`id ${NATID} on file`)).toEqual([[NATID, "natid"]]);
    expect(marks("id 123456789 on file")).toEqual([]);
  });

  it("marks nothing of a kind whose category is off", () => {
    const off = policy({ PHONE: false, CARD: false, NATID: false });
    expect(marks(`${NANP} ${CARD} ${NATID}`, off)).toEqual([]);
  });

  it("does not mark a value the masking already replaced", () => {
    expect(marks("caller ANON_PHONE_1 card ANON_CARD_2 id ANON_NATID_3")).toEqual([]);
  });

  it("marks a phone glued after a token, as the phone pass reads it", () => {
    expect(marks(`ANON_USER_1${E164} logged`)).toEqual([[E164, "phone"]]);
  });

  it("follows the card reader's grouping: a 19-digit card is marked whole", () => {
    const long = `${CARD} 123`;
    const anon = createAnonymizer(policy(), { hosts: [], accounts: [], internalDomains: [] });
    const masked = anon.apply(`x ${long} y`);
    const replaced = anon.pairs().map((p) => p.value);
    const found = marks(`x ${long} y`).map(([v]) => v);
    expect(found).toEqual(replaced.filter((v) => long.includes(v)));
    expect(masked).not.toContain(CARD);
  });
});

describe("JSON panes and existing tokens (#3213 review)", () => {
  // A Jev row is masked before it is serialized: a phone that starts a line follows the escape `\n`.
  it("marks a phone or card after an escaped line break or tab, at its exact place", () => {
    const masked = JSON.stringify({ message: `call log\n${NANP}\t${CARD}` });
    expect(marks(masked)).toEqual([
      [NANP, "phone"],
      [CARD, "card"],
    ]);
  });

  it("an escaped backslash before n stays a path, not a line break", () => {
    const masked = JSON.stringify({ path: "C:\\n555-010-0123" });
    expect(marks(masked)).toEqual([]);
  });

  it("a saved token in the sentinel range does not shift or hide a later mark", () => {
    const masked = `ANON_PHONE_900000000 then ${E164} and ANON_CARD_900000000 then ${CARD}`;
    expect(marks(masked)).toEqual([
      [E164, "phone"],
      [CARD, "card"],
    ]);
  });
});

describe("the marks agree with the masking (#3213)", () => {
  const KNOWN = { hosts: [], accounts: [], internalDomains: [] };
  // Each line is what the anonymizer masks with the category on. Mask it with the category off, and
  // the mark (category on) must select exactly the value the category-on mask replaced.
  it.each([
    ["PHONE", `logon from ${NANP} and ${E164}`],
    ["CARD", `card ${CARD} and 5500 0000 0000 0004 used`],
    ["NATID", `holder ${NATID} verified`],
  ] as const)("%s", (cat, text) => {
    const on = createAnonymizer(policy(), KNOWN);
    on.apply(text);
    const masked = on
      .pairs()
      .map((p) => p.value)
      .sort();
    expect(masked.length).toBeGreaterThan(0);
    const clearSent = createAnonymizer(policy({ [cat]: false }), KNOWN).apply(text);
    expect(
      marks(clearSent)
        .map(([v]) => v)
        .sort(),
    ).toEqual(masked);
  });
});

describe("existing kinds follow their category too (#3213)", () => {
  it.each([
    ["IP", "talk to 10.0.0.9"],
    ["EMAIL", "mail a.b@corp.example"],
    ["DOMAIN", "beacon to beacon-intra.example"],
    ["HOST", "logon on SRV-SQL-02"],
  ] as const)("%s off: no mark", (cat, text) => {
    expect(marks(text)).toHaveLength(1);
    expect(marks(text, policy({ [cat]: false }))).toEqual([]);
  });
});
