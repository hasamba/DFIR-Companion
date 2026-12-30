// Review findings on the hunt library (#4388): what is scanned is what is stored.
import { describe, expect, it } from "vitest";
import { huntKnownValues, withoutHidden } from "../../src/analysis/huntLibraryClientValues.js";
import { huntVocabulary, reviewHunt, namesClientValue } from "../../src/analysis/huntLibraryRewrite.js";

const known = huntKnownValues({
  known: { hosts: ["ACME-DC01"], accounts: [], usernames: ["alice"], internalDomains: [] },
  custom: [],
  extraHosts: [],
  extraUsers: [],
  caseId: "c1",
});
const input = (query: string) => ({ query, name: "h", description: "", parameters: {} });
const marks = (query: string) => reviewHunt(input(query), known).marks;
const texts = (query: string) => marks(query).map((m) => m.text);

describe("hidden characters", () => {
  it.each(["\u200b", "\u00ad", "\u202e", "\ufeff", "\u0007"])(
    "are removed before anything is read: %j",
    (ch) => {
      expect(withoutHidden(`on ACME-${ch}DC01\nnext`)).toBe("on ACME-DC01\nnext");
    },
  );
});

describe("a regex pattern is read, not only its source text", () => {
  it("finds a host written plainly", () => {
    expect(texts("description matches /ACME-DC01/")).toContain("ACME-DC01");
  });

  it.each([
    ["hex escapes", "\\x61lice"],
    ["unicode escapes", "\\u0061lice"],
    ["code point escapes", "\\u{61}lice"],
    ["one-letter classes", "[a]li[c]e"],
  ])("finds a user written with %s", (_name, pattern) => {
    expect(texts(`description matches /${pattern}/u`)).toContain("alice");
    const sequence = `sequence by host.name within 1h (severity=High) without (description matches /${pattern}/u) then (description matches /${pattern}/u)`;
    expect(texts(sequence).filter((t) => t === "alice")).toHaveLength(2);
  });

  it.each(["al.ce", "[Aa]lice", "al(i)ce", "ali[^x]e", "alix?ce", "\\cAcme"])(
    "asks for a check of a pattern it cannot read reliably: %s",
    (pattern) => {
      const [mark] = marks(`description matches /${pattern}/`);
      expect([mark.kind, mark.client, mark.canBeVariable, mark.reason]).toEqual([
        "pattern",
        true,
        false,
        "check this pattern",
      ]);
    },
  );

  it("asks for the check even when another part of the pattern is a known value", () => {
    expect(marks("description matches /ACME-DC01|al.ce/").map((m) => m.kind)).toEqual(["host", "pattern"]);
  });

  it.each(["lockout", "^failed\\.logon$", "alpha|bravo"])("reads a plain pattern: %s", (pattern) => {
    expect(marks(`description matches /${pattern}/`)).toEqual([]);
  });
});

describe("a new variable name is checked against the review's own words", () => {
  const vocabulary = huntVocabulary(input('host.name="WEB-EDGE9" AND source.ip=192.0.2.4'), known);

  it.each(["web_edge9", "WEB_EDGE9_name", "acme_dc01"])("refuses %s", (name) => {
    expect(namesClientValue(name, vocabulary)).toBe(true);
  });

  it.each(["host", "user_2", "threshold"])("accepts %s", (name) => {
    expect(namesClientValue(name, vocabulary)).toBe(false);
  });
});
