import { describe, expect, it } from "vitest";
import { cleanLibraryContent, libraryFile, parseLibraryFile } from "../../src/analysis/huntLibraryFile.js";

const entry = {
  name: "alice hunt",
  description: "who logged on",
  query: "user.name=$user",
  dataset: "forensic",
  variables: [{ name: "user", default: null }],
};
const file = (...hunts: unknown[]) => ({ format: "dfir-companion-hunt-library", version: 1, hunts });

describe("hunt library file (#4388)", () => {
  it.each([
    ["another format", { format: "x", version: 1, hunts: [] }],
    ["another version", { format: "dfir-companion-hunt-library", version: 2, hunts: [] }],
    ["no list", { format: "dfir-companion-hunt-library", version: 1 }],
    ["text", "hello"],
    ["too many hunts", file(...Array.from({ length: 501 }, () => entry))],
  ])("refuses the whole file: %s", (_name, body) => {
    expect(() => parseLibraryFile(body)).toThrow();
  });

  it.each([
    ["a bad query", { query: "nope=1" }],
    ["an unsafe regex", { query: "description matches /(a+)+$/" }],
    ["a prototype variable", { query: "user.name=$__proto__" }],
    ["a constructor variable", { query: "user.name=$constructor" }],
    ["a bidirectional character in the query", { query: 'user.name="a‮b"' }],
    ["a control character in the name", { name: "a\u0007b" }],
    ["a bidirectional character in the name", { name: "a‮b" }],
    ["a long name", { name: "n".repeat(201) }],
    ["a long description", { description: "d".repeat(2001) }],
    ["a long query", { query: `description="${"q".repeat(20_000)}"` }],
    ["another dataset", { dataset: "all" }],
    ["a long default", { variables: [{ name: "user", default: "x".repeat(1001) }] }],
    ["an object default", { variables: [{ name: "user", default: { a: 1 } }] }],
    ["a bidirectional default", { variables: [{ name: "user", default: "‮" }] }],
    ["an unknown field", { author: "bob", extra: true, path: "../x" }],
  ])("rejects one entry and keeps the rest: %s", (name, change) => {
    const result = parseLibraryFile(file({ ...entry, ...change }, { ...entry, name: "kept" }));
    if (name === "an unknown field") {
      // Ignored, not rejected: nothing from them is used.
      expect(Object.keys(result.entries[0])).toEqual([
        "name",
        "description",
        "query",
        "dataset",
        "variables",
      ]);
      return;
    }
    expect(result.entries.map((e) => e.name)).toEqual(["kept"]);
    expect(result.rejected).toHaveLength(1);
    expect(result.rejected[0].reason.length).toBeGreaterThan(0);
  });

  it("keeps only the variables the query names, and lists each one", () => {
    const [clean] = parseLibraryFile(
      file({
        ...entry,
        query: "user.name=$user and process.pid>$min",
        variables: [{ name: "gone", default: 1 }],
      }),
    ).entries;
    expect(clean.variables).toEqual([
      { name: "min", default: null },
      { name: "user", default: null },
    ]);
  });

  it("strips control and bidirectional characters from a description", () => {
    expect(cleanLibraryContent({ ...entry, description: "a‮b\u0000c\nd" }).description).toBe("abc\nd");
  });

  it("exports the hunt only: no id, author or date, and reads its own file back", () => {
    const stored = { ...cleanLibraryContent(entry), id: "i", addedBy: "alice", addedAt: "a", updatedAt: "u" };
    const exported = libraryFile([stored]);
    expect(Object.keys(exported.hunts[0])).toEqual(["name", "description", "query", "dataset", "variables"]);
    expect(parseLibraryFile(JSON.parse(JSON.stringify(exported))).entries).toEqual([
      cleanLibraryContent(entry),
    ]);
  });
});
