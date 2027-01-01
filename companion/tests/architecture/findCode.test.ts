import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  describeSource,
  parseCsv,
  pathsIn,
  searchGlossary,
  searchRecords,
  splitWords,
} from "../../scripts/findCode.mjs";
import { runScript } from "../helpers/runScript.js";

const ROOT = new URL("../../../", import.meta.url);
const SCRIPT = fileURLToPath(new URL("companion/scripts/find-code.mjs", ROOT));
const inRepo = (path: string): boolean => existsSync(new URL(path, ROOT));
const read = (path: string): string => readFileSync(new URL(path, ROOT), "utf8");

interface Glossary {
  terms: { term: string; also: string[]; what: string; files: string[] }[];
}
const glossary = JSON.parse(read("companion/scripts/code-glossary.json")) as Glossary;

describe("describeSource", () => {
  it("takes the comment at the top of the file", () => {
    expect(describeSource("// Finds beacons.\n// Second line.\n\nimport x from 'y';\n")).toBe(
      "Finds beacons. Second line.",
    );
  });

  it("looks past multi-line imports for the first comment", () => {
    const src =
      'import {\n  a,\n  b,\n} from "./x.js";\nimport "./y.js";\n\n/**\n * Copies a file.\n */\nexport const q = 1;\n';
    expect(describeSource(src)).toBe("Copies a file.");
  });

  it("skips a shebang and tool directives", () => {
    expect(describeSource("#!/usr/bin/env node\n/* eslint-disable no-console */\n// Real text.\n")).toBe(
      "Real text.",
    );
  });

  it("falls back to the exported names when there is no comment", () => {
    expect(describeSource("export function one() {}\nexport const two = 2;\n")).toBe("exports one, two");
  });

  it("reads Windows line endings", () => {
    expect(describeSource("// One.\r\n// Two.\r\nconst a = 1;\r\n")).toBe("One. Two.");
  });
});

describe("search", () => {
  it("splits camelCase, dashes and paths, so a file name matches plain words", () => {
    expect(splitWords("analysis/ai/secondLookRun.ts")).toEqual([
      "analysis",
      "ai",
      "second",
      "look",
      "run",
      "ts",
    ]);
    expect(splitWords("IOCProvenance-chain")).toEqual(["ioc", "provenance", "chain"]);
  });

  it("requires every word, and ranks a name match above a text match", () => {
    const records = [
      { name: "a/other.ts", text: "Mentions the second look once." },
      { name: "a/secondLook.ts", text: "The loop." },
      { name: "a/second.ts", text: "Nothing else." },
    ];
    expect(searchRecords(records, "second look").map((r) => r.name)).toEqual([
      "a/secondLook.ts",
      "a/other.ts",
    ]);
  });

  it("finds a glossary term by another name for it", () => {
    expect(searchGlossary(glossary.terms, "referee").map((t) => t.term)).toEqual(["second opinion"]);
  });

  it("returns nothing for an empty query", () => {
    expect(searchRecords([{ name: "a.ts", text: "x" }], "  ")).toEqual([]);
  });
});

describe("parseCsv and pathsIn", () => {
  it("reads quoted commas, quotes and line breaks", () => {
    expect(parseCsv('id,x\n1,"a, ""b""\nc"\n')).toEqual([{ id: "1", x: 'a, "b"\nc' }]);
  });

  it("picks repo paths out of a cell and drops line numbers", () => {
    expect(pathsIn("companion/src/a.ts:92; public/js/b.js and text")).toEqual([
      "companion/src/a.ts",
      "public/js/b.js",
    ]);
  });
});

describe("the glossary and feature list still point at real files", () => {
  it("every glossary path exists", () => {
    const dead = glossary.terms.flatMap((t) =>
      t.files.filter((f) => !inRepo(f)).map((f) => `${t.term}: ${f}`),
    );
    expect(dead).toEqual([]);
  });

  it("no word belongs to two glossary terms", () => {
    const words = glossary.terms.flatMap((t) => [t.term, ...t.also].map((w) => w.toLowerCase()));
    expect(words.filter((w, i) => words.indexOf(w) !== i)).toEqual([]);
  });

  it("every path in feature-user-stories.csv exists", () => {
    const rows = parseCsv(read("feature-user-stories.csv"));
    const dead = rows.flatMap((r) =>
      pathsIn(r.code_evidence ?? "")
        .filter((p) => !inRepo(p))
        .map((p) => `${r.id}: ${p}`),
    );
    expect(dead).toEqual([]);
  });
});

describe("the command", () => {
  it("prints the glossary entry, features and files for a query", () => {
    const out = runScript(SCRIPT, ["second", "look"]);
    expect(out).toContain("companion/src/analysis/secondLook.ts");
    expect(out).toMatch(/US-\d+/);
  });

  it("--check passes on this tree", () => {
    expect(runScript(SCRIPT, ["--check"])).toContain("all paths exist");
  });
});
