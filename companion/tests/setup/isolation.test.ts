import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { needsIsolation, partitionTestFiles } from "./isolation.js";

const root = fileURLToPath(new URL("../../", import.meta.url));

describe("needsIsolation", () => {
  it.each([
    ["a module mock", 'vi.mock("node:fs")'],
    ["a spy", 'vi.spyOn(console, "warn")'],
    ["an environment write", 'process.env.DFIR_X = "1"'],
    ["a global write", "globalThis.fetch = fake"],
    ["a module test reset", "resetLimiter()"],
    ["a wall-clock assertion", "const started = performance.now()"],
    ["a full server", "const app = createApp(options)"],
    ["an explicit opt-out", "// @vitest-isolate: keeps a module-level cache"],
  ])("isolates a file with %s", (_label, source) => {
    expect(needsIsolation(source)).toBe(true);
  });

  it("lets a pure file share a worker", () => {
    expect(needsIsolation('import { parse } from "../src/x.js"; expect(parse("a")).toBe(1);')).toBe(false);
  });
});

describe("partitionTestFiles", () => {
  it("puts every test file in exactly one project", () => {
    const { shared, isolated } = partitionTestFiles(root);
    const all = [...shared, ...isolated];
    expect(new Set(all).size).toBe(all.length);
    expect(all).toContain("tests/setup/isolation.test.ts");
    expect(shared.length).toBeGreaterThan(0);
    expect(isolated.length).toBeGreaterThan(0);
  });
});
