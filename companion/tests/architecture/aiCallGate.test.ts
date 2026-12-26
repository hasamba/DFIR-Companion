import { describe, expect, it } from "vitest";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join, relative } from "node:path";

// #3238: the evidence-not-instructions rule is added at the two AI-call gates — analyzeRestored
// (providerCall.ts) and converseRestored (converseRestored.ts). A new prompt builder that calls a
// model through them gets the rule for free; one that calls the provider directly would send case
// data with no rule. This test fails on such a direct call.
//
// Out of this scan by design: providers/** (the transports themselves), the two routes/system.ts
// connection tests (a fixed `{"ok":true}` prompt, no case data), and Presidio clients (`.analyze` on
// a PII scanner, not a model). Jev and the MCP bridge/agent use their own transports and carry their
// own evidence rule in their prompts.

const SRC = fileURLToPath(new URL("../../src/", import.meta.url));

/** Files allowed to call a model provider directly, with the number of such calls each makes. */
const ALLOWED: Record<string, number> = {
  "analysis/ai/providerCall.ts": 1,
  "analysis/ai/converseRestored.ts": 1,
  "routes/system.ts": 2,
};

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : path.endsWith(".ts") ? [path] : [];
  });
}

// `x.analyze(` (any argument) and `x.converse(` / `x.converse?.bind(` / `x.converse.call(`; a Presidio
// client's `.analyze(` is excluded by its receiver name.
const MODEL_CALL =
  /(?<!presidio\.(?:client|healthClient)|HttpPresidioClient\([^)]*\))\.(analyze\(|converse\??\.(?:bind|call)\(|converse\()/g;

describe("every model call goes through the AI-call gate (#3238)", () => {
  it("no source file outside the gate calls a provider's analyze or converse", () => {
    const found: Record<string, number> = {};
    for (const file of walk(SRC)) {
      const rel = relative(SRC, file).replace(/\\/g, "/");
      if (rel.startsWith("providers/")) continue;
      const src = readFileSync(file, "utf8");
      const calls = [...src.matchAll(MODEL_CALL)].length;
      if (calls > 0) found[rel] = calls;
    }
    expect(found).toEqual(ALLOWED);
  });
});
