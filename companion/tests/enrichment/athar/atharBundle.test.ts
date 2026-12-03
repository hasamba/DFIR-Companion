import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parseDocument } from "yaml";
import { bundledAtharDir, loadAtharRules } from "../../../src/enrichment/athar/ruleLoader.js";
import { evaluateRule, runExtract } from "../../../src/enrichment/athar/evaluate.js";
import { shodanServiceFields } from "../../../src/enrichment/athar/shodanFields.js";
import { fingerprintShodanServices } from "../../../src/enrichment/athar/fingerprint.js";
import type { AtharRuleSet } from "../../../src/enrichment/athar/types.js";
import { caseToBanner } from "./bundleFixtures.js";

let set: AtharRuleSet;
beforeAll(() => {
  set = loadAtharRules({}, { warn: () => undefined });
});

describe("every bundled Athar rule's own tests, fed as Shodan records (#3168, AC2)", () => {
  it("passes every case whose fields Shodan can carry, and reports the counts", () => {
    const root = join(bundledAtharDir()!, "rules");
    const failures: string[] = [];
    const skipReasons = new Map<string, number>();
    let ran = 0;
    let rulesRun = 0;
    let extractedChecked = 0;
    for (const rule of set.rules) {
      const doc = parseDocument(readFileSync(join(root, rule.path), "utf8"), {
        schema: "failsafe",
      }).toJS() as {
        tests?: Array<Record<string, unknown>>;
      };
      let any = false;
      for (const c of doc.tests ?? []) {
        const built = caseToBanner(c);
        if ("skip" in built) {
          skipReasons.set(
            built.skip.replace(/field \S+/, "field"),
            (skipReasons.get(built.skip.replace(/field \S+/, "field")) ?? 0) + 1,
          );
          continue;
        }
        any = true;
        ran++;
        const f = shodanServiceFields(built.banner);
        const got = evaluateRule(rule, f);
        const want = c.expect === "match";
        // Shodan cannot record that a service has NO favicon or body: the fixture's "absent" stays
        // unknown there, by design. Such a case is counted, and must match once the absence is given.
        if (want && got === "unknown" && f.unknown.size) {
          const recorded = { ...f, unknown: new Set<string>() };
          if (evaluateRule(rule, recorded) === true) {
            skipReasons.set(
              "needs a recorded absence",
              (skipReasons.get("needs a recorded absence") ?? 0) + 1,
            );
            continue;
          }
        }
        if ((got === true) !== want)
          failures.push(
            `${rule.path} :: ${String(c.name)} — expected ${String(c.expect)}, got ${String(got)}`,
          );
        if (want && got === true && c.extracted && typeof c.extracted === "object") {
          extractedChecked++;
          const ex = runExtract(rule, f);
          for (const [k, v] of Object.entries(c.extracted as Record<string, unknown>))
            if (ex[k] !== String(v))
              failures.push(`${rule.path} :: ${String(c.name)} — extracted ${k}=${ex[k]} want ${String(v)}`);
        }
      }
      if (any) rulesRun++;
    }
    console.log(
      `[athar] rules loaded ${set.rules.length}, active-only ${set.activeOnly.length}, skipped ${set.skipped.length}; ` +
        `rules with a runnable case ${rulesRun}; cases run ${ran}; extracted checked ${extractedChecked}; ` +
        `cases skipped ${[...skipReasons].map(([r, n]) => `${r}: ${n}`).join(", ")}`,
    );
    expect(failures).toEqual([]);
    expect(rulesRun).toBeGreaterThan(150);
    expect(ran).toBeGreaterThan(400);
    expect(extractedChecked).toBeGreaterThan(20);
  });

  it("pins the files skipped at load and the rules left out as active-only", () => {
    expect(set.skipped.map((s) => s.path).sort()).toEqual([
      "c2/sectoprat_http_dec26.yml",
      "offensive-tool/interactsh_body_nov26.yml",
    ]);
    expect(set.activeOnly.length).toBe(7);
    expect(set.rules.length).toBe(203);
  });

  it("a rule whose only selection is a body SHA-256 produces no match and no error (AC3)", () => {
    const viper = set.rules.find((r) => r.path === "c2/viper_hashes_dec26.yml")!;
    expect(viper).toBeDefined();
    const f = shodanServiceFields({
      port: 443,
      http: { title: "VIPER", html: "<html></html>", headers: {} },
    });
    expect(evaluateRule(viper, f)).not.toBe(true);
  });

  it("names an ARTEX console from a Shodan title with the rule author (AC1)", () => {
    const fps = fingerprintShodanServices(set, [
      {
        port: 443,
        transport: "tcp",
        timestamp: "2026-11-25T08:00:00.000000",
        http: { title: "ARTEX — Autonomous Penetration Testing Console", headers: {} },
      },
    ]);
    const artex = fps.find((f) => f.family === "artex")!;
    expect(artex).toBeDefined();
    expect(artex.author).toBeTruthy();
    expect(artex.ruleUrl).toMatch(
      /^https:\/\/github\.com\/Athar-HQ\/Athar\/blob\/f50788b9d14e63cf46ba4aaf0600501ab5e7b2a0\/rules\//,
    );
    expect(artex.licence).toBe("Detection Rule License 1.1");
  });
});
