// #3838: an attacker-padded Shodan page title made the bundled title regexes (the ARTEX brand
// extract and the Matanbuchus detection) backtrack quadratically and freeze the server. The title
// is now cut to MAX_TITLE_CHARS where the fields are built and flagged incomplete, like the banner
// and the body, so every title pattern runs on a bounded string.

import { beforeAll, describe, expect, it } from "vitest";
import { loadAtharRules } from "../../../src/enrichment/athar/ruleLoader.js";
import { MAX_TITLE_CHARS, shodanServiceFields } from "../../../src/enrichment/athar/shodanFields.js";
import { fingerprintShodanServices } from "../../../src/enrichment/athar/fingerprint.js";
import type { AtharRuleSet } from "../../../src/enrichment/athar/types.js";

const ARTEX_SUFFIX = "Autonomous Penetration Testing Console";
// Coarse on purpose: CI includes Windows shards. Before the cap these took tens of seconds.
const TIME_BOUND_MS = 1500;

let bundled: AtharRuleSet;
beforeAll(() => {
  bundled = loadAtharRules({}, { warn: () => undefined });
});

function timed<T>(fn: () => T): { result: T; ms: number } {
  const start = performance.now();
  const result = fn();
  return { result, ms: performance.now() - start };
}

describe("Shodan http.title is capped before Athar rules run (#3838)", () => {
  it("cuts an over-long title to the cap and flags it incomplete", () => {
    const f = shodanServiceFields({ port: 8787, http: { title: " ".repeat(100_000) + ARTEX_SUFFIX } });
    const title = f.values.get("http.title");
    expect(title?.[0]?.length).toBe(MAX_TITLE_CHARS);
    expect(f.incomplete.has("http.title")).toBe(true);
  });

  it("leaves a normal title whole and complete", () => {
    const f = shodanServiceFields({ port: 8787, http: { title: `NKW - ${ARTEX_SUFFIX}` } });
    expect(f.values.get("http.title")).toEqual([`NKW - ${ARTEX_SUFFIX}`]);
    expect(f.incomplete.has("http.title")).toBe(false);
  });

  it("still matches and extracts the brand from a title exactly at the cap", () => {
    const tail = `NKW - ${ARTEX_SUFFIX}`;
    const title = " ".repeat(MAX_TITLE_CHARS - tail.length) + tail;
    expect(title.length).toBe(MAX_TITLE_CHARS);
    const fps = fingerprintShodanServices(bundled, [{ port: 8787, http: { title } }]);
    const artex = fps.find((fp) => fp.family === "artex");
    expect(artex).toBeDefined();
    expect(artex?.extracted?.brand?.trim()).toBe("NKW");
  });

  it("evaluates a space-padded ARTEX title quickly", () => {
    const { ms } = timed(() =>
      fingerprintShodanServices(bundled, [
        { port: 8787, http: { title: " ".repeat(100_000) + ARTEX_SUFFIX } },
      ]),
    );
    expect(ms).toBeLessThan(TIME_BOUND_MS);
  });

  it("evaluates a repeated Matanbuchus title quickly", () => {
    const title = "Matanbuchus - ".repeat(Math.floor(1_048_576 / 14));
    const { ms } = timed(() => fingerprintShodanServices(bundled, [{ port: 80, http: { title } }]));
    expect(ms).toBeLessThan(TIME_BOUND_MS);
  });
});
