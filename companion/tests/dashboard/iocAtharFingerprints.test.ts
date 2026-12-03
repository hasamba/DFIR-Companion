import { describe, expect, it } from "vitest";
import type { IocApi } from "./dashboardApi.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// public/js/dashboard-ioc.js — the "Athar (via Shodan)" row's per-match lines (#3168).

const ioc = loadDashboardModule<IocApi>("dashboard-ioc.js", ["dashboard-escape.js"]);

const row = (fp: Record<string, unknown>) => ({
  source: "Athar (via Shodan)",
  verdict: "suspicious",
  score: "x",
  fingerprints: [fp],
});

describe("Athar fingerprint lines", () => {
  it("shows product, extracted value, category, confidence, port, Shodan date, rule, author and licence", () => {
    const html = ioc.fingerprintLines(
      row({
        ruleId: "r",
        ruleTitle: "Agentic Offensive Framework - ARTEX",
        author: "Rule Author",
        rulePath: "offensive-tool/aof_artex_nov26.yml",
        ruleUrl:
          "https://github.com/Athar-HQ/Athar/blob/f50788b9d14e63cf46ba4aaf0600501ab5e7b2a0/rules/offensive-tool/aof_artex_nov26.yml",
        licence: "Detection Rule License 1.1",
        licenceUrl:
          "https://github.com/Athar-HQ/Athar/blob/f50788b9d14e63cf46ba4aaf0600501ab5e7b2a0/LICENSE.Detection.Rules.md",
        family: "artex",
        product: "ARTEX",
        category: "offensive-tool",
        confidence: "high",
        extracted: { brand: "NKW" },
        port: 443,
        seenAt: "2026-11-25T08:00:00.000Z",
      }),
    );
    for (const want of [
      "ARTEX",
      "brand=NKW",
      "offensive-tool, high",
      "port 443",
      "seen by Shodan 2026-11-25",
      "by Rule Author",
      "Detection Rule License 1.1",
      "not a live check",
    ])
      expect(html).toContain(want);
    expect(html).toContain(
      'href="https://github.com/Athar-HQ/Athar/blob/f50788b9d14e63cf46ba4aaf0600501ab5e7b2a0/rules/offensive-tool/aof_artex_nov26.yml"',
    );
  });

  it("escapes attacker text and never links a URL that is not the Athar repository (AC9)", () => {
    const html = ioc.fingerprintLines(
      row({
        ruleId: "r",
        ruleTitle: "t",
        rulePath: "p",
        ruleUrl: "javascript:alert(1)",
        category: "c2",
        confidence: "high",
        extracted: { brand: '<script>alert(1)</script>|=HYPERLINK("x")' },
      }),
    );
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;|=HYPERLINK(");
    expect(html).not.toContain("javascript:");
    expect(html).toContain("by author not stated");
  });

  it("appears under the badge in enrichBadges, and a row without fingerprints is unchanged", () => {
    const withFp = ioc.enrichBadges({
      enrichments: [row({ ruleId: "r", ruleTitle: "T", rulePath: "p", category: "c2", confidence: "high" })],
    });
    expect(withFp).toContain("athar-fp");
    const plain = ioc.enrichBadges({
      enrichments: [{ source: "Shodan", verdict: "unknown", score: "2 ports" }],
    });
    expect(plain).not.toContain("athar-fp");
  });

  it("says what the verdict did to the linked events: 50 of 80 promoted (#3169)", () => {
    const html = ioc.enrichBadges({
      enrichments: [row({ ruleId: "r", ruleTitle: "T", rulePath: "p", category: "c2", confidence: "high" })],
      atharEvents: { key: "k", raised: 3, promoted: 50, total: 80, at: "x" },
    });
    expect(html).toContain("Linked events: 3 raised to High; 50 of 80 raw events promoted at Medium");
  });
});
