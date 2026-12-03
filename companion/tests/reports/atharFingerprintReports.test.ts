import { describe, expect, it } from "vitest";
import { renderMarkdownReport } from "../../src/reports/markdown.js";
import { renderHtmlReport } from "../../src/reports/html.js";
import { iocsCsv } from "../../src/reports/csv.js";
import { buildStixBundle } from "../../src/reports/stix.js";
import { emptyState, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { atharEnrichment } from "../../src/enrichment/athar/fingerprint.js";
import type { AtharRuleSet } from "../../src/enrichment/athar/types.js";

// #3168 AC9: an Athar match whose service text is hostile (a title or extracted brand holding a
// formula, a pipe and a script tag) displays as text in every report format, with the rule author.

const HOSTILE = '=HYPERLINK("http://x.test","y")|<script>alert(1)</script>';
const COMMIT = "f50788b9d14e63cf46ba4aaf0600501ab5e7b2a0";
const set: AtharRuleSet = {
  rules: [],
  origin: "bundled",
  dir: "",
  commit: COMMIT,
  skipped: [],
  activeOnly: [],
};

function caseWithMatch(): InvestigationState {
  const row = atharEnrichment(set, [
    {
      ruleId: "r1",
      ruleTitle: "C2 - Example panel",
      author: "Rule Author",
      rulePath: "c2/example.yml",
      ruleUrl: `https://github.com/Athar-HQ/Athar/blob/${COMMIT}/rules/c2/example.yml`,
      licence: "Detection Rule License 1.1",
      licenceUrl: `https://github.com/Athar-HQ/Athar/blob/${COMMIT}/LICENSE.Detection.Rules.md`,
      family: "example",
      category: "c2",
      confidence: "high",
      extracted: { brand: HOSTILE },
      port: 8443,
      seenAt: "2026-11-25T08:00:00.000Z",
    },
  ])!;
  const state = emptyState("c1");
  state.iocs = [
    {
      id: "ioc-1",
      type: "ip",
      value: "203.0.113.7",
      firstSeen: "2026-11-27T00:00:00Z",
      enrichments: [{ ...row, provider: "Shodan", fetchedAt: "2026-12-01T00:00:00Z", status: "live" }],
      enrichedBy: ["Shodan"],
    },
  ];
  return state;
}

describe("Athar match in the reports (#3168)", () => {
  it("Markdown: a fingerprint line with author, rule link and licence; hostile text is inert", () => {
    const md = renderMarkdownReport(caseWithMatch());
    expect(md).toContain("#### Service fingerprints (Athar rules)");
    expect(md).toContain("not a live check");
    expect(md).toContain("by Rule Author");
    expect(md).toContain(`(https://github.com/Athar-HQ/Athar/blob/${COMMIT}/rules/c2/example.yml)`);
    expect(md).toContain("Detection Rule License 1.1");
    expect(md).not.toContain("<script>");
    expect(md).toContain("HYPERLINK");
  });

  it("HTML: the hostile value shows as text, never as markup", () => {
    const html = renderHtmlReport(caseWithMatch());
    expect(html).not.toMatch(/<script>alert\(1\)<\/script>/);
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("Rule Author");
    // The HTML report defangs every URL (it travels furthest), so the rule is named by its file.
    expect(html).toContain("c2/example.yml");
    expect(html).toContain("github.com/Athar-HQ/Athar");
  });

  it("CSV: the enrichment cell carries the match and its author as literal text", () => {
    const csv = iocsCsv(caseWithMatch());
    const line = csv.split("\n").find((l) => l.startsWith('"ioc-1"'))!;
    expect(line).toContain("Athar (via Shodan):suspicious");
    expect(line).toContain("rules by Rule Author");
    expect(line).toContain('=HYPERLINK(""http://x.test"",""y"")|<script>alert(1)</script>');
  });

  it("STIX: the Athar row mints no malware object (categories are never tags)", () => {
    const bundle = buildStixBundle(caseWithMatch());
    expect(bundle.objects.filter((o) => o.type === "malware")).toEqual([]);
  });

  it("Markdown: says what the verdict did to the linked events (#3169)", () => {
    const state = caseWithMatch();
    state.iocs = state.iocs.map((i) => ({
      ...i,
      atharEvents: { key: "k", raised: 3, promoted: 50, total: 80, at: "x" },
    }));
    expect(renderMarkdownReport(state)).toContain(
      "Linked events: 3 raised to High; 50 of 80 raw events promoted at Medium",
    );
  });
});
