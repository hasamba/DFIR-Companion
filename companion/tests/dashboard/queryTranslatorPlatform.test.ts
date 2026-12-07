import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// Query Translator result cards must say which platform each query is for. The AI writes a short
// title per query ("Recently written payload-type files…"), and that title used to REPLACE the
// platform name in the card header — so a Sigma rule and a YARA rule read as two untitled blobs.
// The platform chip comes from the platform key, never from the AI's text.

interface NlqCard {
  platform: string;
  label?: string;
}

interface NlqApi {
  nlqCardHead: (q: NlqCard) => string;
}

const api = loadDashboardModule<NlqApi>("dashboard-query-translator.js", ["dashboard-escape.js"]);

describe("nlqCardHead — the platform is always named", () => {
  it("shows the platform chip alongside the AI-written title", () => {
    const html = api.nlqCardHead({ platform: "sigma", label: "Payload written to staging folder" });
    expect(html).toContain('class="nlq-pf-tag"');
    expect(html).toContain("Sigma rule");
    expect(html).toContain("Payload written to staging folder");
    expect(html.indexOf("Sigma rule")).toBeLessThan(html.indexOf("Payload written"));
  });

  it("names every platform the translator offers", () => {
    for (const [key, name] of [
      ["velociraptor", "Velociraptor (VQL)"],
      ["yara", "YARA rule"],
      ["suricata", "Suricata (network)"],
      ["defender", "Defender / Sentinel (KQL)"],
    ]) {
      expect(api.nlqCardHead({ platform: key, label: "t" })).toContain(name);
    }
  });

  it("does not repeat the platform when the title is just the platform name", () => {
    const html = api.nlqCardHead({ platform: "yara", label: "YARA rule" });
    expect(html.match(/YARA rule/g)).toHaveLength(1);
  });

  it("falls back to the raw key for an unknown platform", () => {
    expect(api.nlqCardHead({ platform: "newsiem", label: "x" })).toContain("newsiem");
  });

  it("escapes the AI-written title", () => {
    const html = api.nlqCardHead({ platform: "sigma", label: "<img src=x onerror=alert(1)>" });
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img");
  });
});
