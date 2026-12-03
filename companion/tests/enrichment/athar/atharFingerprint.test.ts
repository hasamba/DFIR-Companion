import { describe, expect, it } from "vitest";
import {
  atharEnrichment,
  fingerprintShodanServices,
  fingerprintVerdict,
} from "../../../src/enrichment/athar/fingerprint.js";
import type { AtharRuleSet } from "../../../src/enrichment/athar/types.js";
import type { ServiceFingerprint } from "../../../src/analysis/serviceFingerprintTypes.js";
import { rule } from "./helpers.js";

const FAMILY_ID = "0ce69e91-baee-4475-81ee-4b8eca1a6c3b";
const family = rule(
  `title: Family rule
id: ${FAMILY_ID}
status: experimental
author: Family Author
target: {protocol: http}
detection:
  selection_title:
    http.title|contains: 'Penetration Testing Console'
  condition: selection_title
identifies: {family: artex, category: offensive-tool}
extract:
  brand:
    field: http.title
    regex: '^(?P<brand>.+?)\\s*[—:]'
  edition:
    field: http.title
    regex: '\\((?P<edition>[a-z]+)\\)'
confidence: medium
`,
  "offensive-tool/family.yml",
);
const variant = rule(
  `title: Variant rule
id: 11111111-1111-4111-8111-111111111111
status: experimental
author: Variant Author
related:
  - id: ${FAMILY_ID}
    type: variant-of
target: {protocol: http}
detection:
  selection_title:
    http.title|contains: 'Penetration Testing Console'
  selection_brand:
    http.title|startswith: 'ARTEX'
  condition: selection_title and selection_brand
identifies: {family: artex, product: ARTEX, category: offensive-tool}
extract:
  edition:
    field: http.title
    regex: 'ed=(?P<edition>[a-z]+)'
confidence: high
`,
  "offensive-tool/variant.yml",
);
const c2 = rule(
  `title: C2 panel
id: 22222222-2222-4222-8222-222222222222
status: experimental
author: C2 Author
target: {protocol: http}
detection:
  sel:
    http.title: 'Evil Panel'
  condition: sel
identifies: {family: evil, product: Evil, category: c2}
confidence: high
`,
  "c2/evil.yml",
);

const set = (rules = [family, variant, c2]): AtharRuleSet => ({
  rules,
  origin: "bundled",
  dir: "/x",
  commit: "f50788b9d14e63cf46ba4aaf0600501ab5e7b2a0",
  skipped: [],
  activeOnly: [],
});

describe("Athar family / variant collapse (#3168)", () => {
  it("shows only the variant when both match one service, with the family's extracted values (AC5)", () => {
    const fps = fingerprintShodanServices(set(), [
      {
        port: 443,
        timestamp: "2026-11-20T10:00:00.000000",
        http: { title: "ARTEX — Penetration Testing Console (pro)" },
      },
    ]);
    expect(fps.map((f) => f.ruleTitle)).toEqual(["Variant rule"]);
    expect(fps[0].extracted).toEqual({ brand: "ARTEX", edition: "pro" });
    expect(fps[0]).toMatchObject({ port: 443, seenAt: "2026-11-20T10:00:00.000Z", author: "Variant Author" });
  });

  it("keeps the family when the variant does not match, and the variant's own value wins", () => {
    const only = fingerprintShodanServices(set(), [
      { port: 80, http: { title: "NKW: Penetration Testing Console" } },
    ]);
    expect(only.map((f) => f.ruleTitle)).toEqual(["Family rule"]);
    expect(only[0].extracted).toEqual({ brand: "NKW" });
    const own = fingerprintShodanServices(set(), [
      { port: 80, http: { title: "ARTEX — Penetration Testing Console (pro) ed=lite" } },
    ]);
    expect(own[0].extracted).toEqual({ brand: "ARTEX", edition: "lite" });
  });

  it("does not collapse across services: each port is its own service", () => {
    const fps = fingerprintShodanServices(set(), [
      { port: 80, http: { title: "NKW: Penetration Testing Console" } },
      { port: 443, http: { title: "ARTEX — Penetration Testing Console" } },
    ]);
    expect(fps.map((f) => `${f.port}:${f.ruleTitle}`).sort()).toEqual(["443:Variant rule", "80:Family rule"]);
  });
});

describe("Athar verdict (#3168)", () => {
  const fp = (category: string, confidence: ServiceFingerprint["confidence"]): ServiceFingerprint => ({
    ruleId: "r",
    ruleTitle: "t",
    rulePath: "p",
    category,
    confidence,
  });
  it("a high-confidence c2 / malware-panel / phishing-kit match is suspicious (AC6)", () => {
    expect(fingerprintVerdict([fp("c2", "high")])).toBe("suspicious");
    expect(fingerprintVerdict([fp("malware-panel", "certain")])).toBe("suspicious");
    expect(fingerprintVerdict([fp("phishing-kit", "high")])).toBe("suspicious");
  });
  it("offensive-tool and every lower-confidence match stay context only (AC6)", () => {
    expect(fingerprintVerdict([fp("offensive-tool", "high")])).toBe("unknown");
    expect(fingerprintVerdict([fp("c2", "medium")])).toBe("unknown");
    expect(fingerprintVerdict([fp("web-server", "certain")])).toBe("unknown");
  });
});

describe("the Athar (via Shodan) row (#3168)", () => {
  it("returns no row when nothing matched", () => {
    expect(atharEnrichment(set(), [])).toBeNull();
  });

  it("names every rule author in the score, even past the shown matches, and carries the DRL", () => {
    const fps: ServiceFingerprint[] = Array.from({ length: 7 }, (_, i) => ({
      ruleId: `r${i}`,
      ruleTitle: `Rule ${i}`,
      author: `Author ${i}`,
      rulePath: `c2/r${i}.yml`,
      category: "c2",
      confidence: "high",
      port: 1000 + i,
    }));
    const row = atharEnrichment(set(), fps)!;
    expect(row).toMatchObject({
      source: "Athar (via Shodan)",
      verdict: "suspicious",
      originKind: "first-party",
      origins: ["Shodan"],
    });
    for (let i = 0; i < 7; i++) expect(row.score).toContain(`Author ${i}`);
    expect(row.score).toContain("+2 more");
    expect(row.note).toMatch(/not a live check/);
    expect(row.note).toMatch(/Detection Rule License 1\.1/);
    expect(row.tags).toBeUndefined();
    expect(row.fingerprints).toHaveLength(7);
  });

  it("dates the row by the Shodan observations of the matched services", () => {
    const fps = fingerprintShodanServices(set(), [
      { port: 1, timestamp: "2026-11-01T00:00:00", http: { title: "Evil Panel" } },
      { port: 2, timestamp: "2026-11-09T00:00:00", http: { title: "Evil Panel" } },
    ]);
    expect(atharEnrichment(set(), fps)!.temporal).toEqual({
      observedFrom: "2026-11-01T00:00:00.000Z",
      observedTo: "2026-11-09T00:00:00.000Z",
    });
  });

  it("links bundled rules at the pinned commit and gives local rules no link or licence claim", () => {
    const [b] = fingerprintShodanServices(set([c2]), [{ port: 80, http: { title: "Evil Panel" } }]);
    expect(b.ruleUrl).toBe("https://github.com/Athar-HQ/Athar/blob/abc/rules/c2/evil.yml");
    expect(b.licence).toBe("Detection Rule License 1.1");
    const local = { ...c2, bundled: false, url: undefined };
    const [l] = fingerprintShodanServices({ ...set([local]), origin: "override" }, [
      { port: 80, http: { title: "Evil Panel" } },
    ]);
    expect(l.ruleUrl).toBeUndefined();
    expect(l.licence).toBeUndefined();
  });

  it("orders matches deterministically whatever the order of services", () => {
    const a = fingerprintShodanServices(set(), [
      { port: 2, http: { title: "Evil Panel" } },
      { port: 1, http: { title: "Evil Panel" } },
    ]);
    const b = fingerprintShodanServices(set(), [
      { port: 1, http: { title: "Evil Panel" } },
      { port: 2, http: { title: "Evil Panel" } },
    ]);
    expect(a).toEqual(b);
  });
});
