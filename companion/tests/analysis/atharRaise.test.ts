import { describe, expect, it } from "vitest";
import {
  atharTriggers,
  planForensicRaise,
  planPromotion,
  ATHAR_PROMOTE_MAX,
  hasPendingLinked,
  promotedForIoc,
  type AtharTrigger,
} from "../../src/analysis/atharRaise.js";
import { shortHost } from "../../src/analysis/iocAnchors.js";
import { mergedSeverity } from "../../src/analysis/eventRevision.js";
import type { ForensicEvent, IOC, IocEnrichment } from "../../src/analysis/stateTypes.js";
import type { ServiceFingerprint } from "../../src/analysis/serviceFingerprintTypes.js";

const c2: ServiceFingerprint = {
  ruleId: "r-sliver",
  ruleTitle: "C2 - Sliver multiplayer certificate",
  author: "Rule Author",
  rulePath: "c2/sliver_cert_nov26.yml",
  family: "sliver",
  product: "Sliver",
  category: "c2",
  confidence: "high",
  port: 31337,
};
const tool: ServiceFingerprint = { ...c2, ruleId: "r-tool", family: "artex", category: "offensive-tool" };

const athar = (
  fps: ServiceFingerprint[],
  verdict: IocEnrichment["verdict"] = "suspicious",
): IocEnrichment => ({
  source: "Athar (via Shodan)",
  provider: "Shodan",
  verdict,
  fetchedAt: "2026-12-01T00:00:00Z",
  status: "live",
  fingerprints: fps,
});

const ioc = (over: Partial<IOC> = {}): IOC => ({
  id: "ioc-1",
  type: "ip",
  value: "203.0.113.8",
  firstSeen: "2026-11-01T00:00:00Z",
  extractedFrom: ["e1", "e2"],
  ...over,
});

const ev = (
  id: string,
  severity: ForensicEvent["severity"],
  timestamp = "2026-11-02T00:00:00Z",
): ForensicEvent => ({
  id,
  timestamp,
  description: `event ${id}`,
  severity,
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

const NO_HOSTS = new Set<string>();

describe("which IOCs a suspicious Athar verdict triggers (#3169)", () => {
  it("triggers on a suspicious verdict not acted on yet, with the reason naming family, rule and author", () => {
    const [t] = atharTriggers([ioc({ enrichments: [athar([c2])] })], NO_HOSTS);
    expect(t).toMatchObject({
      iocId: "ioc-1",
      value: "203.0.113.8",
      eventIds: ["e1", "e2"],
    });
    expect(t.marker).toBe("[Athar: sliver (C2 - Sliver multiplayer certificate, by Rule Author)]");
  });

  it("does not trigger again once the same matched rules were acted on", () => {
    const [t] = atharTriggers([ioc({ enrichments: [athar([c2])] })], NO_HOSTS);
    const done = ioc({
      enrichments: [athar([c2])],
      atharEvents: { key: t.key, raised: 2, promoted: 0, total: 0, at: "x" },
    });
    expect(atharTriggers([done], NO_HOSTS)).toEqual([]);
  });

  it("triggers when the matched rules change", () => {
    const changed = ioc({
      enrichments: [athar([c2, { ...c2, ruleId: "r-other", port: 443 }])],
      atharEvents: { key: "r-sliver@31337", raised: 0, promoted: 50, total: 80, at: "x" },
    });
    expect(atharTriggers([changed], NO_HOSTS)).toHaveLength(1);
  });

  it("never triggers on a context-only (unknown) Athar row", () => {
    expect(atharTriggers([ioc({ enrichments: [athar([tool], "unknown")] })], NO_HOSTS)).toEqual([]);
  });

  it("never triggers for the case's own infrastructure", () => {
    expect(atharTriggers([ioc({ value: "10.0.0.5", enrichments: [athar([c2])] })], NO_HOSTS)).toEqual([]);
    const host = ioc({ type: "domain", value: "dc01.corp.example", enrichments: [athar([c2])] });
    expect(atharTriggers([host], new Set(["dc01"]))).toEqual([]);
    // A host the case records by its address is compared whole, so a neighbour address still triggers.
    expect(atharTriggers([ioc({ enrichments: [athar([c2])] })], new Set(["203.0.113.8"]))).toEqual([]);
    expect(atharTriggers([ioc({ enrichments: [athar([c2])] })], new Set(["203.0.113.9"]))).toHaveLength(1);
    // ...and an IPv6-named host likewise (#3316), with no separate exact-address guard.
    const v6Hosts = new Set([shortHost("2001:db8::1")]);
    expect(atharTriggers([ioc({ value: "2001:db8::1", enrichments: [athar([c2])] })], v6Hosts)).toEqual([]);
    expect(atharTriggers([ioc({ value: "2001:db8::99", enrichments: [athar([c2])] })], v6Hosts)).toHaveLength(
      1,
    );
  });

  it("ignores an Athar row that is no longer live", () => {
    expect(
      atharTriggers([ioc({ enrichments: [{ ...athar([c2]), status: "not-returned" }] })], NO_HOSTS),
    ).toEqual([]);
  });

  it("names the rule author as not stated when a local rule has none", () => {
    const [t] = atharTriggers([ioc({ enrichments: [athar([{ ...c2, author: undefined }])] })], NO_HOSTS);
    expect(t.marker).toContain("by author not stated");
  });
});

describe("raising linked forensic-timeline events (#3169)", () => {
  const t: AtharTrigger = {
    iocId: "ioc-1",
    value: "203.0.113.8",
    key: "k",
    eventIds: ["e1", "e2"],
    idsCut: false,
    marker: "[Athar: sliver (x, by y)]",
  };
  it("raises Low and Medium events that link the IP to High, with the reason", () => {
    const raised = planForensicRaise([ev("e1", "Low"), ev("e2", "Medium"), ev("e3", "Low")], t);
    expect(raised.map((e) => [e.id, e.severity, e.provenance])).toEqual([
      ["e1", "High", [t.marker]],
      ["e2", "High", [t.marker]],
    ]);
  });

  it("links by srcIp / dstIp and by a decoded payload naming the IOC, never by description text", () => {
    const byDst = { ...ev("x1", "Low"), dstIp: "203.0.113.8" };
    const bySrc = { ...ev("x2", "Low"), srcIp: "203.0.113.8" };
    const byDecoded = { ...ev("x3", "Low"), deobfuscated: { decoded: "d", method: "b64", iocs: ["ioc-1"] } };
    const byText = { ...ev("x4", "Low"), description: "connection to 203.0.113.8" };
    expect(planForensicRaise([byDst, bySrc, byDecoded, byText], t).map((e) => e.id)).toEqual([
      "x1",
      "x2",
      "x3",
    ]);
  });

  it("never lowers or touches a High or Critical event", () => {
    expect(planForensicRaise([ev("e1", "Critical"), ev("e2", "High")], t)).toEqual([]);
  });

  it("leaves a row the import seam is still grading for a later run", () => {
    const pending = { ...ev("e1", "Info"), gradePending: true as const };
    expect(planForensicRaise([pending], t)).toEqual([]);
    expect(hasPendingLinked([pending], t)).toBe(true);
  });

  it("holds the raise across a re-import that restates the old grade, as a tagger raise is held", () => {
    const [raised] = planForensicRaise([ev("e1", "Low")], t);
    expect(raised.taggerRaisedFrom).toBe("Low");
    expect(mergedSeverity(raised, { severity: "Low" }, {})).toEqual({
      severity: "High",
      taggerRaisedFrom: "Low",
    });
    // An analyst's own edit still wins.
    expect(mergedSeverity(raised, { severity: "Low" }, { changeSource: "analyst" }).severity).toBe("Low");
  });

  it("counts what Athar already promoted for the IP from the timeline itself", () => {
    const promoted = { ...ev("e1", "Medium"), promotedAt: "x", provenance: [t.marker] };
    expect(promotedForIoc([promoted, ev("e2", "Low")], t)).toBe(1);
  });

  it("leaves sandbox rows and rows already carrying an Athar reason alone", () => {
    const lab = { ...ev("e1", "Low"), origin: "lab" as const };
    const promoted = { ...ev("e2", "Medium"), provenance: ["[Athar: other (r, by a)]"] };
    expect(planForensicRaise([lab, promoted], t)).toEqual([]);
  });
});

describe("promoting linked super-timeline rows (#3169)", () => {
  it("promotes at most 50, newest first, at Medium, and reports the total", () => {
    const rows = Array.from({ length: 80 }, (_, i) =>
      ev(`s${String(i).padStart(2, "0")}`, "Info", `2026-11-01T00:${String(i).padStart(2, "0")}:00Z`),
    );
    const plan = planPromotion(rows, new Set());
    expect(ATHAR_PROMOTE_MAX).toBe(50);
    expect(plan.total).toBe(80);
    expect(plan.rows).toHaveLength(50);
    expect(plan.rows[0].id).toBe("s79");
    expect(plan.rows.every((r) => r.severity === "Medium")).toBe(true);
  });

  it("skips rows the forensic timeline already holds, rows above Info and sandbox rows", () => {
    const lab = { ...ev("s4", "Info"), origin: "lab" as const };
    const plan = planPromotion([ev("s1", "Info"), ev("s2", "Info"), ev("s3", "Low"), lab], new Set(["s1"]));
    expect(plan.rows.map((r) => r.id)).toEqual(["s2"]);
    expect(plan.total).toBe(1);
  });

  it("promotes only what is left of the per-IP allowance", () => {
    const rows = Array.from({ length: 30 }, (_, i) => ev(`s${i}`, "Info"));
    expect(planPromotion(rows, new Set(), 0).rows).toEqual([]);
    expect(planPromotion(rows, new Set(), 10).rows).toHaveLength(10);
  });
});
