import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  ISSUE_MARKER,
  ISSUE_TITLE,
  acceptSnapshot,
  buildReport,
  compileCoverage,
  hasChanges,
  renderReport,
  reviewId,
  serializeCoverage,
  validateFeed,
  type CoverageFile,
  type IsCovered,
} from "../../scripts/kevCoverageDiff.mjs";
import {
  KEV_PRODUCT_FINGERPRINTS,
  kevFingerprintMatches,
} from "../../src/analysis/kevProductFingerprints.js";

// The weekly KEV product-coverage check (#3606). The logic is pure, so it runs on fixture feeds;
// "covered" is the panel's own matcher, never a copy of it.

const isCovered: IsCovered = (vendor, product) =>
  KEV_PRODUCT_FINGERPRINTS.some((fp) => kevFingerprintMatches(fp, vendor, product));

const row = (cveID: string, vendorProject: string, product: string, over: Record<string, unknown> = {}) => ({
  cveID,
  vendorProject,
  product,
  vulnerabilityName: `${product} flaw`,
  dateAdded: "2026-12-01",
  knownRansomwareCampaignUse: "Unknown",
  ...over,
});
const feed = (rows: unknown[], extra: Record<string, unknown> = {}) =>
  validateFeed({ catalogVersion: "2026.12.20", count: rows.length, vulnerabilities: rows, ...extra });

const COVERAGE: CoverageFile = {
  watch: [{ vendor: "Adobe", product: "^coldfusion$", note: "app server" }],
  exclude: [
    { vendor: "Apple", reason: "mobile" },
    { vendor: "Fortinet", product: "fortios", reason: "edge appliance (#3607)" },
  ],
  reviewed: { catalogVersion: "2026.12.11", cves: ["CVE-2020-0001"], ransomwareKnown: [] },
};

const BASE_ROWS = [
  row("CVE-2020-0001", "Adobe", "ColdFusion"), // reviewed already
  row("CVE-2026-1001", "ExampleVendor", "Example Server", { knownRansomwareCampaignUse: "Known" }),
  row("CVE-2026-1002", "Adobe", "ColdFusion"),
  row("CVE-2026-1003", "Microsoft", "Exchange Server"), // covered by the panel
  row("CVE-2026-1004", "Apple", "iOS"), // excluded, whole vendor
  row("CVE-2026-1005", "Fortinet", "FortiOS"), // excluded, product
];

describe("validateFeed", () => {
  it("parses a good feed; only 'Known' counts as ransomware-linked", () => {
    const f = feed([
      row("CVE-2026-0001", "A", "B", { knownRansomwareCampaignUse: "Known" }),
      row("CVE-2026-0002", "A", "B"),
    ]);
    expect(f.entries.map((e) => e.ransomware)).toEqual([true, false]);
    const absent = feed([{ ...row("CVE-2026-0003", "A", "B"), knownRansomwareCampaignUse: undefined }]);
    expect(absent.entries[0].ransomware).toBe(false);
  });

  it.each([
    ["no array", { vulnerabilities: null }, /no vulnerabilities array/],
    ["an empty feed", { vulnerabilities: [] }, /empty/],
    ["a count mismatch", { count: 5, vulnerabilities: [row("CVE-2026-0001", "A", "B")] }, /count is 5/],
    [
      "a missing count",
      { count: undefined, vulnerabilities: [row("CVE-2026-0001", "A", "B")] },
      /count is undefined/,
    ],
    ["a string count", { count: "1", vulnerabilities: [row("CVE-2026-0001", "A", "B")] }, /count is "1"/],
    [
      "a duplicate CVE",
      { vulnerabilities: [row("CVE-2026-0001", "A", "B"), row("CVE-2026-0001", "A", "B")] },
      /twice/,
    ],
    ["a bad CVE id", { vulnerabilities: [row("CVE-26-1", "A", "B")] }, /no valid cveID/],
    ["no product", { vulnerabilities: [row("CVE-2026-0001", "A", " ")] }, /no vendor or product/],
    [
      "an impossible date",
      { vulnerabilities: [row("CVE-2026-0001", "A", "B", { dateAdded: "2026-02-30" })] },
      /invalid dateAdded/,
    ],
  ])("refuses %s", (_name, json, error) => {
    const rows = (json as { vulnerabilities?: unknown }).vulnerabilities;
    // A correct count unless the case sets its own, so each case fails on the thing it names.
    const counted = { count: Array.isArray(rows) ? rows.length : undefined, ...json };
    expect(() => validateFeed(counted)).toThrow(error);
  });
});

describe("compileCoverage", () => {
  it.each([
    ["a bad regex", { watch: [{ vendor: "A", product: "(", note: "n" }], exclude: [] }, /not a valid regex/],
    ["a watch without a product", { watch: [{ vendor: "A", note: "n" }], exclude: [] }, /no product pattern/],
    ["a rule without a reason", { watch: [], exclude: [{ vendor: "A" }] }, /needs a reason/],
    [
      "a malformed reviewed list",
      { watch: [], exclude: [], reviewed: { cves: ["nope"] } },
      /list of CVE ids/,
    ],
  ])("refuses %s", (_name, cov, error) => {
    expect(() => compileCoverage(cov)).toThrow(error);
  });

  it("the checked-in coverage file compiles, and no watch or exclude rule claims a panel product", () => {
    const cov = JSON.parse(
      readFileSync(new URL("../../data/kev-product-coverage.json", import.meta.url), "utf8"),
    );
    const compiled = compileCoverage(cov);
    expect(compiled.reviewedCves.size).toBeGreaterThan(1000);
    const panelProducts = [
      row("CVE-2099-0001", "Microsoft", "Exchange Server"),
      row("CVE-2099-0002", "Microsoft", "Exchange"),
      row("CVE-2099-0003", "Atlassian", "Confluence Server and Data Center"),
      row("CVE-2099-0004", "Progress", "MOVEit Transfer"),
    ];
    const r = buildReport(feed(panelProducts), compiled, isCovered);
    expect(r.conflicts).toEqual([]);
    expect(hasChanges(r)).toBe(false);
  });
});

describe("buildReport", () => {
  const compiled = compileCoverage(COVERAGE);

  it("lists a new uncovered server product as unclassified, and a new watched one with its note", () => {
    const r = buildReport(feed(BASE_ROWS), compiled, isCovered);
    expect(r.unclassified.map((g) => [g.vendor, g.product, g.cves.map((c) => c.cveID)])).toEqual([
      ["ExampleVendor", "Example Server", ["CVE-2026-1001"]],
    ]);
    expect(r.watch.map((g) => [g.product, g.note, g.cves.map((c) => c.cveID)])).toEqual([
      ["ColdFusion", "app server", ["CVE-2026-1002"]],
    ]);
    expect(r.conflicts).toEqual([]);
  });

  it("never lists covered, excluded or already-reviewed entries", () => {
    const body = renderReport(buildReport(feed(BASE_ROWS), compiled, isCovered));
    for (const id of ["CVE-2020-0001", "CVE-2026-1003", "CVE-2026-1004", "CVE-2026-1005"]) {
      expect(body).not.toContain(id);
    }
  });

  it("judges 'new' by CVE id, not date: a backdated new entry is still reported", () => {
    const r = buildReport(
      feed([row("CVE-2019-9999", "Adobe", "ColdFusion", { dateAdded: "2019-01-01" })]),
      compiled,
      isCovered,
    );
    expect(r.watch[0].cves[0].cveID).toBe("CVE-2019-9999");
  });

  it("reports a reviewed entry again when it turns ransomware-linked", () => {
    const r = buildReport(
      feed([row("CVE-2020-0001", "Adobe", "ColdFusion", { knownRansomwareCampaignUse: "Known" })]),
      compiled,
      isCovered,
    );
    expect(r.watch[0].cves[0]).toMatchObject({ cveID: "CVE-2020-0001", flipped: true });
    expect(renderReport(r)).toContain("NOW ransomware-linked");
  });

  it("reports a product two rules both claim, even when its entries are reviewed", () => {
    const overlapping = compileCoverage({
      ...COVERAGE,
      exclude: [...COVERAGE.exclude, { vendor: "Adobe", reason: "too broad" }],
    });
    const r = buildReport(feed([row("CVE-2020-0001", "Adobe", "ColdFusion")]), overlapping, isCovered);
    expect(r.conflicts.map((c) => c.by.map((b) => b.bucket))).toEqual([["watch", "exclude"]]);
    expect(hasChanges(r)).toBe(true);
  });

  it("matches vendors case-insensitively and trims spellings, like the panel", () => {
    const r = buildReport(feed([row("CVE-2026-2001", " adobe ", " ColdFusion ")]), compiled, isCovered);
    expect(r.watch).toHaveLength(1);
  });

  it("orders ransomware-linked products first, and the body does not depend on feed order", () => {
    const rows = [
      row("CVE-2026-3001", "Beta", "Server"),
      row("CVE-2026-3002", "Beta", "Server"),
      row("CVE-2026-3003", "Alpha", "Server", { knownRansomwareCampaignUse: "Known" }),
    ];
    const a = buildReport(feed(rows), compiled, isCovered);
    expect(a.unclassified.map((g) => g.vendor)).toEqual(["Alpha", "Beta"]);
    const b = buildReport(feed([...rows].reverse()), compiled, isCovered);
    expect(renderReport(b)).toBe(renderReport(a));
  });
});

describe("reviewId (#3606 review)", () => {
  const compiled = compileCoverage(COVERAGE);

  it("ignores the catalog version and entries nobody has to review", () => {
    const a = buildReport(feed(BASE_ROWS), compiled, isCovered);
    const b = buildReport(
      feed([...BASE_ROWS, row("CVE-2026-9001", "Microsoft", "Exchange Server")], {
        catalogVersion: "2027.01.01",
      }),
      compiled,
      isCovered,
    );
    expect(reviewId(b)).toBe(reviewId(a));
    expect(renderReport(b)).toBe(renderReport(a));
  });

  it("changes when an entry to review is added or turns ransomware-linked", () => {
    const base = reviewId(buildReport(feed(BASE_ROWS), compiled, isCovered));
    const added = buildReport(
      feed([...BASE_ROWS, row("CVE-2026-9002", "Adobe", "ColdFusion")]),
      compiled,
      isCovered,
    );
    expect(reviewId(added)).not.toBe(base);
    const flipped = BASE_ROWS.map((r) =>
      r.cveID === "CVE-2026-1002" ? { ...r, knownRansomwareCampaignUse: "Known" } : r,
    );
    expect(reviewId(buildReport(feed(flipped), compiled, isCovered))).not.toBe(base);
  });

  it("is printed in the issue with the accept command bound to it", () => {
    const r = buildReport(feed(BASE_ROWS), compiled, isCovered);
    expect(renderReport(r)).toContain(`--accept ${reviewId(r)}`);
    expect(renderReport(r)).not.toContain("2026.12.20");
  });
});

describe("acceptSnapshot", () => {
  it("records the feed as reviewed, so a rerun has nothing to report", () => {
    const f = feed(BASE_ROWS);
    const accepted = acceptSnapshot(COVERAGE, f);
    expect(accepted.watch).toBe(COVERAGE.watch);
    expect(accepted.reviewed?.catalogVersion).toBe("2026.12.20");
    expect(accepted.reviewed?.ransomwareKnown).toEqual(["CVE-2026-1001"]);
    const roundTrip = JSON.parse(serializeCoverage(accepted)) as CoverageFile;
    expect(hasChanges(buildReport(f, compileCoverage(roundTrip), isCovered))).toBe(false);
  });
});

describe("renderReport", () => {
  const compiled = compileCoverage(COVERAGE);

  it("keeps KEV text literal inside a fence: no live mention, no escaping out", () => {
    const r = buildReport(
      feed([row("CVE-2026-4001", "Evil", "@someone ```x``` [link](http://example.invalid)\nnext")]),
      compiled,
      isCovered,
    );
    const body = renderReport(r);
    const fences = body.match(/^```/gm) ?? [];
    expect(fences.length % 2).toBe(0);
    expect(body).toContain("@someone '''x'''");
    const inFence = body.split("```text")[1].split("```")[0];
    expect(inFence).toContain("@someone");
  });

  it("caps the body and closes an open fence", () => {
    const rows = Array.from({ length: 900 }, (_, i) =>
      row(`CVE-2026-${String(10000 + i)}`, "Bulk", `Product ${i}`, { vulnerabilityName: "x".repeat(80) }),
    );
    const body = renderReport(buildReport(feed(rows), compiled, isCovered));
    expect(body.length).toBeLessThan(61_000);
    expect(body).toContain("truncated");
    expect((body.match(/^```/gm) ?? []).length % 2).toBe(0);
  });

  it("uses one stable title the workflow dedupes on", () => {
    expect(ISSUE_TITLE).toContain(ISSUE_MARKER);
    expect(ISSUE_TITLE).not.toMatch(/\d{4}/);
  });
});
