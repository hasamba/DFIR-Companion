import { describe, expect, it } from "vitest";
import type { FragmentsApi } from "./dashboardApi.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3365: an event's source is not always a file the evidence route can serve. A streamed offline
// collection names its rows "<zip>:<member path>" and stores no copy of the member, so a link to
// it opened the route's raw 400 "invalid evidence filename" page. The dashboard now applies the
// route's own filename rule and shows any other source as plain text. Both places that render
// evidence links — the event details panel and a finding's "Evidence files" row — use one check.

const DEPS = ["dashboard-escape.js", "dashboard-time.js", "dashboard-values.js", "dashboard-text.js"];
const f = loadDashboardModule<FragmentsApi>("dashboard-fragments.js", DEPS);

const ZIP_MEMBER = "Collection-ws-01.zip:results/Windows.NTFS.MFT.json";
const STORED = "0007_velo-offline_ws-01_Windows.NTFS.MFT.json";

describe("isServableEvidenceName (#3365)", () => {
  it("accepts a bare stored file name", () => {
    expect(f.isServableEvidenceName(STORED)).toBe(true);
    expect(f.isServableEvidenceName("shot-2026-01-01.png")).toBe(true);
  });

  it("refuses what the evidence route refuses", () => {
    for (const bad of [ZIP_MEMBER, "a b.evtx", "../x.csv", "x..csv", "dir/x.csv", "C:\\x.csv", "", null, 7]) {
      expect(f.isServableEvidenceName(bad), String(bad)).toBe(false);
    }
  });
});

describe("evidenceLinks with a source that is not a stored file (#3365)", () => {
  it("shows a zip:member source as plain text with no link", () => {
    const html = f.evidenceLinks("c1", [ZIP_MEMBER]);
    expect(html).not.toContain("<a ");
    expect(html).toContain("Collection-ws-01.zip:results/Windows.NTFS.MFT.json");
    expect(html).toContain("inside the collection");
  });

  it("still links a stored file next to an unlinkable source", () => {
    const html = f.evidenceLinks("c1", [STORED, ZIP_MEMBER]);
    expect((html.match(/<a /g) ?? []).length).toBe(1);
    expect(html).toContain(`/cases/c1/evidence/${STORED}`);
  });

  it("escapes an unlinkable source", () => {
    const html = f.evidenceLinks("c1", ["<img src=x onerror=alert(1)>"]);
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img");
  });
});

interface ProvApi {
  findingEvidenceDetails(
    f: Record<string, unknown>,
    caseId: string,
    screenshots: string[],
    events: unknown[],
    iocs: unknown[],
    citeIds: string[],
  ): string;
}

describe("finding 'Evidence files' row (#3365)", () => {
  const prov = loadDashboardModule<ProvApi>(
    "dashboard-ioc-provenance.js",
    [...DEPS, "dashboard-fragments.js"],
    {
      DfirState: { lastState: () => null, lastFt: () => [] },
    },
  );

  it("links a stored file and shows a zip:member source as text", () => {
    const html = prov.findingEvidenceDetails({}, "c1", [STORED, ZIP_MEMBER], [], [], []);
    expect(html).toContain("Evidence files");
    expect((html.match(/<a /g) ?? []).length).toBe(1);
    expect(html).toContain(`/cases/c1/evidence/${STORED}`);
    expect(html).toContain("Collection-ws-01.zip:results/Windows.NTFS.MFT.json");
    expect(html).not.toContain(`evidence/${encodeURIComponent(ZIP_MEMBER)}`);
  });
});

describe("finding evidence lookups are shared between findings", () => {
  const ft = [{ id: "e1", timestamp: "2026-01-01T00:00:00Z", description: "first" }];
  let timeline = ft;
  const prov = loadDashboardModule<ProvApi>(
    "dashboard-ioc-provenance.js",
    [...DEPS, "dashboard-fragments.js"],
    {
      DfirState: { lastState: () => null, lastFt: () => timeline },
    },
  );
  const iocs = [
    { id: "i1", value: "192.0.2.1" },
    { id: "i1", value: "192.0.2.2" },
  ];
  const html = (list: unknown[]) =>
    prov.findingEvidenceDetails({ relatedIocs: ["i1"] }, "c1", [], [], list, ["e1"]);

  it("takes the first IOC when two share an id", () => {
    expect(html(iocs)).toContain("192.0.2.1");
    expect(html(iocs)).not.toContain("192.0.2.2");
  });

  it("follows a replaced IOC list and a replaced timeline", () => {
    expect(html(iocs)).toContain("first");
    timeline = [{ ...ft[0], description: "second" }];
    const after = html([{ id: "i1", value: "192.0.2.3" }]);
    expect(after).toContain("192.0.2.3");
    expect(after).toContain("second");
    expect(after).not.toContain("first");
  });
});
