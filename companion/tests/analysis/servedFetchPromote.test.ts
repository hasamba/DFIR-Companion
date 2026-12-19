import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { ServedLocationStore, validateServedLocation } from "../../src/analysis/servedLocation.js";
import { servedExposure } from "../../src/analysis/servedExposure.js";
import { mapCombinedLogLine } from "../../src/analysis/combinedLogImport.js";
import type { SiemIoc } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import {
  promoteServedFetches,
  promoteServedFetchesAfterImport,
} from "../../src/analysis/servedFetchPromote.js";
import { planServedPromotion, SERVED_PROMOTE_MAX } from "../../src/analysis/servedFetchPlan.js";

// #3921: the fetch promotion is capped per action and says what it left behind, in the panel.

const HOST = "WEB01.example.com";

const staged = (name: string): ForensicEvent => ({
  id: `file-${name}`,
  timestamp: "2026-12-19T09:00:00.000Z",
  description: `File created: /var/www/html/backup/${name}`,
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: HOST,
  path: `/var/www/html/backup/${name}`,
  sources: ["auditd"],
  canonical: {
    event: { category: "file", type: "create" },
    file: { path: `/var/www/html/backup/${name}` },
  } as never,
});

const fetchRow = (id: string, path: string, minute: number, status = 200): ForensicEvent => {
  const mm = String(minute).padStart(2, "0");
  const line = `203.0.113.7 - - [19/Dec/2026:10:${mm}:00 +0000] "GET ${path} HTTP/1.1" ${status} 4096 "-" "curl/8.4.0"`;
  const web = mapCombinedLogLine(line, new Map<string, SiemIoc>())!;
  return {
    ...web,
    id,
    severity: "Info",
    asset: HOST,
    mitreTechniques: web.mitre,
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
};

let deps: {
  stateStore: StateStore;
  superTimelineStore: SuperTimelineStore;
  servedLocationStore: ServedLocationStore;
  pipeline: AnalysisPipeline;
};

beforeEach(async () => {
  const caseStore = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-3921-cap-")));
  await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  const stateStore = new StateStore(caseStore);
  deps = {
    stateStore,
    superTimelineStore: new SuperTimelineStore(caseStore),
    servedLocationStore: new ServedLocationStore(caseStore),
    pipeline: new AnalysisPipeline({
      stateStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    }),
  };
  const state = await stateStore.load("c1");
  await stateStore.save({
    ...state,
    forensicTimeline: ["a.sql", "b.sql", "c.sql"].map(staged),
  });
  await deps.superTimelineStore.append("c1", [
    fetchRow("a1", "/backup/a.sql", 1),
    fetchRow("a2", "/backup/a.sql", 2),
    fetchRow("b1", "/backup/b.sql", 3),
    fetchRow("c1x", "/backup/c.sql", 4),
    fetchRow("d1", "/backup/d.sql", 5), // no file evidence: not a listed resource
    fetchRow("a304", "/backup/a.sql", 6, 304), // not a successful fetch
  ]);
  const v = validateServedLocation(
    { host: HOST, urlPrefix: "/", localRoot: "/var/www/html" },
    "2026-12-19T11:00:00.000Z",
  );
  if (!v.ok) throw new Error(v.error);
  await deps.servedLocationStore.declare("c1", v.location);
});

const forensicIds = async () => (await deps.stateStore.load("c1")).forensicTimeline.map((e) => e.id);
const gapsNow = async () => {
  const [loc] = servedExposure(
    await deps.stateStore.load("c1"),
    await deps.servedLocationStore.load("c1"),
  ).locations;
  return loc.gaps.join(" | ");
};

describe("served-location fetch promotion — cap and disclosure (#3921)", () => {
  it("states its cap", () => {
    expect(SERVED_PROMOTE_MAX).toBe(200);
  });

  it("promotes one fetch of every resource before a second of any, and says what it left", async () => {
    const first = await promoteServedFetches(deps, "c1", { trigger: "import", promoteMax: 2 });
    expect(first?.locations[0]).toMatchObject({ promoted: 2, eligible: 4 });
    expect(first?.locations[0].cut).toContain("cap of 2 per action");
    const ids = await forensicIds();
    expect(ids).toEqual(expect.arrayContaining(["a1", "b1"]));
    expect(ids).not.toContain("a2");
    expect(ids).not.toContain("d1");
    expect(ids).not.toContain("a304");
    expect(await gapsNow()).toContain("successful fetches promoted from the super-timeline: 2 of 4");

    // The next action takes the rest; nothing is left, so the panel no longer says so.
    const second = await promoteServedFetches(deps, "c1", { trigger: "import", promoteMax: 2 });
    expect(second?.locations[0]).toMatchObject({ promoted: 2, eligible: 2 });
    expect(await forensicIds()).toEqual(expect.arrayContaining(["a1", "a2", "b1", "c1x"]));
    expect(await gapsNow()).not.toContain("promoted from the super-timeline");

    // And a third promotes nothing twice.
    const third = await promoteServedFetches(deps, "c1", { trigger: "declared" });
    expect(third?.promoted).toBe(0);
    expect((await forensicIds()).filter((id) => id === "a1")).toHaveLength(1);
  });

  it("an import triggers it only for an access-log kind", async () => {
    expect(await promoteServedFetchesAfterImport(deps, "c1", "thor")).toBeNull();
    expect(await promoteServedFetchesAfterImport(deps, "c1", undefined)).toBeNull();
    expect(await forensicIds()).not.toContain("a1");
    const out = await promoteServedFetchesAfterImport(deps, "c1", "combinedlog");
    expect(out?.promoted).toBe(4);
  });

  it("does nothing on a case that declares no location", async () => {
    const [loc] = await deps.servedLocationStore.load("c1");
    await deps.servedLocationStore.remove("c1", loc.id);
    expect(await promoteServedFetches(deps, "c1", { trigger: "import" })).toBeNull();
  });

  it("the plan grades Low and never promotes past the cap", () => {
    const rows = [fetchRow("x1", "/backup/a.sql", 1), fetchRow("x2", "/backup/a.sql", 2)];
    const plan = planServedPromotion(new Map([["backup/a.sql", rows]]), 1);
    expect(plan).toMatchObject({ eligible: 2 });
    expect(plan.rows.map((r) => [r.id, r.severity])).toEqual([["x1", "Low"]]);
  });
});
