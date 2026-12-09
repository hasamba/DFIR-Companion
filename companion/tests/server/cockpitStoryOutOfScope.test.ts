// #3469: the Now panel's story leaves out a host the analyst ruled out of scope — read from the Scope
// panel's own view, so the two never disagree — and says how much it left out. All data synthetic.
import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { HostScopeStore } from "../../src/analysis/hostScopeStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";

function ev(
  id: string,
  asset: string,
  severity: ForensicEvent["severity"],
  timestamp: string,
): ForensicEvent {
  return {
    id,
    timestamp,
    description: `Event ${id}`,
    severity,
    asset,
    mitreTechniques: ["T1087"],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

async function makeApp(withScope = true) {
  const root = await mkdtemp(join(tmpdir(), "dfir-cockpit-oos-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const app = createApp(cases, {
    stateStore,
    ...(withScope
      ? { superTimelineStore: new SuperTimelineStore(cases), hostScopeStore: new HostScopeStore(cases) }
      : {}),
  });
  await stateStore.save({
    ...emptyState("c1"),
    forensicTimeline: [
      ev("in", "WKS-01", "Low", "2026-07-30T09:00:00.000Z"),
      ev("oos", "WKS-OOS-01.example", "High", "2026-07-30T09:40:00.000Z"),
    ],
    updatedAt: "2026-07-30T10:00:00.000Z",
  });
  return app;
}

describe("cockpit story and out-of-scope hosts (#3469)", () => {
  it("leaves out a host ruled out of scope and counts what it left out", async () => {
    const app = await makeApp();
    const before = await request(app).get("/cases/c1/cockpit");
    expect(before.body.story.stages[0].host).toBe("WKS-OOS-01.example");

    const marked = await request(app)
      .post("/cases/c1/host-scope/wks-oos-01.example")
      .send({ to: "out-of-scope", reason: "test machine" });
    expect(marked.status, JSON.stringify(marked.body)).toBe(200);

    const after = await request(app).get("/cases/c1/cockpit");
    expect(after.status).toBe(200);
    expect(after.body.story.stages[0].host).toBe("WKS-01");
    expect(after.body.story.shape.hosts).toEqual(["WKS-01"]);
    expect(after.body.story.outOfScopeLeftOut).toEqual({ events: 1, hosts: 1 });
  });

  it("keeps every host when the scope stores are not configured", async () => {
    const app = await makeApp(false);
    const res = await request(app).get("/cases/c1/cockpit");
    expect(res.status).toBe(200);
    expect(res.body.story.stages[0].host).toBe("WKS-OOS-01.example");
    expect(res.body.story.outOfScopeLeftOut).toBeUndefined();
  });
});
