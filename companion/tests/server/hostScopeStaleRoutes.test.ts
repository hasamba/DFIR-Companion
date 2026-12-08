import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { HostScopeStore } from "../../src/analysis/hostScopeStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { createApp } from "../../src/server.js";
import { emptyState, type Finding, type ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3419: an out-of-scope decision is judged on its own host's evidence, end to end through the routes
// the dashboard calls. Changes elsewhere in the case must not stop the timeline hiding the host.

let app: ReturnType<typeof createApp>;
let stateStore: StateStore;
let superTimeline: SuperTimelineStore;

beforeEach(async () => {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-hs-stale-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  superTimeline = new SuperTimelineStore(cases);
  app = createApp(cases, {
    stateStore,
    superTimelineStore: superTimeline,
    hostScopeStore: new HostScopeStore(cases),
  });
});

function event(id: string, asset: string, over: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: "2026-05-02T10:00:00Z",
    description: `Service installed on ${asset}`,
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset,
    sources: ["sysmon"],
    ...over,
  };
}

// The case's only Persistence finding is about ANOTHER host.
const otherHostFinding: Finding = {
  id: "f-other",
  severity: "High",
  confidence: 80,
  title: "Service persistence on srv-db01",
  description: "",
  relatedIocs: [],
  sourceScreenshots: [],
  mitreTechniques: ["T1543.003"],
  relatedEventIds: ["e-other"],
  firstSeen: "2026-05-02T10:00:00Z",
  lastUpdated: "2026-05-02T10:00:00Z",
  status: "open",
};

async function seed(forensic: ForensicEvent[], findings: Finding[] = []) {
  await superTimeline.append(
    "c1",
    forensic.map((e) => ({ ...e, relatedFindingIds: [] })),
  );
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: forensic, findings });
}

async function view() {
  const body = (await request(app).get("/cases/c1/host-scope")).body;
  const row = body.hosts.find((h: { name: string }) => h.name === "ws-042");
  const hidden = (body.outOfScopeSpellings as string[]).includes("ws-042");
  return { row, hidden, stale: row?.stale ?? null };
}

async function decide(to: "out-of-scope" | "cleared") {
  expect((await request(app).post("/cases/c1/host-scope/ws-042").send({ to, reason: "x" })).status).toBe(200);
}

describe("out-of-scope decisions stay hideable (#3419)", () => {
  it("survives an unrelated finding marked false positive, and a scope window applied and cleared", async () => {
    await seed(
      [event("e1", "WS-042"), event("e-other", "SRV-DB01", { relatedFindingIds: ["f-other"] })],
      [otherHostFinding],
    );
    await decide("out-of-scope");
    expect(await view()).toMatchObject({ stale: null, hidden: true });

    const fp = await request(app)
      .post("/cases/c1/false-positive")
      .send({ kind: "finding", ref: otherHostFinding.title, reason: "known-good-tool" });
    expect(fp.status).toBe(200);
    expect(await view()).toMatchObject({ stale: null, hidden: true });

    await request(app)
      .post("/cases/c1/scope")
      .send({ start: "2026-05-01T00:00:00Z", end: "2026-05-03T00:00:00Z" });
    expect(await view()).toMatchObject({ stale: null, hidden: true });
    await request(app).post("/cases/c1/scope").send({ start: "", end: "" });
    expect(await view()).toMatchObject({ stale: null, hidden: true });
  });

  it("survives a false-positive mark on the host's only forensic-only row", async () => {
    // An AI-written row with no imported row behind it: the host's evidence comes from the overlay.
    await stateStore.save({ ...emptyState("c1"), forensicTimeline: [event("e-ai", "WS-042")] });
    await decide("out-of-scope");
    await request(app)
      .post("/cases/c1/false-positive/batch")
      .send({ items: [{ kind: "event", ref: "e-ai", label: "row" }], reason: "known-good-tool" });
    expect((await view()).row.stale).toBeUndefined();
  });

  it("goes stale when a forensic-only host gets a second manual event", async () => {
    await stateStore.save({ ...emptyState("c1"), forensicTimeline: [event("m1", "WS-042")] });
    await decide("out-of-scope");
    await stateStore.save({
      ...emptyState("c1"),
      forensicTimeline: [event("m1", "WS-042"), event("m2", "WS-042", { timestamp: "2026-05-04T10:00:00Z" })],
    });
    expect(await view()).toMatchObject({
      stale: "evidence for this host changed since the decision was recorded",
      hidden: false,
    });
  });

  it("still goes stale when new evidence for the host arrives", async () => {
    await seed([event("e1", "WS-042")]);
    await decide("out-of-scope");
    await superTimeline.append("c1", [event("e2", "WS-042", { timestamp: "2026-05-04T10:00:00Z" })]);
    expect(await view()).toMatchObject({
      stale: "evidence for this host changed since the decision was recorded",
      hidden: false,
    });
  });

  it("a finding linked to the host keeps it visible without a stale flag", async () => {
    await seed([event("e1", "WS-042")]);
    await decide("out-of-scope");
    // A finding now links to one of the host's rows; its evidence summary is unchanged.
    await stateStore.save({
      ...emptyState("c1"),
      forensicTimeline: [event("e1", "WS-042", { relatedFindingIds: ["f-ws"] })],
      findings: [
        { ...otherHostFinding, id: "f-ws", title: "Persistence on ws-042", relatedEventIds: ["e1"] },
      ],
    });
    expect(await view()).toMatchObject({ stale: null, row: { derivedStatus: "confirmed" }, hidden: false });
  });
});

describe("cleared decisions (#3419)", () => {
  it("go stale when the scope window changes, and say so", async () => {
    await seed([event("e1", "WS-042")]);
    await decide("cleared");
    await request(app)
      .post("/cases/c1/scope")
      .send({ start: "2026-05-01T00:00:00Z", end: "2026-05-03T00:00:00Z" });
    expect((await view()).row.stale).toMatch(/scope window changed/);
  });
});
