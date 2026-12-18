import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { HostScopeStore } from "../../src/analysis/hostScopeStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { createApp } from "../../src/server.js";
import { parseChange } from "../../src/routes/containment.js";

let app: ReturnType<typeof createApp>;
let stateStore: StateStore;
let activity: ActivityLogStore;

const ev = (id: string, timestamp: string, over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp,
  description: "suspicious process",
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "ws-042",
  ...over,
});

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-containment-routes-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  activity = new ActivityLogStore(cases);
  app = createApp(cases, {
    stateStore,
    superTimelineStore: new SuperTimelineStore(cases),
    hostScopeStore: new HostScopeStore(cases),
    activityLogStore: activity,
  });
});

const post = (body: unknown) =>
  request(app)
    .post("/cases/c1/containment")
    .send(body as object);

describe("POST /cases/:id/containment", () => {
  it("records a change attributed to the session, logs it, and answers with the summary", async () => {
    const res = await post({
      kind: "host",
      name: "WS-042",
      to: "network-isolated",
      proof: { kind: "velociraptor-flow", ref: "F.C1A2B3" },
      analyst: "someone-else", // ignored: the analyst comes from the session
    });
    expect(res.status).toBe(200);
    expect(res.body.change).toMatchObject({
      name: "ws-042",
      from: "not-contained",
      to: "network-isolated",
      analyst: "local",
    });
    expect(res.body.counts.hosts["network-isolated"]).toBe(1);
    const log = await activity.load("c1");
    expect(log[0]).toMatchObject({
      category: "triage",
      action: "containment-host",
      targetType: "host",
      targetId: "ws-042",
    });
    expect(log[0].detail).toContain("not contained → network isolated");
  });

  it("refuses an invalid change with 400", async () => {
    expect((await post({ kind: "printer", name: "x", to: "reimaged" })).status).toBe(400);
    expect((await post({ kind: "host", name: "", to: "reimaged" })).status).toBe(400);
    expect((await post({ kind: "host", name: "ws-1", to: "password-reset" })).status).toBe(400);
    expect((await post({ kind: "host", name: "ws-1", to: "verified-clean" })).status).toBe(400);
    await post({ kind: "host", name: "ws-1", to: "reimaged" });
    const again = await post({ kind: "host", name: "ws-1", to: "reimaged" });
    expect(again.status).toBe(400);
    expect(again.body.error).toMatch(/already recorded/);
  });

  it("refuses a host name that is only dots with 400 and records nothing (#3799)", async () => {
    const res = await post({ kind: "host", name: ".", to: "network-isolated" });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/only dots/);
    const scope = await request(app).get("/cases/c1/host-scope");
    expect(scope.body.containment?.hosts ?? []).toHaveLength(0);
  });

  it("never lets a re-synthesis-style state save overwrite a recorded state", async () => {
    await post({ kind: "account", name: "CORP\\jdoe", to: "password-reset" });
    await stateStore.save({ ...emptyState("c1"), forensicTimeline: [] });
    const res = await request(app).get("/cases/c1/host-scope");
    expect(res.body.containment.accounts[0]).toMatchObject({ name: "CORP\\jdoe", state: "password-reset" });
  });
});

describe("GET /cases/:id/host-scope carries containment", () => {
  it("raises a recurrence flag for a High event after verified clean, leaving the state", async () => {
    await post({ kind: "host", name: "ws-042", to: "verified-clean", note: "rebuilt and swept" });
    await stateStore.save({
      ...emptyState("c1"),
      forensicTimeline: [ev("e-old", "2020-01-01T00:00:00Z"), ev("e-new", "2099-01-01T00:00:00Z")],
    });
    const res = await request(app).get("/cases/c1/host-scope");
    expect(res.status).toBe(200);
    const row = res.body.containment.hosts[0];
    expect(row.state).toBe("verified-clean");
    expect(row.recurrence).toMatchObject({ events: 1, eventIds: ["e-new"] });
    expect(res.body.containment.counts.recurrences).toBe(1);
  });

  it("does not count an event the analyst marked false positive", async () => {
    await post({ kind: "host", name: "ws-042", to: "verified-clean", note: "swept" });
    await stateStore.save({ ...emptyState("c1"), forensicTimeline: [ev("e-new", "2099-01-01T00:00:00Z")] });
    const fp = await request(app)
      .post("/cases/c1/false-positive")
      .send({ kind: "event", ref: "e-new", reason: "authorized-test" });
    expect(fp.status).toBe(200);
    const res = await request(app).get("/cases/c1/host-scope");
    expect(res.body.containment.hosts[0].recurrence).toBeUndefined();
  });
});

describe("GET /cases/:id/handoff carries containment", () => {
  it("adds counts and rows only when something is tracked", async () => {
    const before = await request(app).get("/cases/c1/handoff");
    expect(before.body.brief.containment).toBeUndefined();
    await post({
      kind: "host",
      name: "ws-042",
      to: "reimaged",
      proof: { kind: "note", ref: "rebuilt from gold image" },
    });
    const res = await request(app).get("/cases/c1/handoff");
    expect(res.body.brief.containment).toMatchObject({ tracked: { hosts: 1, accounts: 0 }, rowsNotShown: 0 });
    expect(res.body.markdown).toContain("### Containment (recorded by analysts)");
    expect(res.body.markdown).toContain("**reimaged**");
  });
});

describe("parseChange", () => {
  it("keeps account spelling, canonicalises hosts, and drops an empty proof ref", () => {
    expect(parseChange({ kind: "host", name: " WS-042. ", to: "reimaged" })).toMatchObject({
      name: "ws-042",
    });
    expect(parseChange({ kind: "account", name: "CORP\\JDoe", to: "disabled" })).toMatchObject({
      name: "CORP\\JDoe",
    });
    expect(
      parseChange({ kind: "host", name: "a", to: "reimaged", proof: { kind: "event", ref: "" } }),
    ).not.toHaveProperty("proof");
    expect(parseChange({ kind: "host", name: "a\nb", to: "reimaged" })).toHaveProperty("error");
    for (const name of [".", "..", " .. "]) {
      expect(parseChange({ kind: "host", name, to: "network-isolated" })).toHaveProperty("error");
    }
    expect(parseChange({ kind: "host", name: "WS-01.example.com.", to: "network-isolated" })).toMatchObject({
      name: "ws-01.example.com",
    });
    expect(
      parseChange({ kind: "host", name: "a", to: "reimaged", proof: { kind: "url", ref: "x" } }),
    ).toHaveProperty("error");
  });
});
