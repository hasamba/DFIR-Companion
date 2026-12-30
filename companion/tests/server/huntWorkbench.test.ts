import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { beforeEach, describe, expect, it } from "vitest";
import { ClockSkewStore } from "../../src/analysis/clockSkewStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";

function event(id: string, overrides: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: "2026-07-31T10:00:00.000Z",
    description: `event ${id}`,
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...overrides,
  };
}

let app: ReturnType<typeof createApp>;
let stateStore: StateStore;
let superTimeline: SuperTimelineStore;
let clockSkew: ClockSkewStore;

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-hunt-workbench-"));
  const cases = new CaseStore(root);
  await cases.createCase({
    caseId: "c1",
    name: "n",
    investigator: "i",
    aiProvider: null,
  });
  stateStore = new StateStore(cases);
  const state = emptyState("c1");
  state.forensicTimeline = [
    event("f-event", {
      asset: "DC01",
      severity: "High",
      description: "failed logon for jdoe",
      srcIp: "192.0.2.10",
    }),
  ];
  state.findings = [
    {
      id: "finding-1",
      title: "Repeated failures",
      description: "Needs evidence",
      severity: "High",
      status: "open",
      firstSeen: "2026-07-31T10:00:00.000Z",
      lastUpdated: "2026-07-31T10:00:00.000Z",
      mitreTechniques: [],
      relatedIocs: [],
      sourceScreenshots: [],
      relatedEventIds: [],
    },
  ];
  await stateStore.save(state);
  const superTimelineStore = new SuperTimelineStore(cases);
  superTimeline = superTimelineStore;
  await superTimelineStore.append("c1", [
    event("super-only", {
      asset: "RAW01",
      severity: "Info",
      description: "raw MFT row",
    }),
  ]);
  clockSkew = new ClockSkewStore(cases);
  app = createApp(cases, { stateStore, superTimelineStore, clockSkewStore: clockSkew });
});

describe("hunt workbench routes", () => {
  it("documents the grammar and typed field catalogue", async () => {
    const response = await request(app).get("/cases/c1/hunt-query/catalog");
    expect(response.status).toBe(200);
    expect(response.body.grammar).toContain("AND");
    expect(response.body.fields).toContainEqual(
      expect.objectContaining({
        name: "event.category",
        type: "keyword",
      }),
    );
    expect(response.body.errors).toContainEqual(expect.objectContaining({ code: "unknown_field" }));
  });

  it("validates and explains without executing", async () => {
    const good = await request(app)
      .post("/cases/c1/hunt-query/validate")
      .send({ query: "host.name=DC01 AND severity=High" });
    expect(good.status).toBe(200);
    expect(good.body.valid).toBe(true);
    expect(good.body.explanation).toContain("host index");

    const bad = await request(app).post("/cases/c1/hunt-query/validate").send({ query: "sorce.ip=x" });
    expect(bad.status).toBe(400);
    expect(bad.body.error).toMatchObject({
      code: "unknown_field",
      line: 1,
      column: 1,
    });
  });

  it("a missing $parameter is the typed missing_parameter error, never a 500 (#3130)", async () => {
    const validate = (body: Record<string, unknown>) =>
      request(app).post("/cases/c1/hunt-query/validate").send(body);

    const missing = await validate({ query: "description contains $tool" });
    expect(missing.status).toBe(400);
    expect(missing.body.error).toMatchObject({
      code: "missing_parameter",
      message: "Missing required parameter $tool",
    });

    const supplied = await validate({ query: "description contains $tool", parameters: { tool: "sample" } });
    expect(supplied.status).toBe(200);
    expect(supplied.body.valid).toBe(true);

    // The check does not depend on query shape: an OR branch is not in the plan, but still needs it.
    const orBranch = await validate({ query: "description contains $tool OR host.name = x" });
    expect(orBranch.status).toBe(400);
    expect(orBranch.body.error.code).toBe("missing_parameter");

    const planned = await validate({ query: "host.name = $h", parameters: { h: "DC01" } });
    expect(planned.status).toBe(200);
    expect(planned.body.explanation).toContain("host index");

    // A half-typed value is still a valid query: it just does not narrow the plan.
    const partial = await validate({ query: "timestamp during $window", parameters: { window: "la" } });
    expect(partial.status).toBe(200);
  });

  it("executes each explicitly selected dataset with an opaque cursor", async () => {
    const forensic = await request(app).post("/cases/c1/hunt-query/execute").send({
      query: "host.name=DC01",
      dataset: "forensic",
      limit: 1,
    });
    expect(forensic.status).toBe(200);
    expect(forensic.body.events.map((item: ForensicEvent) => item.id)).toEqual(["f-event"]);

    const raw = await request(app).post("/cases/c1/hunt-query/execute").send({
      query: "host.name=RAW01",
      dataset: "super",
    });
    expect(raw.status).toBe(200);
    expect(raw.body.events.map((item: ForensicEvent) => item.id)).toEqual(["super-only"]);
    expect(raw.body.dataset).toBe("super");
  });

  it("runs with the configured time limit and returns the narrowing hint when it runs out (#3457)", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-hunt-timeout-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const store = new StateStore(cases);
    await store.save(emptyState("c1"));
    // A negative budget is never reachable through the setting; it only proves the configured
    // value reaches the executor (any elapsed time exceeds it).
    const limited = createApp(cases, { stateStore: store, huntQueryTimeoutMs: -1 });
    const response = await request(limited)
      .post("/cases/c1/hunt-query/execute")
      .send({ query: 'description contains "x"', dataset: "forensic" });
    expect(response.status).toBe(429);
    expect(response.body.error.code).toBe("resource_limit");
    expect(response.body.error.message).toContain("timestamp");
    // #3470: host and source lookups are evaluator-exact again, so the hint suggests them.
    expect(response.body.error.message).toContain("host.name=");
    expect(response.body.error.message).toContain("event.source=");
    expect(response.body.error.message).toContain("DFIR_HUNT_QUERY_TIMEOUT_MS");
  });

  it("an indexed severity condition matches regardless of case, like the evaluator (#3457)", async () => {
    for (const query of ['severity = "high"', 'severity = "HIGH"', 'severity = "High"']) {
      const response = await request(app)
        .post("/cases/c1/hunt-query/execute")
        .send({ query, dataset: "forensic" });
      expect(response.status, query).toBe(200);
      expect(
        response.body.events.map((item: ForensicEvent) => item.id),
        query,
      ).toEqual(["f-event"]);
    }
  });

  it("rejects unvalidated request bodies and invalid datasets", async () => {
    expect(
      (await request(app).post("/cases/c1/hunt-query/execute").send({ query: 42, dataset: "forensic" }))
        .status,
    ).toBe(400);
    expect(
      (
        await request(app)
          .post("/cases/c1/hunt-query/execute")
          .send({ query: "severity=High", dataset: "both" })
      ).status,
    ).toBe(400);
  });

  it("saves templates and records execution history", async () => {
    const created = await request(app)
      .post("/cases/c1/hunt-query/saved")
      .send({
        name: "High events",
        query: "severity=$severity",
        dataset: "forensic",
        author: "analyst",
        parameters: { severity: "High" },
      });
    expect(created.status).toBe(201);

    const executed = await request(app).post("/cases/c1/hunt-query/execute").send({
      savedHuntId: created.body.id,
      query: created.body.query,
      dataset: created.body.dataset,
      author: "analyst",
      parameters: created.body.parameters,
    });
    expect(executed.status).toBe(200);

    const listed = await request(app).get("/cases/c1/hunt-query/saved");
    expect(listed.body[0].history).toHaveLength(1);
    expect(listed.body[0].history[0]).toMatchObject({
      executedBy: "analyst",
      status: "completed",
      matched: 1,
    });
  });

  it("never attaches super-timeline rows to finding evidence", async () => {
    const rejected = await request(app)
      .post("/cases/c1/hunt-query/finding-evidence")
      .send({
        dataset: "super",
        findingId: "finding-1",
        eventIds: ["super-only"],
      });
    expect(rejected.status).toBe(400);

    const accepted = await request(app)
      .post("/cases/c1/hunt-query/finding-evidence")
      .send({
        dataset: "forensic",
        findingId: "finding-1",
        eventIds: ["f-event", "super-only"],
      });
    expect(accepted.status).toBe(200);
    expect(accepted.body.addedEventIds).toEqual(["f-event"]);
    expect((await stateStore.load("c1")).findings[0].relatedEventIds).toEqual(["f-event"]);
  });

  // #4387: ordered hunts run through the same route, on either dataset, and save as plain query text.
  const CHAIN =
    'sequence by host.name within 1h (description contains "failed") then (description contains "success")';

  async function seedChain(): Promise<void> {
    const later = { asset: "ACME-DC01", timestamp: "2026-07-31T10:05:00.000Z", description: "success" };
    const earlier = { asset: "ACME-DC01", timestamp: "2026-07-31T10:00:00.000Z", description: "failed" };
    const state = await stateStore.load("c1");
    await stateStore.save({
      ...state,
      forensicTimeline: [event("f-later", later), event("f-first", earlier)],
    });
    await superTimeline.append("c1", [event("s-later", later), event("s-first", earlier)]);
  }

  it.each([
    ["forensic", ["f-first", "f-later"]],
    ["super", ["s-first", "s-later"]],
  ])("runs an ordered hunt on the %s dataset", async (dataset, expected) => {
    await seedChain();
    const response = await request(app).post("/cases/c1/hunt-query/execute").send({ query: CHAIN, dataset });
    expect(response.status).toBe(200);
    expect(response.body.matched).toBe(1);
    expect(response.body.chains[0].steps.map((step: { eventId: string }) => step.eventId)).toEqual(expected);
    expect(response.body.events.map((item: { id: string }) => item.id)).toEqual(expected);
    expect(response.body.notes).toContain("Clock correction is off.");
  });

  it("orders two hosts by the case's corrected clocks", async () => {
    const at = (time: string, asset: string, description: string): Partial<ForensicEvent> => ({
      asset,
      description,
      timestamp: `2026-07-31T${time}:00.000Z`,
    });
    const state = await stateStore.load("c1");
    await stateStore.save({
      ...state,
      forensicTimeline: [
        event("a", at("10:00", "ACME-DC01", "failed")),
        event("b", at("09:55", "ACME-WS01", "success")),
      ],
    });
    await clockSkew.setOverride("c1", "ACME-WS01", -600_000);
    await clockSkew.setAlign("c1", true);
    const query = 'sequence by severity within 1h (description="failed") then (description="success")';
    const response = await request(app)
      .post("/cases/c1/hunt-query/execute")
      .send({ query, dataset: "forensic" });
    expect(response.body.chains[0].steps[1]).toMatchObject({
      eventId: "b",
      time: "2026-07-31T10:05:00.000Z",
      recordedTime: "2026-07-31T09:55:00.000Z",
      gapMs: 300_000,
    });
    expect(response.body.notes).toContain("Clock correction applied to 1 rows.");
  });

  it("saves an ordered hunt as query text and records its run", async () => {
    await seedChain();
    const saved = await request(app)
      .post("/cases/c1/hunt-query/saved")
      .send({ name: "chain", query: CHAIN, dataset: "forensic" });
    expect(saved.status).toBe(201);
    expect(saved.body.query).toBe(CHAIN);
    await request(app)
      .post("/cases/c1/hunt-query/execute")
      .send({ query: saved.body.query, dataset: "forensic", savedHuntId: saved.body.id });
    const listed = await request(app).get("/cases/c1/hunt-query/saved");
    expect(listed.body[0].history[0]).toMatchObject({ status: "completed", matched: 1 });
  });

  it("documents and explains the ordered syntax", async () => {
    const catalog = await request(app).get("/cases/c1/hunt-query/catalog");
    expect(catalog.body.grammar).toContain("sequence by field within");
    const good = await request(app).post("/cases/c1/hunt-query/validate").send({ query: CHAIN });
    expect(good.body.explanation).toContain("Ordered hunt");
  });
});
