import { describe, it, expect, beforeEach, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { HostScopeStore } from "../../src/analysis/hostScopeStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { createApp } from "../../src/server.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { FalsePositiveStore } from "../../src/analysis/falsePositive.js";
import { loadHostScopeLedger } from "../../src/analysis/hostScopeLoad.js";

let app: ReturnType<typeof createApp>;
let stateStore: StateStore;
let superTimelineStore: SuperTimelineStore;
let falsePositiveStore: FalsePositiveStore;
let hostScopeStore: HostScopeStore;

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-hostscope-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  superTimelineStore = new SuperTimelineStore(cases);
  falsePositiveStore = new FalsePositiveStore(cases);
  hostScopeStore = new HostScopeStore(cases);
  app = createApp(cases, {
    stateStore,
    superTimelineStore,
    hostScopeStore,
  });
});

describe("/cases/:id/host-scope", () => {
  // #2128/#2126/#3448: the GET and the decision POST both read the shared, revision-checked case-open
  // state. No caller's signal reaches the load, so a closed tab never cuts a decision write short.
  it("the GET reads the shared case-open state", async () => {
    // A case with a database, so the ledger and the containment summary (#3230) share one load.
    await stateStore.save(emptyState("c1"));
    const load = vi.spyOn(stateStore, "load");
    expect((await request(app).get("/cases/c1/host-scope")).status).toBe(200);
    expect(load.mock.calls).toEqual([["c1"]]);
  });

  // #3448: a decision used to load the whole case twice, once before the append and once after it.
  it("a decision on a settled case reads the case at most once, and not at all after a GET", async () => {
    await stateStore.save(emptyState("c1"));
    expect((await request(app).get("/cases/c1/host-scope")).status).toBe(200); // the case settles
    await stateStore.save({ ...(await stateStore.load("c1")), caseId: "c1" }); // an edit: a fresh revision
    const load = vi.spyOn(stateStore, "load");
    const first = await request(app)
      .post("/cases/c1/host-scope/ws-042")
      .send({ to: "suspected", reason: "x" });
    expect(first.status).toBe(200);
    expect(load.mock.calls.length).toBeLessThanOrEqual(1);
    for (const call of load.mock.calls) expect(call[1]?.signal).toBeUndefined();

    expect((await request(app).get("/cases/c1/host-scope")).status).toBe(200);
    load.mockClear();
    const second = await request(app).post("/cases/c1/host-scope/ws-042").send({ to: "unknown" });
    expect(second.status).toBe(200);
    expect(load).not.toHaveBeenCalled();
  });

  // #3443/#3448: the response never comes from a read taken before the append. A write that lands while
  // the decision is recorded moves the revision, so the read after the append is fresh.
  it("a write racing the decision reaches the response", async () => {
    await stateStore.save(emptyState("c1"));
    expect((await request(app).get("/cases/c1/host-scope")).status).toBe(200);
    const raced = {
      id: "evt-new",
      timestamp: "2026-05-02T10:00:00Z",
      description: "Suspicious service install",
      severity: "High" as const,
      mitreTechniques: ["T1543.003"],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset: "WS-NEW",
    };
    const append = hostScopeStore.append.bind(hostScopeStore);
    vi.spyOn(hostScopeStore, "append").mockImplementation(async (...args) => {
      await stateStore.save({ ...emptyState("c1"), forensicTimeline: [raced] });
      return append(...args);
    });
    const res = await request(app)
      .post("/cases/c1/host-scope/ws-new")
      .send({ to: "out-of-scope", reason: "decommissioned" });
    expect(res.status).toBe(200);
    const row = res.body.hosts.find((h: { name: string }) => h.name === "ws-new");
    expect(row.eventCount).toBe(1);
    expect(row.derivedStatus).toBe("suspected");
    // The decision was made on no evidence; the raced event makes it stale, so the host is not hidden.
    expect(row.stale).toBeTruthy();
    expect(res.body.outOfScopeSpellings).toEqual([]);
    expect(res.body.outOfScopeShownForReview).toBe(1);
  });

  it("returns an empty ledger for a fresh case", async () => {
    const res = await request(app).get("/cases/c1/host-scope");
    expect(res.status).toBe(200);
    expect(res.body.hosts).toEqual([]);
    expect(res.body.counts.cleared).toBe(0);
    expect(res.body.fleet).toBeNull();
  });

  it("rejects a clearance with no reason", async () => {
    const res = await request(app).post("/cases/c1/host-scope/ws-042").send({ to: "cleared", reason: "" });
    expect(res.status).toBe(400);
  });

  it("rejects an unknown status", async () => {
    const res = await request(app)
      .post("/cases/c1/host-scope/ws-042")
      .send({ to: "definitely-fine", reason: "x" });
    expect(res.status).toBe(400);
  });

  it("records a decision and reflects it in the ledger without marking it stale", async () => {
    const res = await request(app)
      .post("/cases/c1/host-scope/ws-042")
      .send({ to: "out-of-scope", reason: "decommissioned before the incident" });
    expect(res.status).toBe(200);
    const row = res.body.hosts.find((h: { name: string }) => h.name === "ws-042");
    expect(row.effectiveStatus).toBe("out-of-scope");
    expect(row.stale).toBeUndefined();
    expect(row.decision.reason).toBe("decommissioned before the incident");
  });

  // #3342: the analyst said the evidence is not real, so it stops making the host suspected/confirmed.
  it("drops a false-positive event from the host's severity, finding links and case tactics", async () => {
    const critical = {
      id: "evt-crit",
      timestamp: "2026-05-02T10:00:00Z",
      description: "Suspicious service install",
      severity: "Critical" as const,
      mitreTechniques: ["T1543.003"],
      relatedFindingIds: ["f-1"],
      sourceScreenshots: [],
      asset: "WS-042",
    };
    const benign = { ...critical, id: "evt-low", severity: "Low" as const, relatedFindingIds: [] };
    // Synthesis writes finding links onto the forensic row only; the super-timeline row has none.
    await superTimelineStore.append("c1", [{ ...critical, relatedFindingIds: [] }, benign]);
    await stateStore.save({ ...emptyState("c1"), forensicTimeline: [critical, benign] });

    const row = async () =>
      (await request(app).get("/cases/c1/host-scope")).body.hosts.find(
        (h: { name: string }) => h.name === "ws-042",
      );
    expect((await row()).derivedStatus).toBe("confirmed");

    await falsePositiveStore.save("c1", [
      {
        id: "event:evt-crit",
        kind: "event",
        ref: "EVT-CRIT",
        reason: "authorized-test",
        note: "",
        markedAt: "2026-05-03T00:00:00Z",
        markedBy: "analyst",
      },
    ]);
    const after = await row();
    expect(after.derivedStatus).toBe("unknown");
    const signal = after.eligibility.criteria.find((c: { id: string }) => c.id === "no-open-signal");
    expect(signal.met).toBe(true);

    await falsePositiveStore.save("c1", []);
    expect((await row()).derivedStatus).toBe("confirmed");
  });

  // #3363: a linked super-timeline row (a demoted forensic copy keeps its synthesis links) that is
  // marked false positive no longer confirms the host.
  it("drops a false-positive super-timeline row's finding link", async () => {
    const linked = {
      id: "evt-st",
      timestamp: "2026-05-02T10:00:00Z",
      description: "Demoted row with a synthesis link",
      severity: "Critical" as const,
      mitreTechniques: [],
      relatedFindingIds: ["f-1"],
      sourceScreenshots: [],
      asset: "ws-01.example.test",
    };
    await superTimelineStore.append("c1", [linked]);
    await stateStore.save(emptyState("c1"));
    const row = async () =>
      (await request(app).get("/cases/c1/host-scope")).body.hosts.find(
        (h: { name: string }) => h.name === "ws-01.example.test",
      );
    expect((await row()).derivedStatus).toBe("confirmed");

    await falsePositiveStore.save("c1", [
      {
        id: "event:evt-st",
        kind: "event",
        ref: "evt-st",
        reason: "authorized-test",
        note: "",
        markedAt: "2026-05-03T00:00:00Z",
        markedBy: "analyst",
      },
    ]);
    expect((await row()).derivedStatus).toBe("unknown");
  });

  // #3364: an unmarked event's link to a finding marked false positive no longer confirms the host,
  // whether the link sits on the forensic row or on a super-timeline row.
  it("drops links to a finding marked false positive", async () => {
    const linked = {
      id: "evt-lat",
      timestamp: "2026-05-02T10:00:00Z",
      description: "Remote service creation",
      severity: "Low" as const,
      mitreTechniques: [],
      relatedFindingIds: ["f-2"],
      sourceScreenshots: [],
      asset: "srv-02.example.test",
    };
    const stRow = { ...linked, id: "evt-st2", asset: "ws-03.example.test" };
    await superTimelineStore.append("c1", [{ ...linked, relatedFindingIds: [] }, stRow]);
    await stateStore.save({
      ...emptyState("c1"),
      forensicTimeline: [linked],
      findings: [
        {
          id: "f-2",
          severity: "High",
          confidence: 80,
          title: "Lateral movement",
          description: "",
          relatedIocs: [],
          sourceScreenshots: [],
          mitreTechniques: [],
          relatedEventIds: ["evt-lat"],
          firstSeen: "2026-05-02T10:00:00Z",
          lastUpdated: "2026-05-02T10:00:00Z",
          status: "open",
        },
      ],
    });
    type Row = {
      name: string;
      derivedStatus: string;
      eligibility: { criteria: { id: string; met: boolean }[] };
    };
    const hosts = async (): Promise<Row[]> => (await request(app).get("/cases/c1/host-scope")).body.hosts;
    const row = (list: Row[], name: string) => list.find((h) => h.name === name)!;
    let list = await hosts();
    expect(row(list, "srv-02.example.test").derivedStatus).toBe("confirmed");
    expect(row(list, "ws-03.example.test").derivedStatus).toBe("confirmed");

    await falsePositiveStore.save("c1", [
      {
        id: "finding:lateral movement",
        kind: "finding",
        ref: "Lateral movement",
        reason: "authorized-test",
        note: "",
        markedAt: "2026-05-03T00:00:00Z",
        markedBy: "analyst",
      },
    ]);
    list = await hosts();
    const srv = row(list, "srv-02.example.test");
    expect(srv.derivedStatus).toBe("unknown");
    expect(srv.eligibility.criteria.find((c) => c.id === "no-open-signal")!.met).toBe(true);
    expect(row(list, "ws-03.example.test").derivedStatus).toBe("unknown");

    await falsePositiveStore.save("c1", []);
    expect(row(await hosts(), "srv-02.example.test").derivedStatus).toBe("confirmed");
  });

  // #3342: the decision fingerprint and the ledger read the same false-positive view of the tactics.
  it("does not mark a fresh decision stale when a tactic-bearing finding is marked false positive", async () => {
    await stateStore.save({
      ...emptyState("c1"),
      findings: [
        {
          id: "f-1",
          severity: "High",
          confidence: 80,
          title: "Service persistence",
          description: "",
          relatedIocs: [],
          sourceScreenshots: [],
          mitreTechniques: ["T1543.003"],
          relatedEventIds: [],
          firstSeen: "2026-05-02T10:00:00Z",
          lastUpdated: "2026-05-02T10:00:00Z",
          status: "open",
        },
      ],
    });
    await falsePositiveStore.save("c1", [
      {
        id: "finding:service persistence",
        kind: "finding",
        ref: "Service persistence",
        reason: "authorized-test",
        note: "",
        markedAt: "2026-05-03T00:00:00Z",
        markedBy: "analyst",
      },
    ]);
    await request(app)
      .post("/cases/c1/host-scope/ws-042")
      .send({ to: "out-of-scope", reason: "decommissioned" });
    const row = (await request(app).get("/cases/c1/host-scope")).body.hosts.find(
      (h: { name: string }) => h.name === "ws-042",
    );
    expect(row.stale).toBeUndefined();
  });

  it("persists the decision across requests", async () => {
    await request(app)
      .post("/cases/c1/host-scope/ws-042")
      .send({ to: "out-of-scope", reason: "decommissioned" });
    const res = await request(app).get("/cases/c1/host-scope");
    const row = res.body.hosts.find((h: { name: string }) => h.name === "ws-042");
    expect(row.effectiveStatus).toBe("out-of-scope");
  });

  // #3344: the forensic timeline's Hide out-of-scope toggle reads these two fields. They ride on the
  // route's responses only — the ledger the reports and the redacted export quote stays as it was.
  it("GET and POST carry the out-of-scope spellings; a reopen removes the host again", async () => {
    const fresh = await request(app).get("/cases/c1/host-scope");
    expect(fresh.body.outOfScopeSpellings).toEqual([]);
    expect(fresh.body.outOfScopeShownForReview).toBe(0);

    const marked = await request(app)
      .post("/cases/c1/host-scope/WS-042")
      .send({ to: "out-of-scope", reason: "decommissioned" });
    expect(marked.body.outOfScopeSpellings).toEqual(["ws-042"]);
    expect((await request(app).get("/cases/c1/host-scope")).body.outOfScopeSpellings).toEqual(["ws-042"]);

    const reopened = await request(app).post("/cases/c1/host-scope/ws-042").send({ to: "unknown" });
    expect(reopened.body.outOfScopeSpellings).toEqual([]);
  });

  it("keeps the spellings out of the ledger the reports read", async () => {
    await request(app)
      .post("/cases/c1/host-scope/ws-042")
      .send({ to: "out-of-scope", reason: "decommissioned" });
    const ledger = await loadHostScopeLedger(
      { state: stateStore, superTimeline: superTimelineStore, decisions: hostScopeStore },
      "c1",
    );
    expect(ledger.hosts.map((h) => h.name)).toEqual(["ws-042"]);
    expect(Object.keys(ledger)).not.toContain("outOfScopeSpellings");
    expect(Object.keys(ledger)).not.toContain("outOfScopeShownForReview");
  });
});

// #3449: a decision retried after a lost answer carries the same submission id and is recorded once.
describe("/cases/:id/host-scope/:host submission id", () => {
  const post = (body: Record<string, unknown>, host = "ws-042") =>
    request(app).post(`/cases/c1/host-scope/${host}`).send(body);

  it("records a repeated submission id once and answers both with the current ledger", async () => {
    const body = { to: "out-of-scope", reason: "decommissioned", submissionId: "sub-1234-abcd" };
    const first = await post(body);
    const again = await post({ ...body, reason: "retyped" });
    expect(first.status).toBe(200);
    expect(again.status).toBe(200);
    const decisions = await hostScopeStore.load("c1");
    expect(decisions).toHaveLength(1);
    expect(decisions[0].reason).toBe("decommissioned");
    // The repeat goes through the same response build: ledger plus the Hide out-of-scope spellings.
    const row = again.body.hosts.find((h: { name: string }) => h.name === "ws-042");
    expect(row.effectiveStatus).toBe("out-of-scope");
    expect(row.decision.submissionId).toBe("sub-1234-abcd");
    expect(again.body.outOfScopeSpellings).toEqual(["ws-042"]);
  });

  it("rejects a malformed submission id and records nothing", async () => {
    for (const submissionId of ["short", "has spaces in it", "x".repeat(65), 12345678, "dots.are.not.ok"]) {
      const res = await post({ to: "suspected", submissionId });
      expect(res.status).toBe(400);
    }
    expect(await hostScopeStore.load("c1")).toEqual([]);
  });

  it("refuses the same submission id for a different status or host", async () => {
    expect((await post({ to: "suspected", submissionId: "sub-5678-efgh" })).status).toBe(200);
    expect((await post({ to: "confirmed", submissionId: "sub-5678-efgh" })).status).toBe(409);
    expect((await post({ to: "suspected", submissionId: "sub-5678-efgh" }, "ws-other")).status).toBe(409);
    expect(await hostScopeStore.load("c1")).toHaveLength(1);
  });

  it("records a retried id again when another decision for the host came in between", async () => {
    const clear = { to: "cleared", reason: "EDR covers the window", submissionId: "sub-2468-aceg" };
    expect((await post(clear)).status).toBe(200); // A's answer is lost
    expect((await post({ to: "unknown" })).status).toBe(200); // B reopens the host
    const again = await post({ ...clear, reason: "re-checked after the reopen" }); // A presses Clear again
    expect(again.status).toBe(200);
    const decisions = await hostScopeStore.load("c1");
    expect(decisions.map((d) => d.to)).toEqual(["cleared", "unknown", "cleared"]);
    expect(decisions[2].reason).toBe("re-checked after the reopen");
    const row = again.body.hosts.find((h: { name: string }) => h.name === "ws-042");
    expect(row.effectiveStatus).toBe("cleared");
    expect(row.decision.reason).toBe("re-checked after the reopen");
  });

  it("still records every decision sent without a submission id", async () => {
    await post({ to: "suspected" });
    await post({ to: "suspected" });
    expect(await hostScopeStore.load("c1")).toHaveLength(2);
  });

  it("serves the submission id on the GET row's decision", async () => {
    await post({ to: "suspected", submissionId: "sub-9999-zzzz" });
    const res = await request(app).get("/cases/c1/host-scope");
    const row = res.body.hosts.find((h: { name: string }) => h.name === "ws-042");
    expect(row.decision.submissionId).toBe("sub-9999-zzzz");
  });
});
