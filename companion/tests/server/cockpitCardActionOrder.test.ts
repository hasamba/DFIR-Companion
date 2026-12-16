import { beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";

// A card action finds its card and writes its decision; it never reads the story. While it derived
// the story in slices, two actions on one card could finish their derives out of order, so the later
// click was written first and the earlier one won. Here the first story derive is held back to force
// that order: the actions must still apply in the order they arrive.

const storyCalls = { count: 0 };
vi.mock("../../src/analysis/cockpitStoryYielding.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/analysis/cockpitStoryYielding.js")>();
  return {
    ...real,
    deriveCockpitStoryYielding: async (...args: Parameters<typeof real.deriveCockpitStoryYielding>) => {
      const call = ++storyCalls.count;
      if (call === 1) await new Promise((r) => setTimeout(r, 150)); // the first derive is slow
      return real.deriveCockpitStoryYielding(...args);
    },
  };
});

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-cockpit-order-"));
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const app = createApp(cases, { stateStore });
  await request(app)
    .post("/cases")
    .send({ caseId: "c1", name: "Case", investigator: "Case Owner", aiProvider: null });
  await stateStore.save({
    ...emptyState("c1"),
    findings: [
      {
        id: "f1",
        severity: "Critical",
        confidence: 95,
        title: "Credential theft",
        description: "LSASS access",
        relatedIocs: [],
        sourceScreenshots: [],
        mitreTechniques: ["T1003"],
        relatedEventIds: ["e1"],
        firstSeen: "2026-07-30T09:00:00.000Z",
        lastUpdated: "2026-07-30T10:00:00.000Z",
        status: "open",
      },
    ],
    forensicTimeline: [
      {
        id: "e1",
        timestamp: "2026-07-30T09:00:00.000Z",
        description: "LSASS access",
        severity: "Critical",
        mitreTechniques: ["T1003"],
        relatedFindingIds: ["f1"],
        sourceScreenshots: [],
      },
    ],
    updatedAt: "2026-07-30T10:00:00.000Z",
  });
  return app;
}

const PATH = "/cases/c1/cockpit/cards/lead%3Afinding%3Af1";

beforeEach(() => {
  storyCalls.count = 0;
});

describe("cockpit card actions apply in the order they arrive", () => {
  it("two defers on one card: the later click wins", async () => {
    const app = await makeApp();
    const first = request(app)
      .patch(PATH)
      .send({ action: "defer", actor: "Alice", value: "2099-01-01T00:00:00.000Z" })
      .then((res) => res);
    await new Promise((r) => setTimeout(r, 30)); // the second click arrives after the first
    const second = await request(app)
      .patch(PATH)
      .send({ action: "defer", actor: "Bob", value: "2099-06-01T00:00:00.000Z" });
    const firstRes = await first;
    expect(firstRes.status).toBe(200);
    expect(second.status).toBe(200);

    const history = await request(app).get("/cases/c1/cockpit/history");
    expect(history.body.history.map((h: { actor: string }) => h.actor)).toEqual(["Alice", "Bob"]);
    const cockpit = await request(app).get("/cases/c1/cockpit?investigator=Alice");
    expect(cockpit.body.parked[0]).toMatchObject({
      id: "lead:finding:f1",
      deferredUntil: "2099-06-01T00:00:00.000Z",
    });
  });

  it("answers only the card's decision, as before, and derives no story for the action", async () => {
    const app = await makeApp();
    const res = await request(app)
      .patch(PATH)
      .send({ action: "defer", actor: "Alice", value: "2099-01-01T00:00:00.000Z" });
    expect(res.status).toBe(200);
    expect(Object.keys(res.body)).toEqual(["decision"]);
    expect(res.body.decision).toEqual({
      cardId: "lead:finding:f1",
      updatedAt: expect.any(String),
      updatedBy: "Alice",
      deferredUntil: "2099-01-01T00:00:00.000Z",
    });
    expect(storyCalls.count).toBe(0);
    // The GET still shows the story.
    const cockpit = await request(app).get("/cases/c1/cockpit");
    expect(cockpit.status).toBe(200);
    expect(cockpit.body.story).toBeDefined();
    expect(storyCalls.count).toBe(1);
  });
});
