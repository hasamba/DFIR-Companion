import { afterEach, describe, expect, it } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { hashManifestValue } from "../../src/analysis/analysisRunHash.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { TaggerStore, type PackRulesProvider } from "../../src/analysis/taggerStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { createApp, setServerLogger } from "../../src/server.js";
import { createConsoleLogger } from "../../src/logging/logger.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #3592: replaying a tagger run must grade with the rules it records. The preflight only allows a
// replay while the parent's rules are the active ones; rules that change after that check (a pack
// switched, a rules file saved, while the replay waits for the case) refuse the replay instead of
// grading with one set and recording the parent's hash.

const PACK_A = `svc:
  description: Windows service installed
  any:
    - { field: message, contains: ['7045'] }
  tags: ['win-service']
  severity: High
`;
const PACK_B = `never-matches:
  any:
    - { field: message, contains: ['no-such-text-anywhere'] }
  tags: ['nothing']
  severity: High
`;

function ev(p: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: "2026-06-01T00:00:00Z",
    description: "d",
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}

const UNTAGGED = ev({
  id: "e1",
  message: "A new service was installed 7045 on ws01.corp.example",
  severity: "Low",
});

const dirs: string[] = [];
afterEach(async () => {
  delete process.env.TAGGER_RULES_FILE;
  await Promise.all(dirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

async function setup() {
  delete process.env.TAGGER_RULES_FILE;
  const dir = await mkdtemp(join(tmpdir(), "dfir-tagger-replay-rules-"));
  dirs.push(dir);
  setServerLogger(createConsoleLogger("error"));
  const cases = new CaseStore(dir);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const runStore = new AnalysisRunStore(cases, { appVersion: "0.33.0" });
  const lock = new StateLock();
  const packState = { active: PACK_A };
  const pack: PackRulesProvider = {
    async activeRules() {
      const isA = packState.active === PACK_A;
      return {
        text: packState.active,
        path: isA ? "/packs/a.yaml" : "/packs/b.yaml",
        id: isA ? "pack-a" : "pack-b",
        label: isA ? "rule pack A (2026-09-01)" : "rule pack B (2026-09-02)",
      };
    },
  };
  // No user copy and no bundled default: the pack is the active source.
  const taggerStore = new TaggerStore(join(dir, "user-tags.yaml"), [join(dir, "missing-default.yaml")], {
    pack,
  });
  const app = createApp(cases, {
    stateStore,
    tagsStore: new TagsStore(cases),
    taggerStore,
    superTimelineStore: new SuperTimelineStore(cases),
    analysisRunStore: runStore,
    appVersion: "0.33.0",
    stateLock: lock,
  });
  const seeded = await stateStore.load("c1");
  await stateStore.save({ ...seeded, forensicTimeline: [UNTAGGED] });
  expect((await request(app).post("/cases/c1/tagger/run")).status).toBe(200);
  const parent = (await runStore.list("c1")).find((r) => r.kind === "deterministic");
  expect(parent).toBeDefined();
  expect(parent!.versions.rules).toBe(hashManifestValue(PACK_A));
  // Undo the manual run's tagging, so the replay has something to change.
  const tagged = await stateStore.load("c1");
  await stateStore.save({ ...tagged, forensicTimeline: [UNTAGGED] });
  return { app, lock, runStore, stateStore, taggerStore, packState, parent: parent! };
}

async function children(runStore: AnalysisRunStore, parentId: string) {
  return (await runStore.list("c1")).filter((r) => r.parentRunId === parentId);
}

describe("tagger replay grades with the rules it records (#3592)", () => {
  it("refuses when the rules change after the preflight, and leaves the case untouched", async () => {
    const { app, runStore, stateStore, taggerStore, packState, parent } = await setup();
    // The preflight's read sees A; every read after it sees B.
    const readActive = taggerStore.readActive.bind(taggerStore);
    taggerStore.readActive = async () => {
      const active = await readActive();
      packState.active = PACK_B;
      return active;
    };

    const replay = await request(app).post(`/cases/c1/analysis-runs/${parent.id}/replay`);
    expect(replay.status).toBe(500);
    expect(replay.body.error).toMatch(/rules changed/);
    expect(await children(runStore, parent.id)).toHaveLength(0);
    const event = (await stateStore.load("c1")).forensicTimeline.find((e) => e.id === "e1");
    expect(event?.severity).toBe("Low");
  });

  it("refuses when the rules change while the replay waits for the case's state lock", async () => {
    const { app, lock, runStore, stateStore, packState, parent } = await setup();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let entered!: () => void;
    const holding = new Promise<void>((resolve) => {
      entered = resolve;
    });
    const held = lock.runExclusive("c1", async () => {
      entered();
      await gate;
    });
    await holding;

    const replay = request(app)
      .post(`/cases/c1/analysis-runs/${parent.id}/replay`)
      .then((r) => r);
    await new Promise((resolve) => setTimeout(resolve, 300));
    // A rule pack is switched while the replay waits for the case.
    packState.active = PACK_B;
    release();
    await held;

    const res = await replay;
    expect(res.status).toBe(500);
    expect(res.body.error).toMatch(/rules changed/);
    expect(await children(runStore, parent.id)).toHaveLength(0);
    const event = (await stateStore.load("c1")).forensicTimeline.find((e) => e.id === "e1");
    expect(event?.severity).toBe("Low");
  });

  it("grades and records the active rules when nothing changes", async () => {
    const { app, runStore, stateStore, parent } = await setup();

    const replay = await request(app).post(`/cases/c1/analysis-runs/${parent.id}/replay`);
    expect(replay.status).toBe(200);
    const kids = await children(runStore, parent.id);
    expect(kids).toHaveLength(1);
    expect(kids[0].versions.rules).toBe(hashManifestValue(PACK_A));
    const event = (await stateStore.load("c1")).forensicTimeline.find((e) => e.id === "e1");
    expect(event?.severity).toBe("High");
  });
});
