import { describe, it, expect } from "vitest";
import { applyNegativeAnswerCoverage } from "../../src/analysis/negativeAnswerCoverage.js";
import { buildCollectionInventory } from "../../src/analysis/collectionInventory.js";
import {
  emptyState,
  type ForensicEvent,
  type InvestigationQuestion,
  type InvestigationState,
} from "../../src/analysis/stateTypes.js";
import type { VeloHuntJob } from "../../src/analysis/veloHuntStore.js";

// #3204: an empty hunt launched before the end of the case scope window could not have seen what
// happened after it, so it settles a negative answer only when a hunt that reached the host was
// launched at or after that end.

const MFT = "Windows.NTFS.MFT";
const DAY = "2026-08-26";
const END = `${DAY}T20:00:00.000Z`;
const EARLY = `${DAY}T09:00:00.000Z`;
const LATE = `${DAY}T21:00:00.000Z`;
const WS01 = { clientId: "C.1", hostname: "WS01", fqdn: "", os: "windows" };
const WS02 = { clientId: "C.2", hostname: "WS02", fqdn: "", os: "windows" };

const sigma = (id: string, host: string): ForensicEvent => ({
  id,
  timestamp: `${DAY}T19:00:00.000Z`,
  description: `Sigma hit ${id}`,
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: host,
  sources: ["Chainsaw"],
});

function hunt(huntId: string, launchedAt: string, reachedClients = [WS01]): VeloHuntJob {
  return {
    bundleId: "b1",
    bundleName: "Bundle",
    artifacts: [MFT],
    emptyArtifacts: [MFT],
    huntId,
    launchedAt,
    waitMinutes: 5,
    collectAt: launchedAt,
    status: "imported",
    clientCounts: { scheduled: reachedClients.length, completed: reachedClients.length, errors: 0 },
    reachedClients,
  };
}

const fileQ = (host: string): InvestigationQuestion => ({
  id: `q_files_${host.toLowerCase()}`,
  question: `Were files encrypted on ${host}?`,
  status: "answered",
  answer: `No confirmed data encryption was observed on ${host}.`,
  pointer: "",
});

function run(jobs: VeloHuntJob[], windowEnd: string | undefined, hosts = ["WS01"]): InvestigationState {
  const events = hosts.map((h, i) => sigma(`e${i}`, h));
  const state = { ...emptyState("c1"), forensicTimeline: events, keyQuestions: hosts.map(fileQ) };
  const inv = buildCollectionInventory({ events, hunts: jobs });
  return applyNegativeAnswerCoverage(state, inv, windowEnd ? { windowEnd } : {});
}

describe("negative-answer coverage and the hunt's launch time (#3204)", () => {
  it("does not settle on an empty hunt launched before the case window end", () => {
    const out = run([hunt("H.1", EARLY)], END);
    expect(out.keyQuestions[0].status).toBe("partial");
    expect(out.keyQuestions[0].answer).toContain(
      `Not settled — the empty ${MFT} hunt on WS01 ran before the end of the case window (${END}); collect ${MFT} again.`,
    );
    expect(out.keyQuestions[0].collect?.artifact).toBe(MFT);
    expect(out.nextSteps).toHaveLength(1);
    expect(out.nextSteps[0].id).toMatch(/^ns-coverage-/);
    expect(out.nextSteps[0].action).toMatch(new RegExp(`^Collect ${MFT} again on WS01`));
    expect(out.nextSteps[0].collect?.artifact).toBe(MFT);
    // Running the pass again changes nothing more.
    const inv = buildCollectionInventory({ events: out.forensicTimeline, hunts: [hunt("H.1", EARLY)] });
    expect(applyNegativeAnswerCoverage(out, inv, { windowEnd: END })).toEqual(out);
  });

  it("settles on an empty hunt launched after the case window end", () => {
    const out = run([hunt("H.1", LATE)], END);
    expect(out.keyQuestions[0].status).toBe("answered");
    expect(out.nextSteps).toHaveLength(0);
  });

  it("counts a hunt launched exactly at the window end as settling", () => {
    expect(run([hunt("H.1", END)], END).keyQuestions[0].status).toBe("answered");
  });

  it("keeps today's settlement when the case has no scope end, or an unparseable one", () => {
    expect(run([hunt("H.1", EARLY)], undefined).keyQuestions[0].status).toBe("answered");
    expect(run([hunt("H.1", EARLY)], "not a date").keyQuestions[0].status).toBe("answered");
  });

  it("settles when any hunt that reached the host was launched late enough", () => {
    const out = run([hunt("H.1", EARLY), hunt("H.2", LATE)], END);
    expect(out.keyQuestions[0].status).toBe("answered");
  });

  it("keeps the launch time per host when two hunts merge", () => {
    const jobs = [hunt("H.1", LATE, [WS01]), hunt("H.2", EARLY, [WS02])];
    const out = run(jobs, END, ["WS01", "WS02"]);
    expect(out.keyQuestions.map((q) => q.status)).toEqual(["answered", "partial"]);
    expect(out.keyQuestions[1].answer).toContain(`hunt on WS02 ran before the end of the case window`);
  });

  it("does not settle, and does not claim the hunt ran early, when its launch time is unreadable", () => {
    const out = run([hunt("H.1", "")], END);
    expect(out.keyQuestions[0].status).toBe("partial");
    expect(out.keyQuestions[0].answer).toContain(
      `Not settled — the empty ${MFT} hunt on WS01 has no recorded launch time, so it may have run before the end of the case window (${END}); collect ${MFT} again.`,
    );
    expect(out.nextSteps[0].action).toContain(
      "the empty hunt may have run before the end of the case window",
    );
    expect(out.nextSteps[0].rationale).toContain("with no recorded launch time");
    expect(out.nextSteps[0].rationale).not.toMatch(/hunt launched before/);
  });
});
