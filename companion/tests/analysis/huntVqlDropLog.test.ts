import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #3207: an over-cap VQL answer is dropped, never cut — and the drop is logged, so a runaway model
// shows up in the server log instead of vanishing.

let stateStore: StateStore;
let warns: string[];

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-vqldrop-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  warns = [];
  const s = emptyState("c1");
  s.findings.push({
    id: "f1",
    title: "PowerShell download cradle",
    description: "Encoded PowerShell on WS-A",
    severity: "High",
    mitreTechniques: ["T1059.001"],
    relatedIocs: [],
    status: "open",
  } as never);
  await stateStore.save(s);
});

function pipelineAnswering(suggestions: unknown[]): AnalysisPipeline {
  const analyze = vi.fn(async () => ({ rawText: JSON.stringify({ suggestions }) }));
  const noop = (): void => {};
  return new AnalysisPipeline({
    stateStore,
    synthesisProvider: { name: "fake", analyze } as never,
    imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
    logger: { debug: noop, info: noop, error: noop, warn: (m: string) => warns.push(m) } as never,
  });
}

const hunt = (title: string, vql: string) => ({ title, rationale: "r", vql, severity: "High" });

describe("VQL hunt over-cap drop log (#3207)", () => {
  it("drops an over-cap answer, keeps the rest, and logs the drop", async () => {
    const long = "SELECT * FROM pslist() -- " + "x".repeat(20000);
    const out = await pipelineAnswering([
      hunt("runaway", long),
      hunt("ok", "SELECT * FROM pslist()"),
    ]).suggestHunts("c1");
    expect(out.map((s) => s.title)).toEqual(["ok"]);
    expect(warns.some((w) => /dropped 1 of 2 VQL hunt answer\(s\)/.test(w))).toBe(true);
  });

  it("logs nothing when every answer is usable", async () => {
    await pipelineAnswering([hunt("ok", "SELECT * FROM pslist()")]).suggestHunts("c1");
    expect(warns.filter((w) => w.includes("VQL hunt answer"))).toEqual([]);
  });
});
