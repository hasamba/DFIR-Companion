// What a typed $id finds, before and after the Parameters box fix (#4388). `before` is the value the
// old box sent (any finite number became a number); `after` is what parseParameters sends now.
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { beforeAll, describe, expect, it } from "vitest";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { parseParameters } from "../../../public/js/hunt-parameters.js";

const event = (id: string, overrides: Partial<ForensicEvent>): ForensicEvent => ({
  id,
  timestamp: "2026-07-31T10:00:00.000Z",
  description: "row",
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...overrides,
});

let app: ReturnType<typeof createApp>;

beforeAll(async () => {
  const cases = new CaseStore(join(await mkdtemp(join(tmpdir(), "dfir-hunt-params-")), "cases"));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  await stateStore.save({
    ...emptyState("c1"),
    forensicTimeline: [
      event("text007", { commandLine: "007" }),
      event("text7", { commandLine: "7" }),
      event("text1000", { commandLine: "1000" }),
      event("number7", { port: 7 }),
      event("number1000", { port: 1000 }),
    ],
  });
  app = createApp(cases, { stateStore });
});

async function found(query: string, id: unknown): Promise<string[]> {
  const res = await request(app)
    .post("/cases/c1/hunt-query/execute")
    .send({ query, dataset: "forensic", parameters: { id } });
  return res.body.events.map((e: ForensicEvent) => e.id).sort();
}

const TEXT = "process.command_line=$id";
const NUMBER = "destination.port=$id";

describe("a typed number, before and after", () => {
  it.each([
    // typed, query, rows before, rows after
    ["007", TEXT, ["text7"], ["text007"]],
    ["007", NUMBER, ["number7"], ["number7"]],
    ["7", TEXT, ["text7"], ["text7"]],
    ["7", NUMBER, ["number7"], ["number7"]],
    ["1e3", TEXT, ["text1000"], ["text1000"]],
    ["1e3", NUMBER, ["number1000"], ["number1000"]],
    ["7.0", TEXT, ["text7"], ["text7"]],
  ])("$id=%s in %s", async (typed, query, before, after) => {
    expect(await found(query, Number(typed))).toEqual(before);
    expect(await found(query, parseParameters(`id=${typed}`).id)).toEqual(after);
  });
});
