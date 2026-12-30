// The rewritten query, run with the values typed into the Parameters box, must match the same rows
// as the original (#4388). The AST comparison alone does not cover the runtime path.
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { beforeAll, describe, expect, it } from "vitest";
import { parseHuntQueryWithLiterals } from "../../src/analysis/huntQueryParser.js";
import { replaceWithVariables } from "../../src/analysis/huntLibraryRewrite.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { formatParameters, parseParameters } from "../../../public/js/hunt-parameters.js";

function event(id: string, at: number, overrides: Partial<ForensicEvent>): ForensicEvent {
  return {
    id,
    timestamp: `2026-07-31T10:0${at}:00.000Z`,
    description: id,
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...overrides,
  };
}

const events = [
  event("e1", 1, {
    asset: "ACME-DC01",
    commandLine: "007",
    description: 'run a, "b" now',
    srcIp: "192.0.2.7",
    port: 445,
  }),
  event("e2", 2, { asset: "ACME-WS01", commandLine: "7", description: "run a then b" }),
  event("e3", 3, { asset: "ACME-DC01", commandLine: "x", description: "lockout" }),
];

let app: ReturnType<typeof createApp>;

beforeAll(async () => {
  const cases = new CaseStore(join(await mkdtemp(join(tmpdir(), "dfir-hunt-library-run-")), "cases"));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: events });
  app = createApp(cases, { stateStore });
});

async function run(query: string, parameters: object = {}): Promise<string[]> {
  const res = await request(app)
    .post("/cases/c1/hunt-query/execute")
    .send({ query, dataset: "forensic", parameters });
  expect(res.status, JSON.stringify(res.body)).toBe(200);
  return res.body.chains
    ? res.body.chains.map((c: { steps: { eventId: string }[] }) => c.steps.map((s) => s.eventId).join(">"))
    : res.body.events.map((e: ForensicEvent) => e.id);
}

const QUERIES = [
  'host.name="ACME-DC01" AND process.command_line="007"',
  "host.name=ACME-DC01",
  'process.command_line="7"',
  "process.command_line=7",
  'description contains "a, \\"b\\""',
  'description="run a then b"',
  'timestamp between "2026-07-31T10:02:00Z" and "2026-07-31T10:09:00Z"',
  'ioc="192.0.2.7"',
  "destination.port=445",
  'sequence by host.name within 1h (process.command_line="007") without (description="nobody") then (description="lockout")',
];

describe("a library hunt matches what the saved hunt matched", () => {
  it.each(QUERIES)("%s", async (query) => {
    const { literals } = parseHuntQueryWithLiterals(query);
    const picks = literals.map((literal, i) => ({ start: literal.start, varName: `v${i}` }));
    const rewritten = replaceWithVariables(query, picks).query;
    const typed = Object.fromEntries(literals.map((literal, i) => [`v${i}`, String(literal.value)]));
    const expected = await run(query);
    expect(expected.length).toBeGreaterThan(0);
    expect(await run(rewritten, parseParameters(formatParameters(typed)))).toEqual(expected);
  });
});

describe("the library never reads the super-timeline (#4388)", () => {
  it("has no import of its store", async () => {
    const files = [
      "analysis/huntLibraryClientValues.ts",
      "analysis/huntLibraryRewrite.ts",
      "analysis/huntLibraryStore.ts",
      "analysis/huntLibraryFile.ts",
      "routes/huntLibrary.ts",
      "routes/huntLibraryKnown.ts",
    ];
    for (const file of files) {
      const text = await readFile(new URL(`../../src/${file}`, import.meta.url), "utf8");
      expect(text, file).not.toMatch(/superTimelineStore|SuperTimelineStore|superTimelineSearch/);
    }
  });
});
