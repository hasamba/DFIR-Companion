import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline, setServerLogger } from "../../src/server.js";
import { createConsoleLogger } from "../../src/logging/logger.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { TaggerStore } from "../../src/analysis/taggerStore.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3727 through the generic /import route: the dispatch table's pipeline opens the import scope, so a
// Defender row the tagger grades High survives the DFIR_MAX_EVENTS cut. Synthetic rows only.

const RULES = `office-child-ps:
  any:
    - { field: commandLine, contains: ['powershell.exe -nop'] }
  tags: ['office-child']
  severity: High
`;
const line = (i: number, file: string, cmd: string, parent: string, t: string) =>
  JSON.stringify({
    Timestamp: t,
    DeviceName: "ws01.example.test",
    ActionType: "ProcessCreated",
    FileName: file,
    FolderPath: `C:\\Windows\\System32\\${file}`,
    ProcessCommandLine: cmd,
    InitiatingProcessFileName: parent,
    AccountName: "user1",
    ReportId: i,
  });
const evidence = [
  ...[1, 2, 3].map((i) =>
    line(i, `svc${i}.exe`, `svc${i}.exe -run ${i}`, "cmd.exe", `2026-01-01T00:00:0${i}.000Z`),
  ),
  line(
    9,
    "powershell.exe",
    "powershell.exe -nop -w hidden -c iex",
    "WINWORD.EXE",
    "2026-01-02T00:00:00.000Z",
  ),
].join("\n");

let dir: string;
let importLock: ImportLock | undefined;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-pregrade-route-"));
  setServerLogger(createConsoleLogger("error"));
  process.env.DFIR_MAX_EVENTS = "3";
  delete process.env.TAGGER_AUTO;
  delete process.env.TAGGER_SCOPE;
});

afterEach(async () => {
  delete process.env.DFIR_MAX_EVENTS;
  delete process.env.TAGGER_AUTO;
  const until = Date.now() + 15_000;
  while (importLock?.isBusy("c1") && Date.now() < until) await new Promise((r) => setTimeout(r, 25));
  importLock = undefined;
  await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

async function importAndRead(): Promise<ForensicEvent[]> {
  const cases = new CaseStore(join(dir, "cases"));
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const importMetaStore = new ImportMetaStore(cases);
  importLock = new ImportLock();
  const rules = join(dir, "rules.yaml");
  await writeFile(rules, RULES);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store: cases,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(cases, {
    pipeline,
    stateStore,
    importMetaStore,
    tagsStore: new TagsStore(cases, superTimelineStore),
    superTimelineStore,
    taggerStore: new TaggerStore(join(dir, "user.yaml"), [rules]),
    importLock,
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const res = await request(app)
    .post("/cases/c1/import")
    .send({ filename: "DeviceProcessEvents.json", text: evidence });
  expect(res.status, JSON.stringify(res.body)).toBe(202);
  const until = Date.now() + 10_000;
  while (Date.now() < until) {
    if ((await importMetaStore.load("c1")).lastImportedAt) break;
    await new Promise((r) => setTimeout(r, 50));
  }
  while (importLock.isBusy("c1") && Date.now() < until) await new Promise((r) => setTimeout(r, 25));
  return (await stateStore.load("c1")).forensicTimeline;
}

describe("the generic /import route pre-grades a whole-file import (#3727)", () => {
  it("keeps the rule's row past the cap at High", async () => {
    const rows = await importAndRead();
    const ps = rows.find((e) => e.commandLine?.includes("powershell"));
    expect(ps).toMatchObject({ severity: "High", taggerRaisedFrom: "Low" });
  });

  it("with the tagger off the row is still cut, as before", async () => {
    process.env.TAGGER_AUTO = "false";
    const rows = await importAndRead();
    expect(rows.length).toBe(3);
    expect(rows.some((e) => e.commandLine?.includes("powershell"))).toBe(false);
  });
});
