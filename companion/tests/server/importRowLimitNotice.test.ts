import { afterEach, beforeEach, describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { pollFor } from "../helpers/poll.js";

// An import that loses rows to DFIR_MAX_EVENTS must say so where the analyst looks: in the last-import
// record behind the banner, and in the activity log (which still says it after the next import).

const saved = process.env.DFIR_MAX_EVENTS;
beforeEach(() => {
  process.env.DFIR_MAX_EVENTS = "3";
});
afterEach(() => {
  if (saved === undefined) delete process.env.DFIR_MAX_EVENTS;
  else process.env.DFIR_MAX_EVENTS = saved;
});

const defender = (n: number): string =>
  Array.from({ length: n }, (_, i) =>
    JSON.stringify({
      Timestamp: new Date(Date.UTC(2026, 2, 1, 8, i)).toISOString(),
      DeviceName: "ws01.example.test",
      ActionType: "ProcessCreated",
      FileName: `app${i}.exe`,
      FolderPath: `C:\\apps\\app${i}.exe`,
      ProcessCommandLine: `app${i}.exe`,
      InitiatingProcessFileName: "explorer.exe",
      ReportId: i,
    }),
  ).join("\n");

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-row-limit-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const app = createApp(store, {
    pipeline: buildRuntimePipeline({
      provider: undefined,
      stateStore,
      store,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    }),
    stateStore,
    superTimelineStore: new SuperTimelineStore(store),
    importMetaStore: new ImportMetaStore(store),
    activityLogStore: new ActivityLogStore(store),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  return { app };
}

type App = Awaited<ReturnType<typeof makeApp>>["app"];

async function settled(app: App, file: string) {
  const meta = await pollFor(`import-meta for ${file}`, async () => {
    const m = (await request(app).get("/cases/c1/import-meta")).body as {
      lastImportFile: string;
      cutAtLimit?: number;
    };
    return m.lastImportFile === file ? m : undefined;
  });
  const line = await pollFor("the import's activity line", async () => {
    const text = JSON.stringify((await request(app).get("/cases/c1/activity-log")).body);
    return text.includes("event(s)") ? text : undefined;
  });
  return { meta, line };
}

describe("rows cut by the import row limit are reported", () => {
  it("on an uploaded file", async () => {
    const { app } = await makeApp();
    const res = await request(app)
      .post("/cases/c1/import")
      .send({ text: defender(8), filename: "d.json" });
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    const { meta, line } = await settled(app, res.body.file);
    expect(meta.cutAtLimit).toBe(5);
    expect(line).toContain("5 rows cut by the row limit");
  });

  it("not on an import that fits", async () => {
    const { app } = await makeApp();
    const res = await request(app)
      .post("/cases/c1/import")
      .send({ text: defender(3), filename: "d.json" });
    const { meta, line } = await settled(app, res.body.file);
    expect(meta.cutAtLimit).toBeUndefined();
    expect(line).not.toContain("row limit");
  });

  it("on a file imported by its path", async () => {
    const { app } = await makeApp();
    const path = join(await mkdtemp(join(tmpdir(), "dfir-row-limit-src-")), "d.json");
    await writeFile(path, defender(8));
    const res = await request(app).post("/cases/c1/import-file").send({ path });
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    const { meta } = await settled(app, res.body.file);
    expect(meta.cutAtLimit).toBe(5);
  });
});
