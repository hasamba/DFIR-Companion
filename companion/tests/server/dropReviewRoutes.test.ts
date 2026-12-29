import { mkdtemp, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { dropReviewStoreFor, type ReviewFile } from "../../src/analysis/dropReviewStore.js";
import { createConsoleLogger } from "../../src/logging/logger.js";
import { getServerLogger, setServerLogger } from "../../src/logging/serverLogger.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #4334: the routes behind the review card. Synthetic values only.
const file = (relpath: string, type: string, size = 100): ReviewFile => ({
  ...{ relpath, type, size, mtimeMs: 1, from: "2026-03-01T08:00:00Z", to: "" },
});
const FILES = [
  file("audit.json", "cloud-audit"),
  file("out/a.log", "container", 300 * 1024 * 1024),
  file("out/b.log", "container"),
  file("web.pcap", "pcap"),
  file("Hunt1/hunt_info.json", "velo-hunt"),
];
const URL = "/cases/c1/drop/review";

let was: string | undefined;
beforeAll(() => {
  was = process.env.DFIR_DROP_ENABLED;
  process.env.DFIR_DROP_ENABLED = "off";
});
afterAll(() => {
  if (was === undefined) delete process.env.DFIR_DROP_ENABLED;
  else process.env.DFIR_DROP_ENABLED = was;
});

async function world(files = FILES) {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-review-routes-")));
  const activityLogStore = new ActivityLogStore(store);
  const dropStatusStore = new DropStatusStore(store);
  const app = createApp(store, { activityLogStore, dropStatusStore });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await mkdir(join(store.caseDir("c1"), "drop"), { recursive: true });
  const reviews = dropReviewStoreFor(store);
  if (files.length) await reviews.open("c1", { id: "r1", createdAt: "2026-03-02T00:00:00Z", files });
  return { app, store, reviews, activityLogStore, dropStatusStore };
}

describe("drop review routes (#4334)", () => {
  it("lists each type with its advice, counts and what the case can hold", async () => {
    const { app } = await world();
    const { body, status } = await request(app).get(URL);
    expect(status).toBe(200);
    expect(body.review).toMatchObject({ id: "r1", files: 5, lacksAudit: false });
    expect(body.review.freeBytes).toBeGreaterThan(0);
    const rows = Object.fromEntries(body.review.types.map((t: { id: string }) => [t.id, t]));
    expect(rows["cloud-audit"]).toMatchObject({ files: 1, advice: "import", choice: "import" });
    expect(rows.container).toMatchObject({ files: 2, advice: "part", choice: "choose", picked: [] });
    expect(rows.pcap.choice).toBe("later");
    expect(rows["velo-hunt"].whole).toBe(true);
    expect(JSON.stringify(body)).not.toContain("a.log"); // names only on request
    const list = await request(app).get(`${URL}/files?type=container`);
    expect(list.body.files.map((f: ReviewFile) => f.relpath)).toEqual(["out/a.log", "out/b.log"]);
  });

  it("starts with the choices, records who chose what, and shows what waits", async () => {
    const { app, store, activityLogStore } = await world();
    const choices = { container: { choice: "choose", picked: ["out/b.log"] } };
    const res = await request(app).post(`${URL}/start`).send({ id: "r1", choices, actor: "alice" });
    expect(res.body).toEqual({ importing: 3, later: 2 });
    const { body } = await request(app).get(URL);
    expect(body.review).toBeNull();
    expect(body.later.map((t: { id: string; files: number }) => [t.id, t.files])).toEqual([
      ["container", 1],
      ["pcap", 1],
    ]);
    const log = await activityLogStore.load("c1");
    expect(log.find((e) => e.action === "drop-review-start")).toMatchObject({ actor: "alice" });
    const text = await readFile(join(store.caseDir("c1"), "drop", "drop-log.txt"), "utf8");
    expect(text).toMatch(/drop review by alice/);
    expect(text).toMatch(/web\.pcap.*set to Later/);
    expect(text).toMatch(/out\/b\.log.*chosen for import/);
  });

  it("imports waiting files by type or one by one", async () => {
    const { app, reviews } = await world();
    const later = { choice: "later" as const, picked: [] };
    await reviews.start("c1", "r1", { container: later, "velo-hunt": later });
    const send = (body: object) => request(app).post(`${URL}/later/import`).send(body);
    expect((await send({ paths: ["out/a.log", "Hunt1/hunt_info.json"] })).body).toEqual({ importing: 1 }); // a hunt: whole only
    expect((await send({ types: ["velo-hunt"] })).body).toEqual({ importing: 1 });
    expect((await send({})).status).toBe(400);
    const list = await request(app).get(`${URL}/files?type=container&list=later`);
    expect(list.body.files).toHaveLength(1);
  });

  it("refuses a review that is no longer open, a wrong choice and an unknown case", async () => {
    const { app } = await world();
    const start = (body: object) => request(app).post(`${URL}/start`).send(body);
    expect((await start({ id: "old", choices: {} })).status).toBe(409);
    expect((await start({ id: "r1", choices: { "velo-hunt": { choice: "choose" } } })).status).toBe(400);
    expect((await start({ id: "r1", choices: { pcap: { choice: "delete" } } })).status).toBe(400);
    const put = (id: string) =>
      request(app)
        .put(`${URL}/choices`)
        .send({ id, choices: { pcap: { choice: "import" } } });
    expect((await put("r1")).body).toEqual({ saved: true });
    expect((await put("old")).status).toBe(409);
    expect(
      (await request(app).get(URL)).body.review.types.find((t: { id: string }) => t.id === "pcap").choice,
    ).toBe("import");
    expect((await request(app).get("/cases/nope/drop/review")).status).toBe(404);
  });

  it("says when a drop has no audit or endpoint log", async () => {
    const { app } = await world([file("web.pcap", "pcap")]);
    expect((await request(app).get(URL)).body.review.lacksAudit).toBe(true);
  });

  it("Run on the raw files leaves the ones that wait for a choice", async () => {
    const { app, store, dropStatusStore } = await world();
    await writeFile(join(store.caseDir("c1"), "drop", "web.pcap"), "x");
    const pending = {
      ...{ relpath: "web.pcap", ext: ".pcap", bytes: 1 },
      ...{ configured: true, suggestedTool: "suricata" },
    };
    await dropStatusStore.record("c1", {
      dropPath: "",
      imported: [],
      failed: [],
      pendingRawInputs: [pending as never],
    });
    const rows = async () => (await dropStatusStore.load("c1")).pendingRawInputs;
    const before = await rows();
    const res = await request(app).post("/cases/c1/drop/run-pending").send({});
    expect(res.body).toMatchObject({ ran: 0, failed: 0, skipped: 1, withheld: 1 });
    expect(await rows()).toEqual(before); // held, not "no tool": the row stays as it was (#4350)
    expect(existsSync(join(store.caseDir("c1"), "drop", "web.pcap"))).toBe(true);
    await writeFile(join(store.stateDir("c1"), "drop-review.json"), "{ broken");
    expect((await request(app).post("/cases/c1/drop/run-pending").send({})).status).toBe(500);
    expect((await request(app).get(URL)).body.error).toContain("drop-review.json");
    expect((await stat(join(store.caseDir("c1"), "drop", "web.pcap"))).size).toBe(1);
  });

  it("Run does not count a file with no tool as waiting for a choice (#4350)", async () => {
    const { app, store, dropStatusStore } = await world([]);
    await writeFile(join(store.caseDir("c1"), "drop", "web.pcap"), "x");
    const pending = { relpath: "web.pcap", ext: ".pcap", bytes: 1, configured: false };
    await dropStatusStore.record("c1", {
      dropPath: "",
      imported: [],
      failed: [],
      pendingRawInputs: [pending as never],
    });
    const res = await request(app).post("/cases/c1/drop/run-pending").send({});
    expect(res.body).toMatchObject({ ran: 0, failed: 0, skipped: 1, withheld: 0 });
  });
});

// #4346: a record of the choice that cannot be written is said in the server log; the request succeeds.
describe("a choice that cannot be written down (#4346)", () => {
  const was = getServerLogger();
  afterEach(() => setServerLogger(was));
  const LOG_FAILED = "[drop] c1: drop-log.txt could not be written — ";
  const ACTIVITY_FAILED = "[drop] c1: activity log append failed for case c1: ";

  /** A world whose server warnings are kept, with a directory where drop-log.txt should be. */
  async function unwritable() {
    const warnings: string[] = [];
    // Before createApp: the route keeps the logger it was built with.
    setServerLogger(
      Object.assign(createConsoleLogger("error"), { warn: (m: string) => void warnings.push(m) }),
    );
    const w = await world();
    await mkdir(join(w.store.caseDir("c1"), "drop", "drop-log.txt"));
    const said = (prefix: string) => warnings.filter((m) => m.startsWith(prefix)).length;
    return { ...w, said };
  }

  it("Start and Import from Later still succeed, and each logs the lost drop-log lines", async () => {
    const { app, activityLogStore, said } = await unwritable();
    const res = await request(app).post(`${URL}/start`).send({ id: "r1", choices: {}, actor: "alice" });
    expect(res.status).toBe(200);
    expect(said(LOG_FAILED)).toBe(1);
    const log = await activityLogStore.load("c1");
    expect(log.find((e) => e.action === "drop-review-start")).toMatchObject({ actor: "alice" });
    const later = await request(app)
      .post(`${URL}/later/import`)
      .send({ types: ["pcap"] });
    expect(later.body).toEqual({ importing: 1 });
    expect(said(LOG_FAILED)).toBe(2);
    expect(said(ACTIVITY_FAILED)).toBe(0);
  });

  it("says so too when the activity log cannot be written either", async () => {
    const { app, store, said } = await unwritable();
    const activity = join(store.metadataDir("c1"), "activity.jsonl");
    await rm(activity, { force: true });
    await mkdir(activity, { recursive: true });
    const res = await request(app).post(`${URL}/start`).send({ id: "r1", choices: {} });
    expect(res.status).toBe(200);
    expect(said(LOG_FAILED)).toBe(1);
    expect(said(ACTIVITY_FAILED)).toBe(1);
  });
});

describe("the report names what was not examined", () => {
  it("by type and count, without a file name", async () => {
    const { store, reviews } = await world();
    const writer = new ReportWriter(store, new StateStore(store), {
      reportMeta: {
        load: async () => ({ ...emptyReportMeta(), investigationLimitations: "One host was wiped." }),
      } as never,
    });
    const limits = async (): Promise<string> => {
      const md = await readFile((await writer.writeAll("c1")).markdown, "utf8");
      return md.split("## 2.2 Investigation limitations")[1].split("\n## ")[0];
    };
    expect(await limits()).toContain("One host was wiped.");
    expect(await limits()).toContain("5 collected files were not examined");
    await reviews.start("c1", "r1", { container: { choice: "import", picked: [] } });
    expect(await limits()).toMatch(/1 collected file was not examined.*Packet captures.* \(1\)/);
    expect(await limits()).not.toContain("web.pcap");
    await reviews.importLater("c1", () => true);
    expect(await limits()).not.toContain("not examined");
  });
});
