import { copyFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { buildRuntimePipeline, createApp } from "../../src/server.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { pollFor } from "../helpers/poll.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";

const event = (id: string, description: string, over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: "2026-07-31T10:00:00.000Z",
  description,
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...over,
});

let app: ReturnType<typeof createApp>;
let cases: CaseStore;
let stateStore: StateStore;
let superTimelineStore: SuperTimelineStore;
let jobManager: JobManager;

async function build(): Promise<void> {
  jobManager = new JobManager();
  app = createApp(cases, { stateStore, superTimelineStore, jobManager });
}

beforeEach(async () => {
  cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-indicator-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  const state = emptyState("c1");
  state.forensicTimeline = [event("f1", "GET files.acme.example", { asset: "ACME-DC01" })];
  state.iocs = [{ id: "i1", type: "domain", value: "files.acme.example", firstSeen: "2026-07-31" }];
  await stateStore.save(state);
  superTimelineStore = new SuperTimelineStore(cases);
  await superTimelineStore.append("c1", [
    event("s1", "conn to 203.0.113.5", { severity: "Info", asset: "ACME-DC01" }),
    event("s2", "noise", { severity: "Info" }),
  ]);
  await build();
});

const LIST = "203[.]0[.]113[.]5\nfiles.acme.example\n192.0.2.44\nnot an indicator";

interface Result {
  state: string;
  text: string;
  [key: string]: unknown;
}
interface View {
  run: { status: string; [key: string]: unknown };
  results: Result[];
}

const finished = (): Promise<View> =>
  pollFor("the check to finish", async () => {
    const res = await request(app).get("/cases/c1/indicator-check").expect(200);
    const body = res.body as View;
    return body.run && body.run.status !== "running" ? body : undefined;
  });

/** The finished result once a "has the case changed" look, if one was needed, has ended. */
const settled = (): Promise<View & { stale: boolean; verifying?: boolean }> =>
  pollFor("the changed-case look to end", async () => {
    const res = await request(app).get("/cases/c1/indicator-check").expect(200);
    const body = res.body as View & { stale: boolean; verifying?: boolean };
    return body.run.status !== "running" && !body.verifying ? body : undefined;
  });

/**
 * The status reads "done" before the result is saved, and the job is marked finished after the save.
 * Wait for the job before rebuilding the app or touching the saved file.
 */
const jobEnded = () =>
  pollFor("the indicator-check job to end", async () =>
    jobManager.list("c1").find((j) => j.status !== "running"),
  );

const digests = () => {
  const spy = vi.spyOn(caseSqliteWorker, "request");
  return {
    count: () => spy.mock.calls.filter(([message]) => message.op === "forensicDigest").length,
    restore: () => spy.mockRestore(),
  };
};

const start = () => request(app).post("/cases/c1/indicator-check").send({ list: LIST, author: "alice" });

describe("indicator check routes (#4385)", () => {
  it("previews the recognised values and the unread lines", async () => {
    const res = await request(app).post("/cases/c1/indicator-check/parse").send({ list: LIST }).expect(200);
    expect(res.body.values.map((v: { type: string }) => v.type)).toEqual(["ip", "domain", "ip"]);
    expect(res.body.unread.map((u: { text: string }) => u.text)).toEqual(["not an indicator"]);
  });

  it("checks every row, promotes nothing and keeps the result with the case", async () => {
    await start().expect(202);
    const body = await finished();
    expect(body.run).toMatchObject({ status: "done", rowsForensic: 1, rowsSuperOnly: 2 });
    const [ip, domain, absent] = body.results;
    expect(ip).toMatchObject({ state: "found", rows: 1, superOnlyRows: 1, hosts: ["ACME-DC01"] });
    expect(domain).toMatchObject({ state: "found", forensicRows: 1, ioc: { id: "i1" } });
    expect(absent).toMatchObject({
      state: "not-found",
      text: "Not found in 3 rows (forensic 1, super-timeline only 2).",
    });
    expect(ip).not.toHaveProperty("superIds");
    expect((await stateStore.load("c1")).forensicTimeline.map((e) => e.id)).toEqual(["f1"]);
    const job = await jobEnded();
    expect(job).toMatchObject({ kind: "indicator-check", status: "succeeded" });
    await build(); // a restart: the side file is all there is
    expect((await finished()).results[0].rows).toBe(1);
  });

  it("opens the rows of one value, and says when the case changed since", async () => {
    await start().expect(202);
    await finished();
    const rows = await request(app).get("/cases/c1/indicator-check/rows?value=0").expect(200);
    expect(rows.body.rows).toMatchObject([{ id: "s1", where: "super", asset: "ACME-DC01" }]);
    await superTimelineStore.append("c1", [event("s3", "later", { severity: "Info" })]);
    const after = await request(app).get("/cases/c1/indicator-check").expect(200);
    expect(after.body.stale).toBe(true);
    expect(after.body.results[2].text).toContain("The case changed since this check.");
  });

  it("never reads as clean once rows were removed or cut", async () => {
    const state = await stateStore.load("c1");
    state.timeline = [
      {
        timestamp: "2026-07-31",
        description: "Imported, 100 group(s) over the cap (raise it)",
        windowSequence: 0,
        sourceScreenshots: [],
      },
    ];
    await stateStore.save(state);
    await start().expect(202);
    const body = await finished();
    expect(body.results[2].text).toContain("This is not a clean result");
    expect(body.results[2].text).toContain("imports cut 100 group(s) at the import row limit");
  });

  it("says rows were removed by the super-timeline limit", async () => {
    superTimelineStore = new SuperTimelineStore(cases, 2);
    await superTimelineStore.append("c1", [event("s3", "later", { severity: "Info" })]);
    await build();
    expect((await superTimelineStore.meta("c1")).evictedTotal).toBeGreaterThan(0);
    await start().expect(202);
    const body = await finished();
    expect(body.results[2].text).toContain("This is not a clean result");
    expect(body.results[2].text).toContain("removed by the super-timeline limit");
  });

  it("counts the row a case IOC was extracted from, though its text lacks the value", async () => {
    const state = await stateStore.load("c1");
    state.iocs = [
      { id: "i2", type: "domain", value: "evil.example", firstSeen: "2026-07-31", extractedFrom: ["f1"] },
    ];
    await stateStore.save(state);
    await request(app).post("/cases/c1/indicator-check").send({ list: "evil.example" }).expect(202);
    expect((await finished()).results[0]).toMatchObject({ state: "found", rows: 1, forensicRows: 1 });
  });

  it.each([["files.acme.example\nold.acme.example"], ["old.acme.example\nfiles.acme.example"]])(
    "keeps the stored link for both the value and the alias of one IOC: %j",
    async (list) => {
      const state = await stateStore.load("c1");
      state.forensicTimeline = [event("f9", "nothing to read here")];
      state.iocs = [
        {
          id: "i2",
          type: "domain",
          value: "files.acme.example",
          aliasValues: ["old.acme.example"],
          firstSeen: "2026-07-31",
          extractedFrom: ["f9"],
        },
      ];
      await stateStore.save(state);
      await request(app).post("/cases/c1/indicator-check").send({ list }).expect(202);
      const body = await finished();
      expect(body.results.map((r) => r.forensicRows)).toEqual([1, 1]);
    },
  );

  const useDropStatus = async (content?: string): Promise<Result> => {
    const dropStatusStore = new DropStatusStore(cases);
    if (content !== undefined) await writeFile(join(cases.stateDir("c1"), "drop-status.json"), content);
    app = createApp(cases, { stateStore, superTimelineStore, jobManager, dropStatusStore });
    await start().expect(202);
    return (await finished()).results[2];
  };

  it("counts a missing import-status file as nothing waiting", async () => {
    expect((await useDropStatus()).text).toBe("Not found in 3 rows (forensic 1, super-timeline only 2).");
  });

  it("reports unknown coverage when the import-status file is corrupt", async () => {
    const { text } = await useDropStatus("{ not json");
    expect(text).toContain("This is not a clean result");
    expect(text).toContain("the import status file could not be read");
  });

  const editForensicRow = async (): Promise<void> => {
    const [row] = await stateStore.forensicRowsById("c1", ["f1"]);
    await stateStore.updateForensicRows("c1", [
      { ...row, event: { ...row.event, description: "edited in place" } },
    ]);
  };

  it("says the case changed when a forensic row is edited in place after the check", async () => {
    await start().expect(202);
    await finished();
    await editForensicRow();
    const first = await request(app).get("/cases/c1/indicator-check").expect(200);
    expect(first.body).toMatchObject({ verifying: true, stale: false });
    expect(first.body.results[2].text).toContain("Still checking whether the case changed");
    const after = await settled();
    expect(after.stale).toBe(true);
    expect(after.results[2].text).toContain("The case changed since this check.");
  });

  it("is not fully checked when a forensic row is edited while the check reads", async () => {
    const read = superTimelineStore.eventBatches.bind(superTimelineStore);
    superTimelineStore.eventBatches = async function* (caseId: string) {
      await editForensicRow();
      yield* read(caseId);
    };
    await start().expect(202);
    const body = await finished();
    expect(body.results[2].text).toContain("Not fully checked: the case changed during the check");
  });

  it("says the case changed when the newest forensic row is swapped for another", async () => {
    const append = (id: string) => stateStore.appendForensicEvents("c1", [event(id, `row ${id}`)]);
    await append("f2");
    await start().expect(202);
    await finished();
    const [old] = await stateStore.forensicRowsById("c1", ["f2"]);
    await caseSqliteWorker.request({
      op: "deleteEntityRows",
      dbPath: stateStore.databasePath("c1"),
      kind: "forensicTimeline",
      rowIds: [old.rowId],
    });
    await append("f3");
    expect((await stateStore.forensicRowsById("c1", ["f3"]))[0].rowId).toBe(old.rowId);
    expect((await settled()).stale).toBe(true);
  });

  it("computes no digest when the case has not changed", async () => {
    await start().expect(202);
    await finished();
    await jobEnded();
    const seen = digests();
    for (let i = 0; i < 3; i++) {
      const res = await request(app).get("/cases/c1/indicator-check").expect(200);
      expect(res.body).toMatchObject({ stale: false });
      expect(res.body.verifying).toBeUndefined();
    }
    await build(); // a restart reads the gate from the kept result
    const restarted = await settled();
    expect(restarted.run.status).toBe("done"); // an unfinished record would prove nothing here
    expect(restarted.stale).toBe(false);
    expect(seen.count()).toBe(0);
    seen.restore();
  });

  it("takes one digest during a check of a case that holds still", async () => {
    const seen = digests();
    await start().expect(202);
    await finished();
    expect(seen.count()).toBe(1);
    seen.restore();
  });

  it("is not fooled by an older database put back with a counter that reaches the same number", async () => {
    const db = stateStore.databasePath("c1");
    const backup = `${db}.older`;
    const DatabaseSync = loadDatabaseSync();
    const connection = new DatabaseSync(db);
    connection.exec(`VACUUM INTO '${backup}'`);
    connection.close();
    const edit = async (description: string) => {
      const [row] = await stateStore.forensicRowsById("c1", ["f1"]);
      await stateStore.updateForensicRows("c1", [{ ...row, event: { ...row.event, description } }]);
    };
    await edit("what the check read");
    await start().expect(202);
    await finished();
    for (const side of ["-wal", "-shm"]) await rm(`${db}${side}`, { force: true });
    await copyFile(backup, db);
    await edit("something else at the same counter");
    expect((await settled()).stale).toBe(true);
  });

  it("does not call the case changed when only an IOC is added", async () => {
    await start().expect(202);
    await finished();
    await jobEnded();
    // The look answers before it saves the new counter value, so watch the file for it. A read
    // during the replace can fail; that only means "ask again".
    const keptGate = async (): Promise<string | undefined> => {
      try {
        const path = join(cases.stateDir("c1"), "indicator-check.json");
        return JSON.stringify(JSON.parse(await readFile(path, "utf8")).run.forensic);
      } catch {
        return undefined;
      }
    };
    const checkedGate = await keptGate();
    expect(checkedGate).toBeDefined();
    const state = await stateStore.loadOverview("c1");
    state.iocs = [...state.iocs, { id: "i9", type: "ip", value: "192.0.2.44", firstSeen: "2026-07-31" }];
    await stateStore.saveOverview(state);
    const seen = digests();
    expect((await settled()).stale).toBe(false);
    expect(seen.count()).toBe(1);
    expect((await settled()).stale).toBe(false);
    await pollFor("the new counter value to be saved", async () => {
      const gate = await keptGate();
      return gate === checkedGate ? undefined : gate;
    });
    await build(); // the new counter value was kept with the result
    expect((await settled()).stale).toBe(false);
    expect(seen.count()).toBe(1);
    seen.restore();
  });

  it("refuses to add or promote from a run that is no longer the current one", async () => {
    const pipeline = buildRuntimePipeline({
      provider: undefined,
      synthesisProvider: undefined,
      stateStore,
      store: cases,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    app = createApp(cases, { pipeline, stateStore, superTimelineStore, jobManager });
    await start().expect(202);
    const first = (await finished()).run.id as string;
    const rows = await request(app).get("/cases/c1/indicator-check/rows?value=0").expect(200);
    expect(rows.body.runId).toBe(first);

    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const read = superTimelineStore.eventBatches.bind(superTimelineStore);
    superTimelineStore.eventBatches = async function* (caseId: string) {
      await gate;
      yield* read(caseId);
    };
    await start().expect(202);
    const ioc = { type: "ip", value: "192.0.2.44", indicatorRunId: first };
    await request(app).post("/cases/c1/iocs").send(ioc).expect(409);
    await request(app)
      .post("/cases/c1/super-timeline/promote")
      .send({ eventIds: ["s1"], indicatorRunId: first })
      .expect(409);
    release();
    const second = (await finished()).run.id as string;
    expect(second).not.toBe(first);
    expect((await stateStore.load("c1")).iocs).toHaveLength(1);
    expect((await stateStore.load("c1")).forensicTimeline).toHaveLength(1);

    await request(app)
      .post("/cases/c1/iocs")
      .send({ ...ioc, indicatorRunId: second })
      .expect(201);
    await request(app)
      .post("/cases/c1/super-timeline/promote")
      .send({ eventIds: ["s1"], indicatorRunId: second })
      .expect(200);
  });

  it("starts no synthesis when the ticked rows are promoted", async () => {
    const pipeline = buildRuntimePipeline({
      provider: undefined,
      synthesisProvider: undefined,
      stateStore,
      store: cases,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    const synthesize = vi.spyOn(pipeline, "synthesize");
    app = createApp(cases, { pipeline, stateStore, superTimelineStore, jobManager });
    await start().expect(202);
    await finished();
    await request(app)
      .post("/cases/c1/super-timeline/promote")
      .send({ eventIds: ["s1"] })
      .expect(200);
    expect(synthesize).not.toHaveBeenCalled();
    const rows = await request(app).get("/cases/c1/indicator-check/rows?value=0").expect(200);
    expect(rows.body.rows).toMatchObject([{ id: "s1", where: "forensic" }]);
  });

  it("refuses a second check while one runs, and a stopped one is not fully checked", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const read = superTimelineStore.eventBatches.bind(superTimelineStore);
    superTimelineStore.eventBatches = async function* (caseId: string) {
      await gate;
      yield* read(caseId);
    };
    await start().expect(202);
    await start().expect(409);
    await request(app).post("/cases/c1/indicator-check/cancel").expect(202);
    release();
    const body = await finished();
    expect(body.run.status).toBe("cancelled");
    expect(body.results[2].text).toContain("Not fully checked: the check was stopped");
    expect(body.results[2].state).toBe("not-checked");
  });

  it("records a failed pass as not fully checked", async () => {
    superTimelineStore.eventBatches = () => {
      throw new Error("disk read failed");
    };
    await start().expect(202);
    const body = await finished();
    expect(body.run.status).toBe("failed");
    expect(body.results[2].text).toContain("Not fully checked: the check failed");
  });

  it("loads a run the server never finished as not fully checked, and a damaged file as empty", async () => {
    await start().expect(202);
    await finished();
    await jobEnded();
    const path = join(cases.stateDir("c1"), "indicator-check.json");
    const record = JSON.parse(await readFile(path, "utf8"));
    await writeFile(
      path,
      JSON.stringify({ ...record, run: { ...record.run, status: "running" }, results: [] }),
    );
    await build();
    const res = await request(app).get("/cases/c1/indicator-check").expect(200);
    expect(res.body.run.status).toBe("interrupted");
    expect(res.body.results[2].text).toContain("Not fully checked");
    await writeFile(path, "{broken");
    expect((await request(app).get("/cases/c1/indicator-check").expect(200)).body.run).toBeNull();
  });

  it("runs on a closed case without saving, and 404s an unknown case", async () => {
    await cases.updateCaseMeta("c1", { status: "closed" });
    await start().expect(202);
    expect((await finished()).run).toMatchObject({ status: "done", saved: false });
    await expect(readFile(join(cases.stateDir("c1"), "indicator-check.json"), "utf8")).rejects.toThrow();
    await request(app).get("/cases/nope/indicator-check").expect(404);
    await request(app).post("/cases/nope/indicator-check").send({ list: LIST }).expect(404);
  });

  it("refuses an empty or unreadable list", async () => {
    await request(app).post("/cases/c1/indicator-check").send({ list: "nothing here" }).expect(400);
  });
});
