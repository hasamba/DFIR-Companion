import { describe, it, expect } from "vitest";
import { mkdtemp, mkdir, writeFile, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { createApp } from "../../src/server.js";

// #3957: the drop sweep never imports into a closed case (parity with the 423 from /import), but the
// file used to wait with no sign at all. GET /cases/:id/drop-status now says the case is closed and
// how many files wait, without importing them. An open case reads exactly as before. Synthetic data.

async function harness(watch = "on") {
  const prevPoll = process.env.DFIR_DROP_POLL_S;
  const prevEnabled = process.env.DFIR_DROP_ENABLED;
  process.env.DFIR_DROP_POLL_S = "2";
  process.env.DFIR_DROP_ENABLED = watch;
  const root = await mkdtemp(join(tmpdir(), "dfir-drop-closed-"));
  const store = new CaseStore(root);
  const app = createApp(store, {
    stateStore: new StateStore(store),
    dropStatusStore: new DropStatusStore(store),
  });
  const restore = () => {
    if (prevPoll === undefined) delete process.env.DFIR_DROP_POLL_S;
    else process.env.DFIR_DROP_POLL_S = prevPoll;
    if (prevEnabled === undefined) delete process.env.DFIR_DROP_ENABLED;
    else process.env.DFIR_DROP_ENABLED = prevEnabled;
  };
  return { app, store, restore };
}

const CSV =
  "Timestamp,Computer,EventID,RuleTitle,Level,Details\n2026-01-01 00:00:00,HOST-A,4624,Logon,info,x\n";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("drop-status for a closed case (#3957)", () => {
  it("names the waiting files and does not import them while the case is closed", async () => {
    const { app, store, restore } = await harness();
    try {
      await request(app)
        .post("/cases")
        .send({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
      await store.setCaseStatus("c1", "closed");
      const dropDir = join(store.caseDir("c1"), "drop");
      await mkdir(join(dropDir, "sub"), { recursive: true });
      await writeFile(join(dropDir, "hayabusa.csv"), CSV);
      await writeFile(join(dropDir, "sub", "second.csv"), CSV);
      await sleep(5_000); // two polls: an open case would have imported by now

      const res = await request(app).get("/cases/c1/drop-status");
      expect(res.status).toBe(200);
      expect(res.body.closedCase).toEqual({
        caseStatus: "closed",
        waitingCount: 2,
        warning: "Case is closed — 2 files wait in the drop folder; reopen the case to import them",
      });
      // Still waiting: not imported, not failed, nothing listed as a run-tool row.
      expect(await readdir(dropDir)).toEqual(expect.arrayContaining(["hayabusa.csv", "sub"]));
      expect(await readdir(join(dropDir, "_processed")).catch(() => [])).toEqual([]);
      expect(await readdir(join(dropDir, "_failed")).catch(() => [])).toEqual([]);
      expect(res.body.status.pendingRawInputs).toEqual([]);
      expect(res.body.status.importedCount).toBe(0);

      // Reopened: the signal goes away (the next sweep imports the files as before).
      await store.setCaseStatus("c1", "open");
      const reopened = await request(app).get("/cases/c1/drop-status");
      expect(reopened.body).not.toHaveProperty("closedCase");
    } finally {
      restore();
    }
  }, 20_000);

  it("adds nothing for an open case", async () => {
    const { app, restore } = await harness();
    try {
      await request(app)
        .post("/cases")
        .send({ caseId: "c2", name: "n", investigator: "i", aiProvider: "mock" });
      const res = await request(app).get("/cases/c2/drop-status");
      expect(res.status).toBe(200);
      expect(res.body).not.toHaveProperty("closedCase");
      expect(Object.keys(res.body).sort()).toEqual(["dropPath", "enabled", "pollSeconds", "status"]);
    } finally {
      restore();
    }
  });

  it("adds nothing for a closed case with an empty drop folder", async () => {
    const { app, store, restore } = await harness();
    try {
      await request(app)
        .post("/cases")
        .send({ caseId: "c3", name: "n", investigator: "i", aiProvider: "mock" });
      await store.setCaseStatus("c3", "closed");
      const res = await request(app).get("/cases/c3/drop-status");
      expect(res.body).not.toHaveProperty("closedCase");
    } finally {
      restore();
    }
  });

  it("adds nothing when the drop watcher is off (reopening would not import either)", async () => {
    const { app, store, restore } = await harness("off");
    try {
      await request(app)
        .post("/cases")
        .send({ caseId: "c4", name: "n", investigator: "i", aiProvider: "mock" });
      await store.setCaseStatus("c4", "closed");
      const dropDir = join(store.caseDir("c4"), "drop");
      await mkdir(dropDir, { recursive: true });
      await writeFile(join(dropDir, "hayabusa.csv"), CSV);
      const res = await request(app).get("/cases/c4/drop-status");
      expect(res.body.enabled).toBe(false);
      expect(res.body).not.toHaveProperty("closedCase");
    } finally {
      restore();
    }
  });
});
