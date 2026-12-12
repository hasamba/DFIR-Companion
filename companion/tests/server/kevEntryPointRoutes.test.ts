import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { KevStore } from "../../src/analysis/kevStore.js";
import { PlaybookStore } from "../../src/analysis/playbookStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3598: the KEV entry-point panel's routes — derived on read, task text built server-side.

const SHELL_ROW: ForensicEvent = {
  id: "e1",
  timestamp: "2023-05-02T10:00:00Z",
  description:
    'Suspicious child: Image=C:\\Windows\\System32\\cmd.exe - CommandLine=cmd /c whoami - ParentImage=C:\\Windows\\System32\\inetsrv\\w3wp.exe - ParentCommandLine=… -ap "MSExchangeOWAAppPool" @ HOST-A',
  severity: "High",
  mitreTechniques: ["T1190"],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "HOST-A",
};

const FEED = {
  vulnerabilities: [
    {
      cveID: "CVE-2021-26855",
      vendorProject: "Microsoft",
      product: "Exchange Server",
      vulnerabilityName: "Microsoft Exchange Server Remote Code Execution Vulnerability",
      dateAdded: "2021-11-03",
      shortDescription: "x",
      requiredAction: "Apply updates per vendor instructions.",
      dueDate: "2021-11-17",
      knownRansomwareCampaignUse: "Known",
    },
  ],
};

async function makeApp(opts: { catalog?: boolean } = {}) {
  const root = await mkdtemp(join(tmpdir(), "dfir-kevep-"));
  const store = new CaseStore(join(root, "cases"));
  const stateStore = new StateStore(store);
  const kevStore = new KevStore(join(root, "kev", "catalog.json"));
  if (opts.catalog !== false) await kevStore.ingestRaw(FEED);
  const app = createApp(store, {
    stateStore,
    aiConfigured: false,
    kevStore,
    playbookStore: new PlaybookStore(store),
    activityLogStore: new ActivityLogStore(store),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const s = await stateStore.load("c1");
  await stateStore.save({ ...s, forensicTimeline: [SHELL_ROW] });
  return app;
}

describe("GET /cases/:id/kev-entry-points", () => {
  it("lists the host + product candidate with no task yet", async () => {
    const app = await makeApp();
    const res = await request(app).get("/cases/c1/kev-entry-points");
    expect(res.status).toBe(200);
    expect(res.body.catalogLoaded).toBe(true);
    expect(res.body.rows).toHaveLength(1);
    expect(res.body.rows[0]).toMatchObject({ id: "host-a|ms-exchange", taskId: null });
    expect(res.body.rows[0].candidates[0]).toMatchObject({ cveID: "CVE-2021-26855", knownRansomware: true });
  });

  it("says the catalog is not loaded instead of listing nothing silently", async () => {
    const app = await makeApp({ catalog: false });
    const res = await request(app).get("/cases/c1/kev-entry-points");
    expect(res.body).toEqual({ catalogLoaded: false, rows: [] });
  });
});

describe("POST /cases/:id/kev-entry-points/:rowId/task", () => {
  it("adds the collection step to the Playbook once, with server-built text", async () => {
    const app = await makeApp();
    const rowId = encodeURIComponent("host-a|ms-exchange");
    const first = await request(app)
      .post(`/cases/c1/kev-entry-points/${rowId}/task`)
      .send({ title: "ignored" });
    expect(first.status).toBe(201);
    const again = await request(app).post(`/cases/c1/kev-entry-points/${rowId}/task`);
    expect(again.status).toBe(200);
    expect(again.body).toEqual({ taskId: first.body.taskId, created: false });
    const { tasks } = (await request(app).get("/cases/c1/playbook")).body as {
      tasks: { title: string; description?: string }[];
    };
    const task = tasks.find((t) => t.title.includes("KEV entry-point check"));
    expect(task?.title).toBe(
      "Collect Microsoft Exchange Server build and updates on host-a (KEV entry-point check)",
    );
    expect(task?.description).toContain("CVE-2021-26855 (known ransomware use)");
    expect(task?.description).toContain("unverified candidates");
    const listed = await request(app).get("/cases/c1/kev-entry-points");
    expect(listed.body.rows[0].taskId).toBe(first.body.taskId);
  });

  it("404s an unknown row", async () => {
    const app = await makeApp();
    const res = await request(app).post("/cases/c1/kev-entry-points/nope/task");
    expect(res.status).toBe(404);
  });
});
