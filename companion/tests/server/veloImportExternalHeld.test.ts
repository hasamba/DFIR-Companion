import { describe, it, expect, afterEach } from "vitest";
import { mkdtemp, readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { assetHostFromDropRelpath } from "../../src/analysis/assetHost.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { pollFor, POLL_TIMEOUT_MS } from "../helpers/poll.js";
import { veloServerClients } from "../helpers/serverClientsStub.js";

// A pasted hunt id, flow id or Uploaded Files link imported every result whatever its size; a bundle
// hunt held the same result over the hunt artifact size limits. These pin the same hold on
// /import-external. Synthetic data only.

const row = (i: number, client?: string) => ({
  Name: "rundll32.exe",
  Pid: 4000 + i,
  CommandLine: `rundll32.exe C:\\Users\\Public\\payload${i}.dll,Start`,
  Timestamp: "2026-06-01T10:00:00Z",
  ...(client ? { ClientId: client, Fqdn: "ws-alpha.example.test" } : {}),
});
const HUNT_ROWS = Array.from({ length: 40 }, (_, i) => row(i, "C.0000000000000001")); // ~6 KB, one PC
const FLOW_ROWS = Array.from({ length: 40 }, (_, i) => row(i)); // a flow's rows name no PC
const ART = "Generic.System.Pstree";

const THOR_LINE = JSON.stringify({
  time: "2025-03-14T21:18:18Z",
  hostname: "WIN11",
  level: "Alert",
  module: "Filescan",
  message: "Malware file found",
  file: "C:\\Tools\\mimikatz.exe",
  sha256: "4813e753f6f9bfa5c5de0edbb8dd3cc7f1fa51714097d3144d44e5e89dbd33ef",
});
const BIG_THOR = Array.from({ length: 20 }, () => THOR_LINE).join("\n"); // ~6 KB

const FLOW_META = { clientId: "C.dead", flowId: "F.001", state: "FINISHED", rows: 40, created: 1 };

afterEach(() => {
  delete process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB;
  delete process.env.DFIR_HUNT_ARTIFACT_TOTAL_MAX_MB;
  delete process.env.DFIR_DROP_POLL_S;
});

// `watchDrop`: the drop folder's poller runs, so a released held file really imports from drop/.
async function makeApp(
  uploads: { name: string; clientId: string; content: string }[] = [],
  watchDrop = false,
) {
  const root = await mkdtemp(join(tmpdir(), "dfir-velo-ext-held-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    ...{ provider: undefined, synthesisProvider: undefined, stateStore, store },
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  let rowReads = 0;
  let ingested = 0;
  const client = {
    sourceNamespace: () => "test-server|root",
    async getHuntArtifacts() {
      return [ART];
    },
    async huntArtifactRows() {
      rowReads++;
      return { rows: HUNT_ROWS, total: HUNT_ROWS.length, truncated: false };
    },
    async huntFlowMeta() {
      return [{ ...FLOW_META, results: [ART] }];
    },
    async flowMeta() {
      return [{ ...FLOW_META, results: [ART] }];
    },
    async getFlowInfo() {
      return { artifacts: [ART], hostname: "DESKTOP-01" };
    },
    async collectionResults() {
      rowReads++;
      return { rows: FLOW_ROWS, total: FLOW_ROWS.length, truncated: false };
    },
    huntGuiUrlFor: (h: string) => `https://velo.example/#/hunts/${h}`,
    flowGuiUrlFor: (c: string, f: string) => `https://velo.example/#/collected/${c}/${f}`,
    async huntUploads() {
      ingested++;
      return uploads;
    },
    async flowUploads() {
      ingested++;
      return uploads;
    },
  };
  const app = createApp(store, {
    ...{ pipeline, stateStore, jobManager: new JobManager({ perCaseConcurrency: 1 }) },
    serverClients: veloServerClients(client),
    ...(watchDrop ? { dropStatusStore: new DropStatusStore(store) } : {}),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const drop = join(store.caseDir("c1"), "drop");
  const timeline = async () => (await stateStore.load("c1")).forensicTimeline;
  const events = async (re: RegExp): Promise<number> =>
    (await timeline()).filter((e) => re.test(e.description)).length;
  return { app, drop, events, timeline, rowReads: () => rowReads, uploadReads: () => ingested };
}

const PAYLOAD = /payload\d+\.dll/;
const HUNT_HELD = `_held/H.BIG/${ART}.json`;
const FLOW_HELD = `_held/asset=DESKTOP-01/F.001/${ART}.json`;

describe("import-external — results over the hunt artifact size limits are held", () => {
  it("holds a pasted hunt's artifact; Import anyway releases it; pasting it again does not re-read", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002"; // about 2 KB per PC
    const { app, drop, events, rowReads } = await makeApp();
    const res = await request(app).post("/cases/c1/velociraptor/import-external").send({ ref: "H.BIG" });
    expect(res.status).toBe(200);
    expect(res.body.artifacts).toEqual([]);
    expect(res.body.heldArtifacts).toEqual([
      {
        name: ART,
        error: expect.stringContaining("held over the hunt artifact size limit"),
        notImported: "held",
      },
    ]);
    expect(res.body.note).toContain("wait in the held files list");
    expect(await events(PAYLOAD)).toBe(0);
    const saved = await readFile(join(drop, ...HUNT_HELD.split("/")), "utf8");
    expect(saved.trim().split("\n")).toHaveLength(40);

    const listed = (await request(app).get("/cases/c1/drop/held")).body.files;
    expect(listed).toEqual([
      expect.objectContaining({ rel: HUNT_HELD, origin: "hunt", huntId: "H.BIG", artifact: ART }),
    ]);
    const decided = await request(app)
      .post("/cases/c1/drop/held/decide")
      .send({ decisions: [{ rel: HUNT_HELD, decision: "import" }] });
    expect(decided.body.moved).toEqual([{ rel: HUNT_HELD, to: `H.BIG/${ART}.json` }]);

    // Pasting the same hunt again: the held artifact counts as read, so nothing is read or held twice.
    const reads = rowReads();
    const again = await request(app).post("/cases/c1/velociraptor/import-external").send({ ref: "H.BIG" });
    expect(again.status).toBe(409);
    expect(again.body.alreadyImported).toBeTruthy();
    expect(rowReads()).toBe(reads);
    // "Import only what changed": the held artifact was settled as read, so it is up to date.
    const changed = await request(app)
      .post("/cases/c1/velociraptor/import-external")
      .send({ ref: "H.BIG", reimport: "changed" });
    expect(changed.status).toBe(200);
    expect(rowReads()).toBe(reads);
    expect(existsSync(join(drop, ...HUNT_HELD.split("/")))).toBe(false);
  });

  it("follows the hunt's decision: after Import anyway, Re-read everything imports the rows", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    const { app, events } = await makeApp();
    await request(app).post("/cases/c1/velociraptor/import-external").send({ ref: "H.BIG" });
    await request(app)
      .post("/cases/c1/drop/held/decide")
      .send({ decisions: [{ rel: HUNT_HELD, decision: "import" }] });
    const res = await request(app)
      .post("/cases/c1/velociraptor/import-external")
      .send({ ref: "H.BIG", reimport: true });
    expect(res.body.artifacts).toEqual([ART]);
    expect(res.body.heldArtifacts).toBeUndefined();
    expect(await events(PAYLOAD)).toBeGreaterThan(0);
  });

  it("holds a pasted flow's artifact against the per-PC limit, under its host's asset= folder", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    process.env.DFIR_HUNT_ARTIFACT_TOTAL_MAX_MB = "0"; // a flow is one PC: never the several-PCs limit
    const { app, drop, events } = await makeApp();
    const res = await request(app)
      .post("/cases/c1/velociraptor/import-external")
      .send({ ref: "C.dead/F.001" });
    expect(res.status).toBe(200);
    expect(res.body.heldArtifacts?.[0]?.name).toBe(ART);
    expect(await events(PAYLOAD)).toBe(0);
    expect(existsSync(join(drop, ...FLOW_HELD.split("/")))).toBe(true);
    const listed = (await request(app).get("/cases/c1/drop/held")).body.files;
    expect(listed).toEqual([
      expect.objectContaining({ rel: FLOW_HELD, host: "DESKTOP-01", reason: "host", source: "F.001" }),
    ]);
    const decided = await request(app)
      .post("/cases/c1/drop/held/decide")
      .send({ decisions: [{ rel: FLOW_HELD, decision: "import" }] });
    const to = decided.body.moved[0].to as string;
    expect(to).toBe(`asset=DESKTOP-01/F.001/${ART}.json`);
    expect(assetHostFromDropRelpath(to)).toBe("DESKTOP-01"); // the drop sweep imports it as that host
  });

  it("never holds a super-timeline-only import", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    const { app, drop } = await makeApp();
    const res = await request(app)
      .post("/cases/c1/velociraptor/import-external")
      .send({ ref: "H.BIG", superTimelineOnly: true });
    expect(res.status).toBe(200);
    expect(res.body.heldArtifacts).toBeUndefined();
    expect(existsSync(join(drop, "_held"))).toBe(false);
  });

  it("0 turns the limits off: the pasted hunt imports at once", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0";
    process.env.DFIR_HUNT_ARTIFACT_TOTAL_MAX_MB = "0";
    const { app, drop, events } = await makeApp();
    const res = await request(app).post("/cases/c1/velociraptor/import-external").send({ ref: "H.BIG" });
    expect(res.body.artifacts).toEqual([ART]);
    expect(await events(PAYLOAD)).toBeGreaterThan(0);
    expect(existsSync(join(drop, "_held"))).toBe(false);
  });
});

describe("import-external — Uploaded Files links hold an uploaded report over the per-PC limit", () => {
  const HUNT_URL = "https://velo.example/app/index.html?org_id=root#/hunts/H.ABC/uploads";
  const FLOW_URL = "https://velo.example/app/index.html?org_id=root#/collected/C.dead/F.001/uploads";

  it("holds the big upload and imports the small one", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    const { app, drop, events } = await makeApp([
      { name: "thor-big.json", clientId: "C.1", content: BIG_THOR },
      { name: "thor.json", clientId: "C.2", content: THOR_LINE },
    ]);
    const res = await request(app).post("/cases/c1/velociraptor/import-external").send({ ref: HUNT_URL });
    expect(res.status).toBe(200);
    expect(res.body.imported).toEqual(["thor.json"]);
    expect(res.body.heldUploads).toEqual([
      expect.objectContaining({ name: "thor-big.json (uploaded by C.1)", notImported: "held" }),
    ]);
    expect(await events(/mimikatz/i)).toBeGreaterThan(0);
    const rel = "_held/H.ABC/uploads/C.1/thor-big.json";
    expect(await readFile(join(drop, ...rel.split("/")), "utf8")).toBe(BIG_THOR);
    const listed = (await request(app).get("/cases/c1/drop/held")).body.files;
    expect(listed).toEqual([expect.objectContaining({ rel, huntId: "H.ABC", reason: "host" })]);
  });

  it("says every upload is held, and imports nothing, when all are over the limit (flow link)", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    const { app, drop, events } = await makeApp([
      { name: "thor-big.json", clientId: "C.dead", content: BIG_THOR },
    ]);
    const res = await request(app).post("/cases/c1/velociraptor/import-external").send({ ref: FLOW_URL });
    expect(res.status).toBe(200);
    expect(res.body.kind).toBe("flow");
    expect(res.body.imported).toEqual([]);
    expect(res.body.note).toContain("every uploaded file is over the hunt artifact size limit");
    expect(await events(/mimikatz/i)).toBe(0);
    expect(existsSync(join(drop, "_held", "F.001", "uploads", "C.dead", "thor-big.json"))).toBe(true);
  });

  it("says some uploads are over the limit and the rest failed, when nothing imports (#3476)", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    const { app } = await makeApp([
      { name: "thor-big.json", clientId: "C.1", content: BIG_THOR },
      { name: "collector.csv", clientId: "C.2", content: "Time,Message\n2026-01-01T00:00:00Z,hello\n" },
    ]);
    const res = await request(app).post("/cases/c1/velociraptor/import-external").send({ ref: HUNT_URL });
    expect(res.status).toBe(200);
    expect(res.body.imported).toEqual([]);
    expect(res.body.heldUploads).toHaveLength(1);
    expect(res.body.skipped).toEqual([expect.stringContaining("collector.csv")]);
    expect(res.body.note).toMatch(/^some uploads are over the size limit \(see the held files list\)/);
    expect(res.body.note).toMatch(/the other 1 could not be imported — unsupported format/);
    expect(res.body.note).not.toMatch(/wait/);
  });
});

describe("import-external — Import anyway really imports the held file from drop/", () => {
  it(
    "a flow's held artifact imports as the flow's host; a held upload imports as its report kind",
    async () => {
      process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
      process.env.DFIR_DROP_POLL_S = "2";
      const { app, timeline } = await makeApp(
        [{ name: "thor-big.json", clientId: "C.dead", content: BIG_THOR }],
        true,
      );
      await request(app).post("/cases/c1/velociraptor/import-external").send({ ref: "C.dead/F.001" });
      await request(app)
        .post("/cases/c1/velociraptor/import-external")
        .send({ ref: "https://velo.example/app/index.html?org_id=root#/collected/C.dead/F.001/uploads" });
      const held = (await request(app).get("/cases/c1/drop/held")).body.files as { rel: string }[];
      expect(held).toHaveLength(2);
      expect((await timeline()).length).toBe(0);
      await request(app)
        .post("/cases/c1/drop/held/decide")
        .send({ decisions: held.map((f) => ({ rel: f.rel, decision: "import" })) });
      const pstree = await pollFor("the released flow artifact to import", async () => {
        const hits = (await timeline()).filter((e) => PAYLOAD.test(e.description));
        return hits.length ? hits : undefined;
      });
      expect(pstree.every((e) => e.asset === "DESKTOP-01")).toBe(true);
      await pollFor("the released upload to import", async () =>
        (await timeline()).some((e) => /mimikatz/i.test(e.description)) ? true : undefined,
      );
    },
    POLL_TIMEOUT_MS * 3,
  );
});
