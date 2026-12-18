import { describe, it, expect, afterEach } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Buffer } from "node:buffer";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { loadToolConfig, type ToolId, type ToolConfig } from "../../src/integrations/tools/toolConfig.js";
import type { ToolRunner } from "../../src/integrations/tools/toolRunner.js";
import { ToolRunLedger } from "../../src/integrations/tools/toolRunLedger.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { POLL_TIMEOUT_MS, pollFor } from "../helpers/poll.js";

// #3175 — after a rules update the analyst can re-scan the case's files with the updated tool; only
// matches the tool did not report before are imported, tagged rule-update:<date>. Synthetic data only.

const RAW = Buffer.from([0x45, 0x6c, 0x66, 0x46, 0x69, 0x6c, 0x65, 0x00, 0xff, 0xfe]);
const HDR = "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details";
const ROW_A =
  "2026-05-26 12:00:00.000 +00:00,Suspicious Logon,high,WS-EXAMPLE-01,Security,4624,884213,TgtUser: bob";
const ROW_B =
  "2026-05-26 12:09:00.000 +00:00,Fresh Rule Example,high,WS-EXAMPLE-01,Security,4688,884999,Cmd: example.exe -z";

function configs(): Map<ToolId, ToolConfig> {
  return new Map<ToolId, ToolConfig>([
    ["hayabusa", loadToolConfig("hayabusa", { DFIR_TOOL_HAYABUSA_BINARY: "/opt/hayabusa" })!],
    [
      "yara",
      loadToolConfig("yara", { DFIR_TOOL_YARA_BINARY: "yara", DFIR_TOOL_YARA_RULES: "/rules/r.yar" })!,
    ],
  ]);
}

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-rescan-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const out = {
    hayabusa: [HDR, ROW_A].join("\n"),
    yaraRules: [] as string[],
    hold: null as Promise<void> | null, // a run waits on this when set
    hayabusaRuns: 0,
  };
  const runner: ToolRunner = async (binary, args) => {
    if (args.includes("--version") || args.includes("-v")) return { stdout: "v1", stderr: "", code: 0 };
    if (binary === "yara") {
      const target = args[args.length - 1];
      return { stdout: out.yaraRules.map((r) => `${r} ${target}`).join("\n"), stderr: "", code: 0 };
    }
    out.hayabusaRuns += 1;
    if (out.hold) await out.hold;
    await writeFile(args[args.indexOf("-o") + 1], out.hayabusa, "utf8");
    return { stdout: "", stderr: "", code: 0 };
  };
  const app = createApp(store, {
    pipeline: buildRuntimePipeline({
      provider: undefined,
      synthesisProvider: undefined,
      stateStore,
      store,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    }),
    stateStore,
    toolRunner: runner,
    loadToolConfigs: configs,
    activityLogStore: new ActivityLogStore(store),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, store, stateStore, out };
}

type App = Awaited<ReturnType<typeof harness>>["app"];

async function rescanToEnd(app: App, toolId: string) {
  const start = await request(app).post(`/cases/c1/tools/${toolId}/rescan`).send({});
  expect(start.status).toBe(202);
  return pollFor("the re-scan to finish", async () => {
    const r = await request(app).get(`/cases/c1/tools/${toolId}/rescan`);
    return r.body.job && r.body.job.status !== "running" ? r.body.job : undefined;
  });
}

afterEach(() => {
  delete process.env.DFIR_TOOL_RULE_UPDATE_RESCAN;
});

describe("rule-update re-scan (#3175)", { timeout: POLL_TIMEOUT_MS * 3 }, () => {
  it("imports only the new Hayabusa detection, tags it, and a second re-scan adds nothing", async () => {
    const h = await harness();
    const up = await request(h.app)
      .post("/cases/c1/tools/hayabusa/run-upload")
      .send({ filename: "Security.evtx", dataBase64: RAW.toString("base64") });
    expect(up.status).toBe(200);
    const offer = await request(h.app).get("/cases/c1/tools/hayabusa/rescan");
    expect(offer.body).toMatchObject({ enabled: true, supported: true, configured: true, files: 1 });

    h.out.hayabusa = [HDR, ROW_A, ROW_B].join("\n");
    const job = await rescanToEnd(h.app, "hayabusa");
    expect(job).toMatchObject({ status: "done", filesDone: 1, newMatches: 1, newEvents: 1 });
    expect(job.missing).toEqual([]);
    const state = await h.stateStore.load("c1");
    const tagged = state.forensicTimeline.filter((e) => e.provenance?.includes(job.tag));
    expect(tagged).toHaveLength(1);
    expect(tagged[0].description).toContain("Fresh Rule Example");
    expect(job.tag).toMatch(/^rule-update:\d{4}-\d{2}-\d{2}$/);

    const again = await rescanToEnd(h.app, "hayabusa");
    expect(again).toMatchObject({ status: "done", newMatches: 0, newEvents: 0 });
    expect((await h.stateStore.load("c1")).forensicTimeline).toHaveLength(state.forensicTimeline.length);
  });

  it("a clean YARA scan is a baseline: the first hit after a rules update is new", async () => {
    const h = await harness();
    const up = await request(h.app)
      .post("/cases/c1/tools/yara/run-upload")
      .send({ filename: "sample.bin", dataBase64: RAW.toString("base64") });
    expect(up.status).toBe(400); // "produced no output" — unchanged behaviour of the run itself
    expect(await new ToolRunLedger(h.store).list("c1", "yara")).toHaveLength(1);

    h.out.yaraRules = ["Example_New_Rule"];
    const job = await rescanToEnd(h.app, "yara");
    expect(job).toMatchObject({ status: "done", newMatches: 1 });
    expect(job.incomplete).toEqual([]);
    const again = await rescanToEnd(h.app, "yara");
    expect(again.newMatches).toBe(0);
  });

  it("reports a file whose bytes left the case instead of re-scanning something else", async () => {
    const h = await harness();
    await request(h.app)
      .post("/cases/c1/tools/hayabusa/run-upload")
      .send({ filename: "Security.evtx", dataBase64: RAW.toString("base64") });
    const [entry] = await new ToolRunLedger(h.store).list("c1", "hayabusa");
    await writeFile(join(h.store.caseDir("c1"), entry.input), Buffer.from("changed bytes"));
    const job = await rescanToEnd(h.app, "hayabusa");
    expect(job.missing).toEqual(["Security.evtx"]);
    expect(job.newMatches).toBe(0);
  });

  it("refuses a second re-scan of the same case and tool while one runs", async () => {
    const h = await harness();
    await request(h.app)
      .post("/cases/c1/tools/hayabusa/run-upload")
      .send({ filename: "Security.evtx", dataBase64: RAW.toString("base64") });
    let open: () => void = () => {};
    h.out.hold = new Promise<void>((r) => (open = r));
    expect((await request(h.app).post("/cases/c1/tools/hayabusa/rescan").send({})).status).toBe(202);
    expect((await request(h.app).post("/cases/c1/tools/hayabusa/rescan").send({})).status).toBe(409);
    h.out.hold = null;
    open();
    await pollFor("the re-scan to finish", async () => {
      const r = await request(h.app).get("/cases/c1/tools/hayabusa/rescan");
      return r.body.job?.status === "done" ? true : undefined;
    });
  });

  it("refuses when turned off, for an unsupported tool, and with nothing to re-scan", async () => {
    const h = await harness();
    expect((await request(h.app).post("/cases/c1/tools/hayabusa/rescan").send({})).status).toBe(400);
    expect((await request(h.app).post("/cases/c1/tools/suricata/rescan").send({})).status).toBe(400);
    expect((await request(h.app).post("/cases/nope/tools/hayabusa/rescan").send({})).status).toBe(404);
    process.env.DFIR_TOOL_RULE_UPDATE_RESCAN = "off";
    expect((await request(h.app).post("/cases/c1/tools/hayabusa/rescan").send({})).status).toBe(403);
    expect((await request(h.app).get("/cases/c1/tools/hayabusa/rescan")).body.enabled).toBe(false);
  });
});

// #3817: the re-scan checked the case only when it started, so a Close while it ran let every later
// file's tool run and import into the closed case. Each file now re-checks before its tool starts.
// The file whose tool was already running when Close landed still finishes (#2404 import precedent).
describe("a Close during a rule-update re-scan (#3817)", { timeout: POLL_TIMEOUT_MS * 3 }, () => {
  it("stops before the next file's tool runs and the job ends failed with the closed message", async () => {
    const h = await harness();
    for (const name of ["Security.evtx", "System.evtx"]) {
      const up = await request(h.app)
        .post("/cases/c1/tools/hayabusa/run-upload")
        .send({ filename: name, dataBase64: Buffer.concat([RAW, Buffer.from(name)]).toString("base64") });
      expect(up.status).toBe(200);
    }
    h.out.hayabusa = [HDR, ROW_A, ROW_B].join("\n");
    const runsBefore = h.out.hayabusaRuns;
    let open: () => void = () => {};
    h.out.hold = new Promise<void>((r) => (open = r));
    expect((await request(h.app).post("/cases/c1/tools/hayabusa/rescan").send({})).status).toBe(202);
    await pollFor("the first file's tool to start", async () =>
      h.out.hayabusaRuns > runsBefore ? true : undefined,
    );
    expect((await request(h.app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    h.out.hold = null;
    open();
    const job = await pollFor("the re-scan to end", async () => {
      const r = await request(h.app).get("/cases/c1/tools/hayabusa/rescan");
      return r.body.job && r.body.job.status !== "running" ? r.body.job : undefined;
    });
    expect(job.status).toBe("failed");
    expect(job.error).toMatch(/closed or archived/);
    expect(h.out.hayabusaRuns).toBe(runsBefore + 1); // the second file's tool never ran
    await new Promise((r) => setTimeout(r, 100)); // fire-and-forget activity writes
    const activity = await new ActivityLogStore(h.store).load("c1");
    expect(activity.some((e) => e.action === "rule-update-rescan")).toBe(false);
  });
});
