import { describe, it, expect } from "vitest";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportUndoStore } from "../../src/analysis/importUndo.js";
import { CustodyStore } from "../../src/analysis/custody.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { McpServerStore } from "../../src/integrations/mcp/mcpServerStore.js";
import { AnonControlStore } from "../../src/analysis/anonControl.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { deltaCheckpoint, pushCheckpoint } from "../../src/analysis/importUndo.js";
import type { TransferRunner } from "../../src/integrations/mcp/mcpDelivery.js";
import type { ClaudeRunner } from "../../src/providers/claudeRunner.js";
import { pollFor, POLL_TIMEOUT_MS } from "../helpers/poll.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";

// Nearly every test here awaits `settle` (one poll budget) and a couple await two. Set the timeout
// once at the suite level rather than on ~22 individual tests: poll.ts requires the caller's test
// timeout to exceed the SUM of its poll budgets, and one stated figure is easier to keep true than
// twenty-two copies of it. The trade is that the 8 tests here that never poll (pure request/response
// 400/404/501 checks) also inherit it, so a hang in one of those surfaces in 30s instead of 15s.
const MCP_TEST_TIMEOUT = POLL_TIMEOUT_MS * 3;

// Output the existing importers recognize, so the run exercises the real ingest chain.
const YARA_OUT = "EvilRule /x/a.bin\n0x10:$s: 4d 5a";

/** A Claude Code that reports whatever the tool "returned". */
function fakeClaude(opts: { text?: string } = {}): ClaudeRunner {
  return async () => ({
    code: 0,
    stderr: "",
    stdout: JSON.stringify({ type: "result", subtype: "success", result: opts.text ?? YARA_OUT }) + "\n",
  });
}

async function harness(opts: { text?: string; anonymised?: boolean; importLock?: ImportLock } = {}) {
  const root = await mkdtemp(join(tmpdir(), "dfir-mcprun-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const mcpServerStore = new McpServerStore(join(root, "mcp-servers.json"));
  const custodyStore = new CustodyStore(store);
  const jobManager = new JobManager();
  const importUndoStore = new ImportUndoStore(store);
  const transfers: { binary: string; args: string[] }[] = [];
  const mcpTransferRunner: TransferRunner = async (binary, args) => {
    transfers.push({ binary, args });
    return { stdout: "", stderr: "", code: 0 };
  };

  const app = createApp(store, {
    pipeline,
    stateStore,
    importUndoStore,
    mcpServerStore,
    custodyStore,
    jobManager,
    mcpClaudeRunner: fakeClaude(opts),
    mcpTransferRunner,
    ...(opts.importLock ? { importLock: opts.importLock } : {}),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await enableCaseAi(store, "c1");
  // These suites test the run mechanics, so the case has anonymisation off and needs no
  // acknowledgement. The #1952 suite below turns it on (the shipped default) on purpose.
  if (!opts.anonymised) {
    const control = new AnonControlStore(store);
    await control.save("c1", { ...(await control.load("c1")), enabled: false });
  }

  const evidence = join(store.caseDir("c1"), "imports", "mem.raw");
  await writeFile(evidence, "MZ evidence bytes\n", "utf8");

  await mcpServerStore.add({
    id: "sift-mcp",
    allowedTools: ["run_command"],
    allowedCommands: ["vol.py"],
    delivery: { mode: "scp", host: "sift.example.com", user: "analyst", remoteDir: "/cases/incoming" },
  });

  return {
    app,
    store,
    mcpServerStore,
    custodyStore,
    jobManager,
    transfers,
    pipeline,
    stateStore,
    importUndoStore,
    mcpTransferRunner,
  };
}

/**
 * The run is backgrounded, so wait for its job to reach a terminal state.
 *
 * On a WALL-CLOCK budget: the 200x10ms loop this replaces spelled "2 seconds" but really meant
 * "2 seconds of sleeping plus 200 JobManager reads", so it got shorter exactly when the machine was
 * busiest (issue #408). Its `job never settled` message also never said which state the job was
 * stuck in; pollFor's description closure does.
 */
async function settle(jobManager: JobManager, jobId: string) {
  let last = "no job registered";
  return pollFor(
    () => `job ${jobId} to reach a terminal state, last saw "${last}"`,
    async () => {
      const job = jobManager.get(jobId);
      if (!job) return undefined;
      last = job.status;
      return job.status === "succeeded" || job.status === "failed" || job.status === "cancelled"
        ? job
        : undefined;
    },
  );
}

const RUN_BODY = {
  tool: "run_command",
  args: { command: ["vol.py", "-f", "<target>", "pslist"] },
  targetPath: "imports/mem.raw",
};

describe("POST /cases/:id/mcp/:serverId/run", { timeout: MCP_TEST_TIMEOUT }, () => {
  it("delivers, runs, and ingests the result into the case", async () => {
    const { app, jobManager, transfers } = await harness();

    const res = await request(app).post("/cases/c1/mcp/sift-mcp/run").send(RUN_BODY);
    expect(res.status).toBe(202);
    expect(res.body).toMatchObject({ ok: true, server: "sift-mcp", tool: "run_command" });

    const job = await settle(jobManager, res.body.jobId);
    expect(job.status).toBe("succeeded");

    // scp out, ssh in to clean up.
    expect(transfers.map((t) => t.binary)).toEqual(["scp", "ssh"]);
    const state = await request(app).get("/cases/c1/state");
    expect(state.body.iocs.length + state.body.forensicTimeline.length).toBeGreaterThan(0);
  });

  it("records a custody transferred event naming where the evidence went", async () => {
    const { app, jobManager, custodyStore } = await harness();

    const res = await request(app).post("/cases/c1/mcp/sift-mcp/run").send(RUN_BODY);
    await settle(jobManager, res.body.jobId);

    const transferred = (await custodyStore.load("c1")).filter((r) => r.event === "transferred");
    expect(transferred).toHaveLength(1);
    expect(transferred[0]).toMatchObject({
      // A unique name per delivery (#1847), so concurrent jobs never overwrite each other's copy.
      source: expect.stringMatching(/^analyst@sift\.example\.com:\/cases\/incoming\/[0-9a-f]{12}_mem\.raw$/),
      trigger: "mcp:sift-mcp",
    });
    expect(transferred[0].artifactPath).toContain("mem.raw");
  });

  it("registers a cancellable job of kind mcp", async () => {
    const { app, jobManager } = await harness();

    const res = await request(app).post("/cases/c1/mcp/sift-mcp/run").send(RUN_BODY);
    const job = jobManager.get(res.body.jobId);

    expect(job).toMatchObject({
      kind: "mcp",
      caseId: "c1",
      cancellable: true,
      label: "sift-mcp/run_command",
    });
    await settle(jobManager, res.body.jobId);
  });

  // §8's rough edge: the generic tool-runner message names no server and no tool.
  it("fails with a message naming the server and tool when the server returns nothing", async () => {
    const { app, jobManager } = await harness({ text: "   " });

    const res = await request(app).post("/cases/c1/mcp/sift-mcp/run").send(RUN_BODY);
    const job = await settle(jobManager, res.body.jobId);

    expect(job.status).toBe("failed");
    expect(job.error).toMatch(/sift-mcp\/run_command: returned no output/);
  });

  // Detection routes unstructured prose to the generic "log" kind rather than refusing it, so a
  // narrative answer from REMnux still yields events instead of being rejected (§8). This is why
  // the refusal above is worded "returned no output" and not "unrecognized format" — with any
  // output at all, detection finds a kind.
  it("ingests prose through the generic log path rather than refusing it", async () => {
    const { app, jobManager } = await harness({ text: "Sample drops a payload and beacons to 10.2.3.4" });

    const res = await request(app).post("/cases/c1/mcp/sift-mcp/run").send(RUN_BODY);
    const job = await settle(jobManager, res.body.jobId);

    expect(job.status).toBe("succeeded");
  });

  it("400s a target path outside the case directory", async () => {
    const { app } = await harness();
    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run")
      .send({ ...RUN_BODY, targetPath: "../../../etc/passwd" });

    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/outside the case directory/);
  });

  // The harness server opts into a command allowlist, so the narrowing applies.
  it("400s a command the server is not allowed to run", async () => {
    const { app, jobManager } = await harness();
    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run")
      .send({ ...RUN_BODY, args: { command: ["curl", "http://x", "<target>"] } });

    // The guard runs inside the job, so the refusal lands there — and nothing was transferred.
    const job = await settle(jobManager, res.body.jobId);
    expect(job.status).toBe("failed");
    expect(job.error).toMatch(/not allowed to run "curl"/);
  });

  it("400s an unknown or disabled server", async () => {
    const { app, mcpServerStore } = await harness();
    expect((await request(app).post("/cases/c1/mcp/ghost/run").send(RUN_BODY)).status).toBe(400);

    await mcpServerStore.update("sift-mcp", { enabled: false });
    const res = await request(app).post("/cases/c1/mcp/sift-mcp/run").send(RUN_BODY);
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/is disabled/);
  });

  it("400s without a tool, 404s an unknown case, 501s when unconfigured", async () => {
    const { app, store } = await harness();
    expect((await request(app).post("/cases/c1/mcp/sift-mcp/run").send({ args: {} })).status).toBe(400);
    expect((await request(app).post("/cases/nope/mcp/sift-mcp/run").send(RUN_BODY)).status).toBe(404);

    const bare = createApp(store, {});
    expect((await request(bare).post("/cases/c1/mcp/sift-mcp/run").send(RUN_BODY)).status).toBe(501);
  });
});

// A tool can return reference data as readily as evidence — a capability listing is structurally
// identical to a Volatility table — so the analyst gets to look before any of it reaches the case.
describe("preview before import", { timeout: MCP_TEST_TIMEOUT }, () => {
  it("fetches the output without touching the case", async () => {
    const { app, jobManager } = await harness();

    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run")
      .send({ ...RUN_BODY, preview: true });
    expect(res.body.preview).toBe(true);
    const job = await settle(jobManager, res.body.jobId);
    expect(job.status).toBe("succeeded");

    const state = await request(app).get("/cases/c1/state");
    expect(state.body.iocs).toHaveLength(0);
    expect(state.body.forensicTimeline).toHaveLength(0);
  });

  it("labels the job as a preview", async () => {
    const { app, jobManager } = await harness();
    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run")
      .send({ ...RUN_BODY, preview: true });
    expect(jobManager.get(res.body.jobId)?.label).toBe("sift-mcp/run_command (preview)");
    await settle(jobManager, res.body.jobId);
  });

  it("returns the output and the kind it would import as", async () => {
    const { app, jobManager } = await harness();
    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run")
      .send({ ...RUN_BODY, preview: true });
    await settle(jobManager, res.body.jobId);

    const p = await request(app).get(`/cases/c1/mcp/preview/${res.body.jobId}`);
    expect(p.status).toBe(200);
    expect(p.body).toMatchObject({
      server: "sift-mcp",
      tool: "run_command",
      kind: "yara",
      bytes: YARA_OUT.length,
      truncated: false,
    });
    expect(p.body.text).toBe(YARA_OUT);
  });

  it("caps a large body so the point is the shape, not the volume", async () => {
    const big = "EvilRule /x/a.bin\n" + "0x10:$s: 4d 5a\n".repeat(2000);
    const { app, jobManager } = await harness({ text: big });
    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run")
      .send({ ...RUN_BODY, preview: true });
    await settle(jobManager, res.body.jobId);

    const p = await request(app).get(`/cases/c1/mcp/preview/${res.body.jobId}`);
    expect(p.body.bytes).toBe(big.length);
    expect(p.body.truncated).toBe(true);
    expect(p.body.text.length).toBe(8 * 1024);
  });

  it("imports exactly the fetched bytes on approval, without re-running the tool", async () => {
    const { app, jobManager, transfers } = await harness();
    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run")
      .send({ ...RUN_BODY, preview: true });
    await settle(jobManager, res.body.jobId);
    const transfersAfterPreview = transfers.length;

    const imp = await request(app).post(`/cases/c1/mcp/preview/${res.body.jobId}/import`);

    expect(imp.status).toBe(200);
    expect(imp.body.addedEvents + imp.body.addedIocs).toBeGreaterThan(0);
    // Approval must not mean executing the tool a second time.
    expect(transfers.length).toBe(transfersAfterPreview);
    const state = await request(app).get("/cases/c1/state");
    expect(state.body.iocs.length + state.body.forensicTimeline.length).toBeGreaterThan(0);
  });

  it("makes an approved import undoable", async () => {
    const { app, jobManager } = await harness();
    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run")
      .send({ ...RUN_BODY, preview: true });
    await settle(jobManager, res.body.jobId);
    await request(app).post(`/cases/c1/mcp/preview/${res.body.jobId}/import`);

    const undo = await request(app).get("/cases/c1/import/undo-stack");
    expect(undo.body.undo?.[0]?.label ?? undo.body.entries?.[0]?.label).toBe("MCP: sift-mcp/run_command");
  });

  // #3339: the checkpoint is built inside the ingest's own import section. Another import that holds
  // the case when the approval arrives commits its rows before this import's baseline is taken, so
  // Undo of the MCP import leaves them alone.
  it("keeps an import that held the case out of the approved import's undo checkpoint", async () => {
    const importLock = new ImportLock();
    const { app, jobManager, store, stateStore, importUndoStore } = await harness({ importLock });
    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run")
      .send({ ...RUN_BODY, preview: true });
    expect((await settle(jobManager, res.body.jobId)).status).toBe("succeeded");

    const release = await importLock.acquire("c1");
    const imp = request(app)
      .post(`/cases/c1/mcp/preview/${res.body.jobId}/import`)
      .then((r) => r);
    try {
      // The approval has stored its output and now waits for the held section.
      await pollFor(
        () => "the approved MCP output to be recorded as an import",
        async () => {
          const log = await readFile(store.importsLogPath("c1"), "utf8").catch(() => "");
          return log.includes("sift-mcp-run_command.out") || undefined;
        },
      );
      // The held import commits its own row and checkpoint inside its section.
      const before = await stateStore.load("c1");
      const heldIoc = {
        id: "held-ioc",
        type: "ip" as const,
        value: "10.9.9.9",
        firstSeen: new Date().toISOString(),
      };
      const after = { ...before, iocs: [...before.iocs, heldIoc] };
      await stateStore.save(after);
      const checkpoint = deltaCheckpoint("Held import", new Date().toISOString(), before, after);
      await importUndoStore.mutate("c1", (stack) => ({
        stack: pushCheckpoint(stack, checkpoint),
        result: undefined,
      }));
    } finally {
      release();
    }
    const r = await imp;
    expect(r.status).toBe(200);
    expect(r.body.addedEvents + r.body.addedIocs).toBeGreaterThan(0);

    const stack = await request(app).get("/cases/c1/import/undo-stack");
    const labels = (stack.body.undo as { label: string }[]).map((c) => c.label);
    expect(labels.slice(-2)).toEqual(["Held import", "MCP: sift-mcp/run_command"]);

    expect((await request(app).post("/cases/c1/import/undo")).status).toBe(200);
    const state = await stateStore.load("c1");
    expect(state.iocs.map((i) => i.value)).toEqual(["10.9.9.9"]);
    expect(state.forensicTimeline).toHaveLength(0);
  });

  it("retains an approved preview as a read-only imported analysis", async () => {
    const { app, jobManager } = await harness();
    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run")
      .send({ ...RUN_BODY, preview: true });
    await settle(jobManager, res.body.jobId);

    const imported = await request(app).post(`/cases/c1/mcp/preview/${res.body.jobId}/import`);
    expect(imported.status).toBe(200);
    expect(imported.body.reportId).toMatch(/^mcp-/);

    const preview = await request(app).get(`/cases/c1/mcp/preview/${res.body.jobId}`);
    expect(preview.status).toBe(200);
    expect(preview.body).toMatchObject({ imported: true, reportId: imported.body.reportId });
    expect((await request(app).post(`/cases/c1/mcp/preview/${res.body.jobId}/import`)).status).toBe(409);

    const reports = await request(app).get("/cases/c1/mcp/reports");
    expect(reports.body.reports[0]).toMatchObject({ id: imported.body.reportId, server: "sift-mcp" });
    const report = await request(app).get(`/cases/c1/mcp/reports/${imported.body.reportId}`);
    expect(report.body.text).toBe(YARA_OUT);
  });

  it("discards a preview and leaves the case untouched", async () => {
    const { app, jobManager } = await harness();
    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run")
      .send({ ...RUN_BODY, preview: true });
    await settle(jobManager, res.body.jobId);

    const del = await request(app).delete(`/cases/c1/mcp/preview/${res.body.jobId}`);
    expect(del.body).toEqual({ ok: true, discarded: true });

    expect((await request(app).get(`/cases/c1/mcp/preview/${res.body.jobId}`)).status).toBe(404);
    const state = await request(app).get("/cases/c1/state");
    expect(state.body.iocs).toHaveLength(0);
  });

  // The job id names the file on disk and arrives from the client.
  it("refuses a job id that is not one JobManager could have minted", async () => {
    const { app } = await harness();
    expect((await request(app).get("/cases/c1/mcp/preview/..%2F..%2Fetc%2Fpasswd")).status).toBe(404);
    expect((await request(app).get("/cases/c1/mcp/preview/job_1x")).status).toBe(404);
    expect((await request(app).post("/cases/c1/mcp/preview/nope/import")).status).toBe(404);
  });

  it("404s a preview that never existed", async () => {
    const { app } = await harness();
    expect((await request(app).get("/cases/c1/mcp/preview/job_999")).status).toBe(404);
  });
});

describe("POST /cases/:id/mcp/agent", { timeout: MCP_TEST_TIMEOUT }, () => {
  const AGENT_JSON =
    '{"findings":[{"title":"Injected process","description":"malfind hit","severity":"High"}],"iocs":[{"type":"ip","value":"10.2.3.4"}]}';
  const agentRunner: ClaudeRunner = async () => ({
    code: 0,
    stderr: "",
    stdout: JSON.stringify({ type: "result", subtype: "success", result: AGENT_JSON }) + "\n",
  });

  async function agentHarness(
    opts: {
      agentEnabled?: boolean;
      runner?: ClaudeRunner;
      stateLock?: StateLock;
      importLock?: ImportLock;
    } = {},
  ) {
    const h = await harness();
    await h.mcpServerStore.update("sift-mcp", { agentEnabled: opts.agentEnabled ?? true });
    // Rebuild the app so it picks up the injected agent runner.
    const app = createApp(h.store, {
      pipeline: h.pipeline,
      stateStore: h.stateStore,
      importUndoStore: h.importUndoStore,
      mcpServerStore: h.mcpServerStore,
      custodyStore: h.custodyStore,
      jobManager: h.jobManager,
      mcpClaudeRunner: fakeClaude(),
      mcpTransferRunner: h.mcpTransferRunner,
      mcpAgentRunner: opts.runner ?? agentRunner,
      ...(opts.stateLock ? { stateLock: opts.stateLock } : {}),
      ...(opts.importLock ? { importLock: opts.importLock } : {}),
    });
    return { ...h, app };
  }

  // Allowing the MCP server is the permission boundary. The analyst should not need a second hidden
  // opt-in before a plain-English request can use a server they explicitly allowed.
  it("uses an enabled server even when an older policy file says agentEnabled false", async () => {
    const { app } = await agentHarness({ agentEnabled: false });
    const res = await request(app).post("/cases/c1/mcp/agent").send({ prompt: "investigate" });
    expect(res.status).toBe(202);
    expect(res.body.servers).toEqual(["sift-mcp"]);
  });

  it("runs the loop and merges what it found", async () => {
    const { app, jobManager } = await agentHarness();

    const res = await request(app).post("/cases/c1/mcp/agent").send({ prompt: "investigate the dump" });
    expect(res.status).toBe(202);
    expect(res.body.servers).toEqual(["sift-mcp"]);
    const job = await settle(jobManager, res.body.jobId);
    expect(job.status).toBe("succeeded");

    const state = await request(app).get("/cases/c1/state");
    expect(state.body.findings.some((f: { title: string }) => f.title === "Injected process")).toBe(true);
    expect(state.body.iocs.some((i: { value: string }) => i.value === "10.2.3.4")).toBe(true);
    const reports = await request(app).get("/cases/c1/mcp/reports");
    expect(reports.body.reports).toHaveLength(1);
  });

  it("publishes live sanitized tool activity on the background job", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const runner: ClaudeRunner = async (run) => {
      run.onStdout?.(
        JSON.stringify({
          type: "assistant",
          message: {
            content: [
              {
                type: "tool_use",
                id: "t1",
                name: "mcp__sift-mcp__windows.pslist",
                input: { path: "secret" },
              },
            ],
          },
        }) + "\n",
      );
      await gate;
      return {
        code: 0,
        stderr: "",
        stdout: JSON.stringify({ type: "result", subtype: "success", result: AGENT_JSON }) + "\n",
      };
    };
    const { app, jobManager } = await agentHarness({ runner });
    const res = await request(app).post("/cases/c1/mcp/agent").send({ prompt: "investigate" });

    // The runner is parked on `await gate`, so `release()` has to run even if the poll times out
    // or an assertion throws — otherwise the job stays pending for the rest of the file.
    try {
      let lastDetail = "no detail yet";
      const running = await pollFor(
        () => `the job to publish the windows.pslist tool activity, last saw detail "${lastDetail}"`,
        async () => {
          const job = jobManager.get(res.body.jobId);
          lastDetail = job?.detail ?? "no detail yet";
          return job?.detail?.includes("windows.pslist") ? job : undefined;
        },
      );
      expect(running.detail).toContain("running windows.pslist");
      expect(running.detail).not.toContain("secret");
      expect(running.progress).toEqual({ done: 2, total: 4 });
    } finally {
      release();
    }
    expect((await settle(jobManager, res.body.jobId)).status).toBe("succeeded");
  });

  it("makes an agent run undoable", async () => {
    const { app, jobManager } = await agentHarness();
    const res = await request(app).post("/cases/c1/mcp/agent").send({ prompt: "go" });
    await settle(jobManager, res.body.jobId);

    const undo = await request(app).get("/cases/c1/import/undo-stack");
    expect((undo.body.undo || [])[0]?.label).toBe("MCP agent: sift-mcp");
  });

  // #3328: the updated-IOC count was hard-coded to 0, so a merge that only annotated an IOC already
  // in the case saved the change with no Undo entry and reported zero IOC changes.
  it("makes a merge that only annotates an existing IOC undoable", async () => {
    const note = '{"findings":[],"iocs":[{"id":"i1","type":"ip","value":"10.2.3.4 (DC01)"}]}';
    const runner: ClaudeRunner = async () => ({
      code: 0,
      stderr: "",
      stdout: JSON.stringify({ type: "result", subtype: "success", result: note }) + "\n",
    });
    const { app, jobManager, stateStore } = await agentHarness({ runner });
    const seeded = await stateStore.load("c1");
    const ioc = { id: "ioc-1", type: "ip" as const, value: "10.2.3.4", firstSeen: new Date().toISOString() };
    // An IOC the delta does not name must not count as updated.
    const other = {
      id: "ioc-2",
      type: "domain" as const,
      value: "untouched.example",
      firstSeen: ioc.firstSeen,
    };
    await stateStore.save({ ...seeded, iocs: [ioc, other] });

    const res = await request(app).post("/cases/c1/mcp/agent").send({ prompt: "go" });
    expect((await settle(jobManager, res.body.jobId)).status).toBe("succeeded");
    expect((await stateStore.load("c1")).iocs[0].note).toBe("DC01");
    const reports = await request(app).get("/cases/c1/mcp/reports");
    expect(reports.body.reports[0].counts.updatedIocs).toBe(1);

    const stack = await request(app).get("/cases/c1/import/undo-stack");
    expect((stack.body.undo ?? []).at(-1)?.label).toBe("MCP agent: sift-mcp");
    expect((await request(app).post("/cases/c1/import/undo")).status).toBe(200);
    const after = await stateStore.load("c1");
    expect(after.iocs).toHaveLength(2);
    expect(after.iocs[0].note).toBeUndefined();
  });

  it("previews the delta without merging it", async () => {
    const { app, jobManager } = await agentHarness();
    const res = await request(app).post("/cases/c1/mcp/agent").send({ prompt: "go", preview: true });
    const job = await settle(jobManager, res.body.jobId);
    expect(job.status).toBe("succeeded");

    const before = await request(app).get("/cases/c1/state");
    expect(before.body.findings).toHaveLength(0);

    const p = await request(app).get(`/cases/c1/mcp/preview/${res.body.jobId}`);
    expect(p.body.text).toContain("Injected process");

    const imp = await request(app).post(`/cases/c1/mcp/preview/${res.body.jobId}/import`);
    expect(imp.status).toBe(200);
    expect(imp.body).toMatchObject({ addedFindings: 1, updatedFindings: 0 });
    const after = await request(app).get("/cases/c1/state");
    expect(after.body.findings).toHaveLength(1);

    const retained = await request(app).get(`/cases/c1/mcp/preview/${res.body.jobId}`);
    expect(retained.body).toMatchObject({ imported: true, reportId: imp.body.reportId });
    expect(retained.body.text).toContain("Injected process");

    const reports = await request(app).get("/cases/c1/mcp/reports");
    expect(reports.body.reports).toHaveLength(1);
    expect(reports.body.reports[0].counts).toMatchObject({ addedFindings: 1, updatedFindings: 0 });
  });

  // #3319: the merge loads and saves the whole case, so it runs inside the case state lock — a
  // locked write (an analyst edit, a synthesis result) that loaded before it is not overwritten.
  it("merges an approved preview without dropping a concurrent locked write", async () => {
    let queued!: () => void;
    let sawQueue = new Promise<void>((resolve) => (queued = resolve));
    class SpyLock extends StateLock {
      override runExclusive<T>(caseId: string, fn: () => Promise<T>): Promise<T> {
        queued();
        return super.runExclusive(caseId, fn);
      }
    }
    const stateLock = new SpyLock();
    const { app, jobManager, stateStore } = await agentHarness({ stateLock });
    const res = await request(app).post("/cases/c1/mcp/agent").send({ prompt: "go", preview: true });
    expect((await settle(jobManager, res.body.jobId)).status).toBe("succeeded");

    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    let loaded!: () => void;
    const hasLoaded = new Promise<void>((resolve) => (loaded = resolve));
    const other = stateLock.runExclusive("c1", async () => {
      const s = await stateStore.load("c1");
      loaded();
      await gate;
      await stateStore.save({ ...s, attackerPath: "Analyst-edited path" });
    });
    await hasLoaded;
    sawQueue = new Promise<void>((resolve) => (queued = resolve));
    const imp = request(app)
      .post(`/cases/c1/mcp/preview/${res.body.jobId}/import`)
      .then((r) => r);
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timedOut = new Promise<never>((_, reject) => {
      timer = setTimeout(
        () => reject(new Error("timed out waiting for the import to queue or finish")),
        POLL_TIMEOUT_MS,
      );
    });
    try {
      await Promise.race([sawQueue, imp, timedOut]);
    } finally {
      clearTimeout(timer);
      release(); // always unwind the held lock, or a timeout strands the request
    }
    const [r] = await Promise.all([imp, other]);

    expect(r.status).toBe(200);
    const state = await stateStore.load("c1");
    expect(state.attackerPath).toBe("Analyst-edited path");
    expect(state.findings.some((f) => f.title === "Injected process")).toBe(true);
  });

  // #3328: the agent merge is one ordered commit, in the order Import Undo uses — the import lock,
  // then the state lock with the case re-checked on entry, then the undo checkpoint while the import
  // lock is still held. These tests hold the import section the way a running import does.
  describe("the merge waits for a running import (#3328)", () => {
    /** A real ImportLock that reports each section as it is queued. */
    class SpyImportLock extends ImportLock {
      private readonly listeners: Array<() => void> = [];
      override runExclusive<T>(caseId: string, fn: () => Promise<T>): Promise<T> {
        for (const l of this.listeners.splice(0)) l();
        return super.runExclusive(caseId, fn);
      }
      nextQueued(): Promise<void> {
        return new Promise((resolve) => this.listeners.push(resolve));
      }
    }

    /** Wait for the merge to queue behind the held section, or for `done` to settle first. */
    async function queuedOrDone(queued: Promise<void>, done: Promise<unknown>): Promise<void> {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timedOut = new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new Error("timed out waiting for the merge to queue")),
          POLL_TIMEOUT_MS,
        );
      });
      try {
        await Promise.race([queued, done, timedOut]);
      } finally {
        clearTimeout(timer);
      }
    }

    /** Resolves once every section queued ahead of this one has finished. */
    async function drained(lock: ImportLock): Promise<void> {
      (await lock.acquire("c1"))();
    }

    it("lands its checkpoint after the held import's, so Undo pops the agent's merge", async () => {
      const importLock = new SpyImportLock();
      const { app, jobManager, stateStore, importUndoStore } = await agentHarness({ importLock });
      const release = await importLock.acquire("c1");
      const queued = importLock.nextQueued();
      let jobId = "";
      try {
        const res = await request(app).post("/cases/c1/mcp/agent").send({ prompt: "go" });
        expect(res.status).toBe(202);
        jobId = res.body.jobId;
        await queuedOrDone(queued, settle(jobManager, jobId));
        // The held import has not finished, so the merge has not written anything yet.
        expect((await stateStore.load("c1")).findings).toHaveLength(0);
        // The held import does its own work inside its section: a state change and its checkpoint.
        const before = await stateStore.load("c1");
        const heldIoc = {
          id: "held-ioc",
          type: "ip" as const,
          value: "10.9.9.9",
          firstSeen: new Date().toISOString(),
        };
        const after = { ...before, iocs: [...before.iocs, heldIoc] };
        await stateStore.save(after);
        const checkpoint = deltaCheckpoint("Held import", new Date().toISOString(), before, after);
        await importUndoStore.mutate("c1", (stack) => ({
          stack: pushCheckpoint(stack, checkpoint),
          result: undefined,
        }));
      } finally {
        release();
      }
      expect((await settle(jobManager, jobId)).status).toBe("succeeded");

      const stack = await request(app).get("/cases/c1/import/undo-stack");
      const labels = (stack.body.undo as { label: string }[]).map((c) => c.label);
      expect(labels.slice(-2)).toEqual(["Held import", "MCP agent: sift-mcp"]);
      expect(labels.at(-1)).toBe("MCP agent: sift-mcp");

      const undo = await request(app).post("/cases/c1/import/undo");
      expect(undo.status).toBe(200);
      const state = await stateStore.load("c1");
      expect(state.findings.some((f) => f.title === "Injected process")).toBe(false);
      expect(state.iocs.some((i) => i.value === "10.9.9.9")).toBe(true);
    });

    it("answers 423 and keeps the preview staged when the case closed while it waited", async () => {
      const importLock = new SpyImportLock();
      const { app, jobManager, stateStore, store } = await agentHarness({ importLock });
      const res = await request(app).post("/cases/c1/mcp/agent").send({ prompt: "go", preview: true });
      expect((await settle(jobManager, res.body.jobId)).status).toBe("succeeded");

      const release = await importLock.acquire("c1");
      const queued = importLock.nextQueued();
      const imp = request(app)
        .post(`/cases/c1/mcp/preview/${res.body.jobId}/import`)
        .then((r) => r);
      try {
        await queuedOrDone(queued, imp);
        // The case is closed from another tab while the approval waits for the import section.
        await store.setCaseStatus("c1", "closed");
      } finally {
        release();
      }
      const r = await imp;

      expect(r.status).toBe(423);
      expect(String(r.body.error)).toContain("closed");
      expect((await stateStore.load("c1")).findings).toHaveLength(0);
      const stack = await request(app).get("/cases/c1/import/undo-stack");
      expect(stack.body.undo ?? []).toHaveLength(0);
      expect((await request(app).get("/cases/c1/mcp/reports")).body.reports).toHaveLength(0);
      const preview = await request(app).get(`/cases/c1/mcp/preview/${res.body.jobId}`);
      expect(preview.body.imported).toBe(false);
    });

    it("writes nothing and ends cancelled when the run is cancelled while it waits", async () => {
      const importLock = new SpyImportLock();
      const { app, jobManager, stateStore } = await agentHarness({ importLock });
      const release = await importLock.acquire("c1");
      const queued = importLock.nextQueued();
      let jobId = "";
      try {
        const res = await request(app).post("/cases/c1/mcp/agent").send({ prompt: "go" });
        jobId = res.body.jobId;
        await queuedOrDone(queued, settle(jobManager, jobId));
        expect((await jobManager.cancel(jobId)).ok).toBe(true);
      } finally {
        release();
      }
      await drained(importLock); // the merge's section has run and released

      expect((await settle(jobManager, jobId)).status).toBe("cancelled");
      expect((await stateStore.load("c1")).findings).toHaveLength(0);
      const stack = await request(app).get("/cases/c1/import/undo-stack");
      expect(stack.body.undo ?? []).toHaveLength(0);
      expect((await request(app).get("/cases/c1/mcp/reports")).body.reports).toHaveLength(0);
    });

    // The signal used to be checked BEFORE the merge's own reads, and Cancel stayed open through
    // them and the save: a cancel that landed while the case state loaded was accepted, and the
    // merge then saved anyway. Cancel now closes, and the signal is checked, after those reads.
    it("writes nothing when the run is cancelled while the merge reads the case", async () => {
      let armed = false;
      let releaseLoad!: () => void;
      const loadHeld = new Promise<void>((resolve) => {
        releaseLoad = resolve;
      });
      let loadPending!: () => void;
      const loadStarted = new Promise<void>((resolve) => {
        loadPending = resolve;
      });
      const runner: ClaudeRunner = async (...args) => {
        armed = true; // the agent is done: the next case-state read is the merge's
        return agentRunner(...args);
      };
      const importLock = new ImportLock();
      const { app, jobManager, stateStore } = await agentHarness({ runner, importLock });
      const load = stateStore.load.bind(stateStore);
      stateStore.load = async (caseId: string) => {
        if (armed) {
          armed = false;
          loadPending();
          await loadHeld;
        }
        return load(caseId);
      };
      let jobId = "";
      try {
        const res = await request(app).post("/cases/c1/mcp/agent").send({ prompt: "go" });
        jobId = res.body.jobId;
        await queuedOrDone(loadStarted, settle(jobManager, jobId));
        expect((await jobManager.cancel(jobId)).ok).toBe(true);
      } finally {
        releaseLoad();
      }
      // The read was inside the merge's import section: once that drains, the merge has ended.
      await drained(importLock);
      expect((await settle(jobManager, jobId)).status).toBe("cancelled");
      const stack = await request(app).get("/cases/c1/import/undo-stack");
      expect(stack.body.undo ?? []).toHaveLength(0);
      expect((await load("c1")).findings).toHaveLength(0);
      expect((await request(app).get("/cases/c1/mcp/reports")).body.reports).toHaveLength(0);
    });
  });

  it("400s without a prompt", async () => {
    const { app } = await agentHarness();
    expect((await request(app).post("/cases/c1/mcp/agent").send({})).status).toBe(400);
  });

  // No allowlist is the default and means the whole server, so this must run rather than refuse.
  it("runs against a server with no tool allowlist", async () => {
    const { app, jobManager, mcpServerStore } = await agentHarness();
    await mcpServerStore.update("sift-mcp", { allowedTools: [] });
    const res = await request(app).post("/cases/c1/mcp/agent").send({ prompt: "go" });
    expect(res.status).toBe(202);
    expect((await settle(jobManager, res.body.jobId)).status).toBe("succeeded");
  });

  it("delivers case evidence and tells the agent its analysis-host path", async () => {
    let prompt = "";
    const runner: ClaudeRunner = async (run) => {
      const line = JSON.parse(run.stdin.trim()) as { message: { content: Array<{ text: string }> } };
      prompt = line.message.content[0].text;
      return {
        code: 0,
        stderr: "",
        stdout: JSON.stringify({ type: "result", subtype: "success", result: AGENT_JSON }) + "\n",
      };
    };
    const { app, jobManager, transfers, custodyStore } = await agentHarness({ runner });

    const res = await request(app)
      .post("/cases/c1/mcp/agent")
      .send({
        prompt: "Investigate this RAM dump",
        servers: ["sift-mcp"],
        targetPath: "imports/mem.raw",
      });
    expect(res.status).toBe(202);
    expect((await settle(jobManager, res.body.jobId)).status).toBe("succeeded");
    expect(prompt).toContain("Investigate this RAM dump");
    expect(prompt).toMatch(/\/cases\/incoming\/[0-9a-f]{12}_mem\.raw/);
    expect(transfers.map((t) => t.binary)).toEqual(["scp", "ssh"]);
    expect((await custodyStore.load("c1")).some((r) => r.event === "transferred")).toBe(true);
  });

  it("stages a browser-selected file for a plain-English investigation", async () => {
    let prompt = "";
    const runner: ClaudeRunner = async (run) => {
      prompt = (JSON.parse(run.stdin.trim()) as { message: { content: Array<{ text: string }> } }).message
        .content[0].text;
      return {
        code: 0,
        stderr: "",
        stdout: JSON.stringify({ type: "result", subtype: "success", result: AGENT_JSON }) + "\n",
      };
    };
    const { app, jobManager, transfers } = await agentHarness({ runner });
    const res = await request(app)
      .post("/cases/c1/mcp/agent-upload")
      .send({
        prompt: "Analyze this binary with REMnux",
        servers: ["sift-mcp"],
        filename: "sample.exe",
        dataBase64: Buffer.from("MZ\x90\x00").toString("base64"),
        preview: true,
      });
    expect(res.status).toBe(202);
    expect((await settle(jobManager, res.body.jobId)).status).toBe("succeeded");
    expect(prompt).toMatch(/\/cases\/incoming\/[0-9a-f]{12}_sample\.exe/);
    expect(transfers[0].args.some((a) => a.includes("sample.exe"))).toBe(true);
  });
});

describe("POST /cases/:id/mcp/:serverId/run-upload", { timeout: MCP_TEST_TIMEOUT }, () => {
  it("stages uploaded bytes, runs against them, and ingests", async () => {
    const { app, jobManager, transfers } = await harness();

    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run-upload")
      .send({
        ...RUN_BODY,
        targetPath: undefined,
        filename: "sample.bin",
        dataBase64: Buffer.from("MZ\x90\x00").toString("base64"),
      });

    expect(res.status).toBe(202);
    const job = await settle(jobManager, res.body.jobId);
    expect(job.status).toBe("succeeded");
    // The staged file was what got pushed.
    expect(transfers[0].args.some((a) => a.includes("sample.bin"))).toBe(true);
  });

  it("400s without filename or bytes", async () => {
    const { app } = await harness();
    const res = await request(app)
      .post("/cases/c1/mcp/sift-mcp/run-upload")
      .send({ ...RUN_BODY, filename: "x.bin" });
    expect(res.status).toBe(400);
  });
});

// #1952: masking cannot apply on the MCP path — Claude Code calls the tools and reads their output
// itself. On a case with anonymisation on, every MCP run route refuses until the analyst
// acknowledges that, so no run is unmasked without the analyst knowing.
describe(
  "MCP runs on an anonymised case need an acknowledgement (#1952)",
  { timeout: MCP_TEST_TIMEOUT },
  () => {
    const UPLOAD = { filename: "sample.bin", dataBase64: Buffer.from("MZ").toString("base64") };
    const routes = [
      ["run", "/cases/c1/mcp/sift-mcp/run", RUN_BODY],
      ["run-upload", "/cases/c1/mcp/sift-mcp/run-upload", { ...RUN_BODY, targetPath: undefined, ...UPLOAD }],
      ["agent", "/cases/c1/mcp/agent", { prompt: "investigate" }],
      [
        "agent-upload",
        "/cases/c1/mcp/agent-upload",
        { prompt: "investigate", servers: ["sift-mcp"], ...UPLOAD },
      ],
    ] as const;

    async function anonApp() {
      const h = await harness({ anonymised: true });
      const app = createApp(h.store, {
        pipeline: h.pipeline,
        stateStore: h.stateStore,
        importUndoStore: h.importUndoStore,
        mcpServerStore: h.mcpServerStore,
        custodyStore: h.custodyStore,
        jobManager: h.jobManager,
        mcpClaudeRunner: fakeClaude(),
        mcpTransferRunner: h.mcpTransferRunner,
        mcpAgentRunner: fakeClaude({ text: '{"findings":[],"iocs":[]}' }),
      });
      return { ...h, app };
    }

    for (const [label, path, body] of routes) {
      it(`${label}: answers 409 and starts nothing without the acknowledgement`, async () => {
        const { app, jobManager, transfers } = await anonApp();
        const res = await request(app).post(path).send(body);
        expect(res.status, JSON.stringify(res.body)).toBe(409);
        expect(res.body.error).toBe("mcp_unmasked_ack_required");
        expect(String(res.body.message)).toMatch(/not anonymi[sz]ed/i);
        expect(jobManager.list("c1")).toHaveLength(0);
        expect(transfers).toHaveLength(0);
      });

      it(`${label}: runs once the analyst acknowledges`, async () => {
        const { app, jobManager } = await anonApp();
        const res = await request(app)
          .post(path)
          .send({ ...body, ackUnmasked: true });
        expect(res.status, JSON.stringify(res.body)).toBe(202);
        await settle(jobManager, res.body.jobId);
      });
    }

    it("needs no acknowledgement when the case has anonymisation off", async () => {
      const { app, jobManager } = await harness();
      const res = await request(app).post("/cases/c1/mcp/sift-mcp/run").send(RUN_BODY);
      expect(res.status).toBe(202);
      await settle(jobManager, res.body.jobId);
    });
  },
);
