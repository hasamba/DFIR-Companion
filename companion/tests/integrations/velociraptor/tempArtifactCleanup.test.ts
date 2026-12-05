// #3334 §4: preview + run of the temporary-artifact cleanup against a fake server that models the lab.
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { VelociraptorClient } from "../../../src/integrations/velociraptor/velociraptorApi.js";
import { createTempArtifactRegistries } from "../../../src/integrations/velociraptor/tempArtifactRegistry.js";
import { veloServerIdentityStrict } from "../../../src/integrations/velociraptor/collectorServerIdentity.js";
import {
  previewCleanup,
  runCleanup,
  type CleanupAuditEntry,
  type CleanupDeps,
} from "../../../src/integrations/velociraptor/tempArtifactCleanup.js";
import {
  autoCleanupEnabled,
  retentionDays,
} from "../../../src/integrations/velociraptor/tempArtifactSettings.js";
import { FakeVeloTempServer } from "../../helpers/fakeVeloTempServer.js";

const DAY = 86_400_000;
const VQL = "SELECT * FROM info()";

function setup(opts: { write?: (p: string, t: string) => Promise<void> } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "dfir-temp-clean-"));
  const apiConfigPath = join(dir, "api.yaml");
  writeFileSync(apiConfigPath, "api_connection_string: velo.example.test:8001\nca_certificate: FAKECA\n");
  const server = new FakeVeloTempServer();
  const regs = createTempArtifactRegistries(dir, {
    log: () => undefined,
    ...(opts.write ? { write: opts.write } : {}),
  });
  const registry = regs.forSet("set-1");
  const cfg = { apiConfigPath, binary: "v", timeoutMs: 5000, maxRows: 100, maxOutputBytes: 1 << 20 };
  const client = new VelociraptorClient(cfg, server.runner, { tempArtifacts: registry });
  const audits: CleanupAuditEntry[] = [];
  let clock = Date.now() + 30 * DAY;
  const deps: CleanupDeps = {
    run: (p) => client.runProgram(p),
    identity: () => veloServerIdentityStrict(client),
    registry,
    setId: "set-1",
    setName: "Lab",
    retentionDays: 7,
    now: () => clock,
    audit: async (e) => void audits.push(e),
  };
  const finish = (flowId: string) => (server.flows.get(flowId)!.state = "FINISHED");
  return {
    dir,
    server,
    regs,
    registry,
    client,
    deps,
    audits,
    apiConfigPath,
    finish,
    setClock: (t: number) => (clock = t),
  };
}

describe("previewCleanup", () => {
  it("lists only this install's names; a Companion artifact not in the registry is never shown (AC 3)", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    t.server.definitions.set(`Custom.Hunt.Companion.someone_else.D${"e".repeat(32)}`, "name: x");
    const { items } = await previewCleanup(t.deps);
    expect(items.map((i) => i.name)).toEqual([l.artifact]);
    expect(items[0]).toMatchObject({
      label: "Custom.Collect.Companion.svc_check",
      launches: 1,
      eligible: true,
    });
  });

  it("keeps a running flow and says why", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    const { items } = await previewCleanup(t.deps);
    expect(items[0]).toMatchObject({
      eligible: false,
      reason: "waiting-flow",
      text: `flow ${l.flowId} on C.1 has not finished`,
    });
  });

  it("shows other-server for a record from another connection, and check-failed for an unreadable config (AC 14c)", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    writeFileSync(t.apiConfigPath, "api_connection_string: other.example.test:8001\nca_certificate: OTHER\n");
    expect((await previewCleanup(t.deps)).items[0]).toMatchObject({ reason: "other-server" });
    const out = await runCleanup(t.deps, [l.artifact], "manual");
    expect(out.deleted).toEqual([]);
    expect(t.server.definitions.has(l.artifact)).toBe(true);
    writeFileSync(t.apiConfigPath, "not: [valid");
    expect((await previewCleanup(t.deps)).items[0]).toMatchObject({ reason: "check-failed" });
  });

  it("shows a deleted or absent definition as already removed and keeps its record (AC 14g)", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.server.definitions.delete(l.artifact);
    expect((await previewCleanup(t.deps)).items[0]).toMatchObject({
      eligible: false,
      reason: "already-removed",
    });
    expect(await t.registry.get(l.artifact)).toBeDefined();
  });

  it("a failed hunts/flows lookup is check-failed, never missing (AC 14e)", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    t.server.failLookups = "PermissionDenied";
    expect((await previewCleanup(t.deps)).items[0]).toMatchObject({ reason: "check-failed" });
    t.server.failLookups = new Error("Velociraptor query timed out after 5000ms");
    expect((await previewCleanup(t.deps)).items[0]).toMatchObject({ reason: "check-failed" });
  });
});

describe("runCleanup", () => {
  it("deletes an eligible name, sets deletedAt and writes one audit entry (AC 12)", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    const out = await runCleanup(t.deps, [l.artifact, l.artifact], "manual");
    expect(out).toEqual({ deleted: [l.artifact], kept: [], failed: [] });
    expect(t.server.definitions.has(l.artifact)).toBe(false);
    expect((await t.registry.get(l.artifact))?.deletedAt).toBeDefined();
    expect(t.audits).toEqual([
      { source: "manual", setId: "set-1", setName: "Lab", deleted: [l.artifact], failed: 0 },
    ]);
    expect(t.server.programs.filter((p) => p.includes("artifact_delete"))).toHaveLength(1); // duplicates once
  });

  it("re-checks a stale preview: a relaunch in between keeps the name (AC 6)", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    expect((await previewCleanup(t.deps)).items[0].eligible).toBe(true);
    t.setClock(Date.now() + 30 * DAY);
    const again = await t.client.collectOnClient("C.1", VQL, "svc check"); // same definition, same name
    expect(again.artifact).toBe(l.artifact);
    const out = await runCleanup(t.deps, [l.artifact], "manual");
    expect(out.deleted).toEqual([]);
    expect(out.kept[0]).toMatchObject({ name: l.artifact });
    expect(t.server.definitions.has(l.artifact)).toBe(true);
  });

  it("reports an untracked name as kept: not-tracked", async () => {
    const t = setup();
    const name = `Custom.Hunt.Companion.foreign.D${"f".repeat(32)}`;
    t.server.definitions.set(name, "name: x");
    const out = await runCleanup(t.deps, [name], "manual");
    expect(out.kept).toEqual([{ name, reason: "not-tracked", text: "not launched by this install" }]);
    expect(t.server.definitions.has(name)).toBe(true);
  });

  it("lists the name in deleted with saveWarning when deletedAt cannot be saved (AC 14h)", async () => {
    let fail = false;
    const t = setup({
      write: async (p, text) => {
        if (fail) throw new Error("locked");
        writeFileSync(p, text);
      },
    });
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    fail = true;
    const out = await runCleanup(t.deps, [l.artifact], "manual");
    expect(out.deleted).toEqual([l.artifact]);
    expect(out.saveWarning).toMatch(/could not be marked/);
  });

  it("returns auditWarning when the audit write fails (AC 14h)", async () => {
    const t = setup();
    const out = await runCleanup({ ...t.deps, audit: async () => "audit store is read-only" }, [], "manual");
    expect(out.auditWarning).toBe("audit store is read-only");
    const thrown = await runCleanup(
      { ...t.deps, audit: async () => Promise.reject(new Error("db locked")) },
      [],
      "sweep",
    );
    expect(thrown.auditWarning).toBe("db locked");
  });

  it("an unsaved name is not eligible until a later write succeeds (AC 14d)", async () => {
    let fail = false;
    const t = setup({
      write: async (p, text) => {
        if (fail) throw new Error("locked");
        writeFileSync(p, text);
      },
    });
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    fail = true;
    const again = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(again.flowId);
    t.setClock(Date.now() + 60 * DAY);
    expect((await previewCleanup(t.deps)).items[0]).toMatchObject({ reason: "unsaved" });
    fail = false;
    await t.registry.clearDeleted(l.artifact); // any successful write
    expect((await previewCleanup(t.deps)).items[0].eligible).toBe(true);
  });

  it("a delete Velociraptor does not confirm is failed", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    const deps = {
      ...t.deps,
      run: async (p: string) =>
        p.includes("artifact_delete") ? { rows: [{ D: null }], reason: "" } : t.client.runProgram(p),
    };
    const out = await runCleanup(deps, [l.artifact], "manual");
    expect(out.failed).toEqual([{ name: l.artifact, error: "Velociraptor did not confirm the delete" }]);
  });

  it("counts a sibling set's running flow of the same name on the same server", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    const sibling = t.regs.forSet("set-2");
    const other = new VelociraptorClient(
      { apiConfigPath: t.apiConfigPath, binary: "v", timeoutMs: 5000, maxRows: 100, maxOutputBytes: 1 << 20 },
      t.server.runner,
      { tempArtifacts: sibling },
    );
    await other.collectOnClient("C.2", VQL, "svc check"); // RUNNING
    t.setClock(Date.now() + 30 * DAY);
    const item = (await previewCleanup({ ...t.deps, siblings: [sibling] })).items[0];
    expect(item).toMatchObject({ reason: "waiting-flow" });
  });

  it("a sibling set on the same API config with another GUI org is the same server (Codex review)", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    const sibling = t.regs.forSet("set-2");
    const other = new VelociraptorClient(
      {
        apiConfigPath: t.apiConfigPath,
        guiOrg: "O123",
        binary: "v",
        timeoutMs: 5000,
        maxRows: 100,
        maxOutputBytes: 1 << 20,
      },
      t.server.runner,
      { tempArtifacts: sibling },
    );
    await other.collectOnClient("C.2", VQL, "svc check"); // RUNNING, through the same API config
    t.setClock(Date.now() + 30 * DAY);
    const item = (await previewCleanup({ ...t.deps, siblings: [sibling] })).items[0];
    expect(item).toMatchObject({ reason: "waiting-flow" });
  });

  it("a relaunch whose answer was lost restarts the retention window (Codex review)", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    const lostAt = Date.now() + 20 * DAY;
    t.setClock(lostAt);
    vi.useFakeTimers({ now: lostAt, toFake: ["Date"] });
    try {
      t.server.beforeRun = (p) => {
        if (p.includes("collect_client(")) throw new Error("velociraptor timed out"); // the answer is lost
      };
      await expect(t.client.collectOnClient("C.1", VQL, "svc check")).rejects.toThrow(/timed out/);
      t.server.beforeRun = null;
    } finally {
      vi.useRealTimers();
    }
    t.setClock(lostAt + 2 * DAY);
    const item = (await previewCleanup(t.deps)).items[0];
    expect(item).toMatchObject({ eligible: false, reason: "retention" });
  });
});

describe("races (AC 14a)", () => {
  it("a delete requested while a read holds the name waits for the read", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const order: string[] = [];
    t.server.beforeRun = async (p) => {
      if (p.includes("source(")) {
        order.push("read");
        await gate;
      }
      if (p.includes("artifact_delete")) order.push("delete");
    };
    const read = t.client.collectionResults("C.1", l.flowId, l.artifact, l.sources);
    await new Promise((r) => setTimeout(r, 20));
    const del = runCleanup(t.deps, [l.artifact], "manual");
    await new Promise((r) => setTimeout(r, 20));
    expect(order).toEqual(["read"]);
    release();
    const [res, out] = await Promise.all([read, del]);
    expect(res.rows).toHaveLength(2);
    expect(out.deleted).toEqual([l.artifact]);
    expect(order).toEqual(["read", "delete"]);
  });

  it("a launch of the same definition during a delete waits, then registers the artifact again", async () => {
    const t = setup();
    const l = await t.client.collectOnClient("C.1", VQL, "svc check");
    t.finish(l.flowId);
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    t.server.beforeRun = async (p) => {
      if (p.includes("artifact_delete")) await gate;
    };
    const del = runCleanup(t.deps, [l.artifact], "manual");
    await new Promise((r) => setTimeout(r, 20));
    const launch = t.client.collectOnClient("C.1", VQL, "svc check");
    await new Promise((r) => setTimeout(r, 20));
    expect(t.server.flows.size).toBe(1); // the launch has not run yet
    release();
    const [out, again] = await Promise.all([del, launch]);
    expect(out.deleted).toEqual([l.artifact]);
    expect(again.artifact).toBe(l.artifact);
    expect(t.server.definitions.has(l.artifact)).toBe(true);
    expect((await t.registry.get(l.artifact))?.deletedAt).toBeUndefined();
  });
});

describe("settings (AC 13)", () => {
  it("auto cleanup is on only for 1", () => {
    expect(autoCleanupEnabled({})).toBe(false);
    expect(autoCleanupEnabled({ DFIR_VELO_TEMP_ARTIFACT_AUTO_CLEANUP: "0" })).toBe(false);
    expect(autoCleanupEnabled({ DFIR_VELO_TEMP_ARTIFACT_AUTO_CLEANUP: "yes" })).toBe(false);
    expect(autoCleanupEnabled({ DFIR_VELO_TEMP_ARTIFACT_AUTO_CLEANUP: " 1 " })).toBe(true);
  });
  it("retention defaults to 7 and clamps to 1..365", () => {
    expect(retentionDays({})).toBe(7);
    expect(retentionDays({ DFIR_VELO_TEMP_ARTIFACT_RETENTION_DAYS: "abc" })).toBe(7);
    expect(retentionDays({ DFIR_VELO_TEMP_ARTIFACT_RETENTION_DAYS: "0" })).toBe(1);
    expect(retentionDays({ DFIR_VELO_TEMP_ARTIFACT_RETENTION_DAYS: "-5" })).toBe(1);
    expect(retentionDays({ DFIR_VELO_TEMP_ARTIFACT_RETENTION_DAYS: "1000" })).toBe(365);
    expect(retentionDays({ DFIR_VELO_TEMP_ARTIFACT_RETENTION_DAYS: "30.9" })).toBe(30);
  });
});
