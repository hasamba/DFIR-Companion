// #3334: the VelociraptorClient records every temporary-artifact launch and registers a cleaned-up
// definition again before it reads, so a re-read never comes back as a silent zero.
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  VelociraptorClient,
  type VelociraptorApiConfig,
} from "../../../src/integrations/velociraptor/velociraptorApi.js";
import { createTempArtifactRegistries } from "../../../src/integrations/velociraptor/tempArtifactRegistry.js";
import { FakeVeloTempServer } from "../../helpers/fakeVeloTempServer.js";

function setup(opts: { registry?: boolean; write?: (p: string, t: string) => Promise<void> } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "dfir-temp-client-"));
  const apiConfigPath = join(dir, "api.yaml");
  writeFileSync(
    apiConfigPath,
    "api_connection_string: velo.example.test:8001\nca_certificate: |\n  FAKECA\n",
  );
  const cfg: VelociraptorApiConfig = {
    apiConfigPath,
    binary: "velociraptor",
    timeoutMs: 5000,
    maxRows: 100,
    maxOutputBytes: 1 << 20,
  };
  const server = new FakeVeloTempServer();
  const regs = createTempArtifactRegistries(dir, {
    log: () => undefined,
    ...(opts.write ? { write: opts.write } : {}),
  });
  const registry = opts.registry === false ? undefined : regs.forSet("set-1");
  const client = new VelociraptorClient(cfg, server.runner, { tempArtifacts: registry });
  return { server, registry, client, apiConfigPath };
}

const VQL = "SELECT * FROM info()";

describe("launch records", () => {
  it("records a collection with the byte-identical YAML sent to artifact_set (AC 1)", async () => {
    const { server, registry, client } = setup();
    const launched = await client.collectOnClient("C.1", VQL, "svc check");
    const rec = await registry!.get(launched.artifact);
    expect(rec?.definition).toBe(server.definitions.get(launched.artifact));
    expect(rec?.launches).toEqual([
      { kind: "flow", clientId: "C.1", flowId: launched.flowId, launchedAt: expect.any(String) },
    ]);
    expect(rec?.serverIdentity).toMatch(/^[0-9a-f]{64}$/);
  });

  it("records a hunt with its expiry", async () => {
    const { registry, client } = setup();
    // #3541: a clock that moves 1 ms on every read makes a second clock read show up as drift,
    // so the expiry must be derived from one reading to come out exact.
    const realNow = Date.now.bind(Date);
    let tick = 0;
    const clock = vi.spyOn(Date, "now").mockImplementation(() => realNow() + tick++);
    try {
      const h = await client.launchHunt(VQL, "fleet check", { expirySeconds: 86_400 });
      const launch = (await registry!.get(h.artifact))?.launches[0];
      expect(launch).toMatchObject({ kind: "hunt", huntId: h.huntId });
      if (launch?.kind !== "hunt") throw new Error("not a hunt");
      expect(Date.parse(launch.expiresAt) - Date.parse(launch.launchedAt)).toBe(86_400_000);
    } finally {
      clock.mockRestore();
    }
  });

  it("returns the launch even when the registry write fails (AC 2)", async () => {
    const { registry, client } = setup({ write: async () => Promise.reject(new Error("disk full")) });
    const launched = await client.collectOnClient("C.1", VQL, "svc check");
    expect(launched.flowId).toMatch(/^F\./);
    expect(registry!.isUnsaved(launched.artifact)).toBe(true);
  });

  it("records nothing when the launch fails", async () => {
    const { server, registry, client } = setup();
    server.refuseSet = true;
    await expect(client.collectOnClient("C.1", VQL, "svc check")).rejects.toThrow();
    expect(await registry!.list()).toEqual([]);
  });
});

describe("restore before read", () => {
  it("re-registers a deleted artifact and returns the same rows (AC 8)", async () => {
    const { server, client } = setup();
    const l = await client.collectOnClient("C.1", VQL, "svc check");
    const before = await client.collectionResults("C.1", l.flowId, l.artifact, l.sources, undefined, true);
    expect(before.rows).toHaveLength(2);
    server.definitions.delete(l.artifact); // the cleanup removed it
    const after = await client.collectionResults("C.1", l.flowId, l.artifact, l.sources, undefined, true);
    expect(after.rows).toEqual(before.rows);
    expect(server.definitions.has(l.artifact)).toBe(true);
  });

  it("does the same for a hunt read", async () => {
    const { server, client } = setup();
    const h = await client.launchHunt(VQL, "fleet check");
    server.definitions.delete(h.artifact);
    const res = await client.huntResults(h.huntId, h.artifact, h.sources, undefined, true);
    expect(res.rows).toHaveLength(2);
  });

  it("clears deletedAt once it registers the artifact again", async () => {
    const { server, registry, client } = setup();
    const l = await client.collectOnClient("C.1", VQL, "svc check");
    server.definitions.delete(l.artifact);
    await registry!.markDeleted(l.artifact, new Date().toISOString());
    await client.collectionResults("C.1", l.flowId, l.artifact, l.sources);
    expect((await registry!.get(l.artifact))?.deletedAt).toBeUndefined();
  });

  it("throws the §3 message when the artifact is not in the registry (AC 9)", async () => {
    const { server, registry, client } = setup();
    const l = await client.collectOnClient("C.1", VQL, "svc check");
    server.definitions.delete(l.artifact);
    const other = setup();
    other.server.definitions = server.definitions;
    other.server.flows = server.flows;
    const fresh = new VelociraptorClient(
      { apiConfigPath: other.apiConfigPath, binary: "v", timeoutMs: 1, maxRows: 10, maxOutputBytes: 1 << 20 },
      server.runner,
      { tempArtifacts: other.registry },
    );
    expect(registry).toBeDefined();
    await expect(fresh.collectionResults("C.1", l.flowId, l.artifact, l.sources)).rejects.toThrow(
      /^The query for Custom\.Collect\.Companion\.svc_check is no longer on the Velociraptor server and could not be registered again \(this install has no record of its definition\)\. Its results were not read\.$/,
    );
  });

  it("throws when artifact_set is refused (AC 9)", async () => {
    const { server, client } = setup();
    const l = await client.collectOnClient("C.1", VQL, "svc check");
    server.definitions.delete(l.artifact);
    server.refuseSet = true;
    await expect(client.collectionResults("C.1", l.flowId, l.artifact, l.sources)).rejects.toThrow(
      /could not be registered again \(artifact_set: PermissionDenied: ARTIFACT_WRITER\)/,
    );
  });

  it("refuses to register on another server", async () => {
    const { server, client, apiConfigPath } = setup();
    const l = await client.collectOnClient("C.1", VQL, "svc check");
    server.definitions.delete(l.artifact);
    writeFileSync(apiConfigPath, "api_connection_string: other.example.test:8001\nca_certificate: OTHER\n");
    await expect(client.collectionResults("C.1", l.flowId, l.artifact, l.sources)).rejects.toThrow(
      /recorded on a different server connection/,
    );
    expect(server.definitions.has(l.artifact)).toBe(false);
  });

  it("restores when the definition vanishes after the pre-check (AC 14b)", async () => {
    const { server, client } = setup();
    const l = await client.collectOnClient("C.1", VQL, "svc check");
    let deleted = false;
    server.beforeRun = (p) => {
      if (!deleted && p.includes("source(")) {
        deleted = true;
        server.definitions.delete(l.artifact); // another process deletes it between check and read
      }
    };
    const res = await client.collectionResults("C.1", l.flowId, l.artifact, l.sources);
    expect(res.rows).toHaveLength(2);
  });

  it("throws when the definition is gone again after the restore (AC 14b)", async () => {
    const { server, client } = setup();
    const l = await client.collectOnClient("C.1", VQL, "svc check");
    server.beforeRun = (p) => {
      if (p.includes("source(")) server.definitions.delete(l.artifact);
    };
    await expect(client.collectionResults("C.1", l.flowId, l.artifact, l.sources)).rejects.toThrow(
      /Its results were not read\./,
    );
  });

  it("a genuinely empty result stays an empty result", async () => {
    const { server, client } = setup();
    server.nextRows = [];
    const l = await client.collectOnClient("C.1", VQL, "svc check");
    const res = await client.collectionResults("C.1", l.flowId, l.artifact, l.sources);
    expect(res.rows).toEqual([]);
    expect(server.programs.some((p) => p.includes("artifact_set(definition=def) AS S"))).toBe(false);
  });

  it("runs no extra query for a non-temporary artifact, or without a registry (AC 16)", async () => {
    const { server, client } = setup();
    await client.collectionResults("C.1", "F.1", "Windows.System.Pslist");
    expect(server.programs).toHaveLength(1);
    const bare = setup({ registry: false });
    const l = await bare.client.collectOnClient("C.1", VQL, "svc check");
    bare.server.programs = [];
    await bare.client.collectionResults("C.1", l.flowId, l.artifact, l.sources);
    expect(bare.server.programs).toHaveLength(1);
  });
});
