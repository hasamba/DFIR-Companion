// #3334 AC 9 / 14i: a cleaned-up temporary artifact whose restore fails is recorded as failed/unread by
// every reader — re-import, the fleet collect and Watson — never as a complete read of zero rows. And
// a restorable one re-imports the same rows as before.
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { JobManager } from "../../../src/analysis/jobManager.js";
import { importArtifactsUnderJob } from "../../../src/routes/veloExternalImportJob.js";
import { readWatsonFlowRows } from "../../../src/composition/watsonVeloResultsWiring.js";
import { VelociraptorClient } from "../../../src/integrations/velociraptor/velociraptorApi.js";
import { createTempArtifactRegistries } from "../../../src/integrations/velociraptor/tempArtifactRegistry.js";
import type { WatsonVeloLaunchProposal } from "../../../src/analysis/ai/watson/types.js";
import { FakeVeloTempServer } from "../../helpers/fakeVeloTempServer.js";

const VQL = "SELECT * FROM info()";

function setup() {
  const dir = mkdtempSync(join(tmpdir(), "dfir-temp-readers-"));
  const apiConfigPath = join(dir, "api.yaml");
  writeFileSync(apiConfigPath, "api_connection_string: velo.example.test:8001\nca_certificate: FAKECA\n");
  const server = new FakeVeloTempServer();
  const registry = createTempArtifactRegistries(dir, { log: () => undefined }).forSet("set-1");
  const cfg = { apiConfigPath, binary: "v", timeoutMs: 5000, maxRows: 100, maxOutputBytes: 1 << 20 };
  return { server, client: new VelociraptorClient(cfg, server.runner, { tempArtifacts: registry }) };
}

async function reimport(client: VelociraptorClient, clientId: string, flowId: string, artifacts: string[]) {
  const done: Array<{ art: string; status: string }> = [];
  const out = await importArtifactsUnderJob(
    { jobManager: new JobManager({ perCaseConcurrency: 1 }), logLine: () => undefined },
    "c1",
    `flow ${flowId}`,
    artifacts,
    (art) => client.collectionResults(clientId, flowId, art, [], undefined, true),
    async (_art, rows) => ({ addedEvents: rows.length, addedIocs: 0 }),
    { onDone: async (art, r) => void done.push({ art, status: r.status }) },
  );
  return { out, done };
}

describe("readers after a cleanup", () => {
  it("re-import of a cleaned-up flow restores the definition and imports the same rows", async () => {
    const { server, client } = setup();
    const l = await client.collectOnClient("C.1", VQL, "svc check");
    const ref = `${l.artifact}/Pivot0`; // what getFlowInfo lists for the flow
    const first = await reimport(client, "C.1", l.flowId, [ref]);
    server.definitions.delete(l.artifact);
    const again = await reimport(client, "C.1", l.flowId, [ref]);
    expect(again.out.addedEvents).toBe(first.out.addedEvents);
    expect(again.out.addedEvents).toBe(2);
  });

  it("re-import records an unrestorable artifact as failed, never as 0 rows imported", async () => {
    const { server, client } = setup();
    const l = await client.collectOnClient("C.1", VQL, "svc check");
    server.definitions.delete(l.artifact);
    server.refuseSet = true;
    const { out, done } = await reimport(client, "C.1", l.flowId, [`${l.artifact}/Pivot0`]);
    expect(out.imported).toEqual([]);
    expect(out.failed[0].error).toMatch(/Its results were not read\./);
    expect(done).toEqual([{ art: `${l.artifact}/Pivot0`, status: "failed" }]);
  });

  it("the fleet collect's per-artifact read skips it with the reason", async () => {
    const { server, client } = setup();
    const h = await client.launchHunt(VQL, "fleet check");
    server.definitions.delete(h.artifact);
    server.refuseSet = true;
    const res = await client.huntResultsByArtifact(
      h.huntId,
      [h.artifact],
      undefined,
      { [h.artifact]: h.sources },
      true,
    );
    expect(res.results).toEqual({});
    expect(res.skipped[0]).toMatchObject({ name: h.artifact });
    expect(res.skipped[0].error).toMatch(/could not be registered again/);
  });

  it("Watson's results read throws instead of returning no rows (AC 14i)", async () => {
    const { server, client } = setup();
    const l = await client.collectOnClient("C.1", VQL, "svc check");
    server.definitions.delete(l.artifact);
    server.refuseSet = true;
    const p = {
      id: "wp-1",
      kind: "velo_launch",
      mode: "collection",
      vql: VQL,
      hostname: "web01.example.com",
      launched: { flowId: l.flowId, clientId: "C.1", at: "2026-12-01T00:00:00.000Z", by: "Dana" },
    } as unknown as WatsonVeloLaunchProposal;
    await expect(readWatsonFlowRows(client, p)).rejects.toThrow(/Its results were not read\./);
  });
});
