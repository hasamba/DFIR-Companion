// #3334 §5: the daily sweep is off by default; when on it runs 15 min after start, then every 24 h,
// deletes only eligible names in every set, skips a set that does not resolve, and never overlaps.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ServerSetStore } from "../../src/integrations/serverSets/serverSetStore.js";
import { deriveServerSetKey } from "../../src/integrations/serverSets/secretBox.js";
import { createServerClients } from "../../src/composition/serverSetClients.js";
import { VelociraptorClient } from "../../src/integrations/velociraptor/velociraptorApi.js";
import {
  createTempArtifactRegistries,
  type TempArtifactRegistries,
} from "../../src/integrations/velociraptor/tempArtifactRegistry.js";
import {
  createVeloTempArtifactSweep,
  SWEEP_FIRST_DELAY_MS,
  SWEEP_INTERVAL_MS,
} from "../../src/composition/veloTempArtifactSweep.js";
import type { IrisClient } from "../../src/integrations/iris/irisClient.js";
import type { TimesketchClient } from "../../src/integrations/timesketch/timesketchClient.js";
import type { ServerClients } from "../../src/integrations/serverSets/types.js";
import { FakeVeloTempServer } from "../helpers/fakeVeloTempServer.js";

const DAY = 86_400_000;
let dir: string;
let sets: ServerSetStore;
let server: FakeVeloTempServer;
let regs: TempArtifactRegistries;
let logs: string[];

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "temp-sweep-"));
  sets = new ServerSetStore(join(dir, "server-sets"), deriveServerSetKey(Buffer.alloc(32, 7)));
  server = new FakeVeloTempServer();
  regs = createTempArtifactRegistries(join(dir, "velociraptor"), { log: () => undefined });
  logs = [];
});
afterEach(() => {
  vi.useRealTimers();
  rmSync(dir, { recursive: true, force: true });
});

function veloSet(name: string) {
  const apiConfigPath = join(dir, `${name}.yaml`);
  writeFileSync(
    apiConfigPath,
    `api_connection_string: ${name}.example.test:8001\nca_certificate: CA${name}\n`,
  );
  return sets.create({ name, velociraptor: { apiConfigPath } });
}

function clients(): ServerClients {
  return createServerClients(
    sets,
    {},
    {
      iris: () => ({}) as IrisClient,
      timesketch: () => ({}) as TimesketchClient,
      velociraptor: (s, setId) =>
        new VelociraptorClient(
          {
            apiConfigPath: s.apiConfigPath,
            binary: "v",
            timeoutMs: 5000,
            maxRows: 100,
            maxOutputBytes: 1 << 20,
          },
          server.runner,
          { tempArtifacts: setId ? regs.forSet(setId) : undefined },
        ),
    },
  );
}

async function launch(setId: string, finished: boolean, description = "svc check"): Promise<string> {
  const r = clients().forSet(setId);
  if (!r.ok || !r.servers.velociraptor) throw new Error("no client");
  const l = await r.servers.velociraptor.collectOnClient(
    "C.1",
    `SELECT * FROM info() -- ${description}`,
    description,
  );
  if (finished) server.flows.get(l.flowId)!.state = "FINISHED";
  return l.artifact;
}

function sweep(env: NodeJS.ProcessEnv, serverClients: ServerClients = clients()) {
  return createVeloTempArtifactSweep({
    serverSetStore: sets,
    serverClients,
    registries: regs,
    env,
    sinks: { log: (l) => logs.push(l) },
  });
}

const deletes = () => server.programs.filter((p) => p.includes("artifact_delete"));

describe("temp-artifact sweep", () => {
  it("never arms a timer, and so never deletes, when the setting is unset or 0 (AC 10)", async () => {
    vi.useFakeTimers();
    const set = veloSet("Lab");
    await launch(set.id, true);
    for (const env of [{}, { DFIR_VELO_TEMP_ARTIFACT_AUTO_CLEANUP: "0" }]) {
      const s = sweep(env);
      s.start();
      expect(vi.getTimerCount()).toBe(0);
      s.stop();
    }
    expect(deletes()).toEqual([]);
  });

  it("runs 15 minutes after start, then every 24 hours, deleting only eligible names in every set (AC 11)", async () => {
    vi.useFakeTimers();
    const a = veloSet("A");
    const b = veloSet("B");
    const doneA = await launch(a.id, true, "done a");
    const runningA = await launch(a.id, false, "running a");
    const doneB = await launch(b.id, true, "done b");
    vi.setSystemTime(Date.now() + 30 * DAY);
    const s = sweep({ DFIR_VELO_TEMP_ARTIFACT_AUTO_CLEANUP: "1" });
    s.start();
    await vi.advanceTimersByTimeAsync(SWEEP_FIRST_DELAY_MS - 1);
    expect(deletes()).toEqual([]);
    await vi.advanceTimersByTimeAsync(1);
    await vi.waitFor(() => expect(deletes()).toHaveLength(2));
    expect(server.definitions.has(doneA)).toBe(false);
    expect(server.definitions.has(doneB)).toBe(false);
    expect(server.definitions.has(runningA)).toBe(true);
    const audits = logs.filter((l) => l.includes("temp-artifact-sweep"));
    expect(audits).toHaveLength(2); // one entry per set per tick (AC 12)
    expect(audits.join("\n")).toContain(doneA);
    // a day later the running flow has finished: the next tick deletes it
    server.flows.forEach((f) => (f.state = "FINISHED"));
    await vi.advanceTimersByTimeAsync(SWEEP_INTERVAL_MS);
    await vi.waitFor(() => expect(server.definitions.has(runningA)).toBe(false));
    s.stop();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("skips a set that does not resolve, with a log line", async () => {
    const set = veloSet("Lab");
    const broken: ServerClients = {
      ...clients(),
      forSet: () => ({ ok: false, status: 409, error: "Server sets cannot be read." }),
    };
    await sweep({ DFIR_VELO_TEMP_ARTIFACT_AUTO_CLEANUP: "1" }, broken).runOnce();
    expect(logs.join("\n")).toContain(`skipped set "${set.name}"`);
  });

  it("a tick while a run is in progress does nothing", async () => {
    const set = veloSet("Lab");
    await launch(set.id, true);
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    server.beforeRun = async (p) => {
      if (p.includes("artifact_definitions() WHERE")) await gate;
    };
    const s = sweep({ DFIR_VELO_TEMP_ARTIFACT_AUTO_CLEANUP: "1" });
    const first = s.runOnce();
    await new Promise((r) => setTimeout(r, 10));
    await s.runOnce(); // overlaps: returns at once
    const listings = server.programs.filter((p) => p.includes("artifact_definitions() WHERE"));
    expect(listings).toHaveLength(1);
    release();
    await first;
  });
});
