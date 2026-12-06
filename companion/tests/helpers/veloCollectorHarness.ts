/**
 * The #3336 Create-collector route harness: an app with a FAKE Velociraptor runner that serves the
 * CreateCollector definition, the launch, the flow state, the Repacked result and the program's
 * bytes in chunks. Shared by tests/server/veloCollector*.test.ts.
 */
import { expect } from "vitest";
import { createHash } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { privateBundleDir } from "./bundleDir.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ArtifactBundleStore } from "../../src/analysis/artifactBundleStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { CustodyStore } from "../../src/analysis/custody.js";
import { REQUIRED_COLLECTOR_PARAMS } from "../../src/integrations/velociraptor/collectorSpec.js";
import {
  VelociraptorClient,
  type VqlRunner,
  type VelociraptorApiConfig,
} from "../../src/integrations/velociraptor/velociraptorApi.js";
import { pollFor } from "./poll.js";
import { veloServerClients } from "./serverClientsStub.js";
import type { ServerClients } from "../../src/integrations/serverSets/types.js";

export const veloCfg: VelociraptorApiConfig = {
  apiConfigPath: "/x/api.yaml",
  binary: "velociraptor",
  timeoutMs: 5000,
  maxRows: 1000,
  maxOutputBytes: 1024 * 1024,
};

export const EXE =
  "/clients/server/collections/F.BUILD1/uploads/scope/Collector_velociraptor-windows-amd64.exe";

export interface Fake {
  runner: VqlRunner;
  calls: Array<{ program: string; quiet?: boolean }>;
  payload: Buffer;
  flowState: { value: string };
  dropParam?: string;
  noFlow?: boolean;
  /** What the Repacked result claims, when it should differ from the served bytes. */
  repacked?: { size: number; sha256: string };
  /** Runs before each chunk read is answered (e.g. close the case mid-transfer). */
  onRead?: () => Promise<void>;
  /** A runner failure for the programs it returns a message for (a down server, #3376). */
  throwOn?: (program: string) => string | undefined;
  /** The server has no Server.Utils.CreateCollector artifact. */
  noDefinition?: boolean;
}

export function binary(size: number): Buffer {
  const b = Buffer.alloc(size);
  for (let i = 0; i < size; i++) b[i] = (i * 197 + 3) & 0xff;
  return b;
}

export function makeFake(opts: { dropParam?: string; noFlow?: boolean } = {}): Fake {
  const fake: Fake = {
    calls: [],
    payload: binary(3000),
    flowState: { value: "RUNNING" },
    ...opts,
    runner: async () => ({ rows: [], raw: "" }),
  };
  fake.runner = async (statements, o) => {
    const p = statements[0];
    fake.calls.push({ program: p, quiet: o.quiet });
    const failure = fake.throwOn?.(p);
    if (failure) throw new Error(failure);
    if (p.includes("names='Server.Utils.CreateCollector'") && fake.noDefinition) return { rows: [], raw: "" };
    if (p.includes("names='Server.Utils.CreateCollector'"))
      return {
        rows: [
          {
            name: "Server.Utils.CreateCollector",
            parameters: REQUIRED_COLLECTOR_PARAMS.filter((n) => n !== fake.dropParam).map((name) => ({
              name,
              ...(name === "OS"
                ? { choices: ["Windows", "WindowsArm64", "Linux", "MacOS", "MacOSArm", "Generic"] }
                : {}),
            })),
          },
        ],
        raw: "",
      };
    if (p.includes("artifact_definitions()"))
      return {
        rows: [
          { name: "Windows.System.Pslist", type: "CLIENT" },
          { name: "Generic.System.Pstree", type: "CLIENT" },
        ],
        raw: "",
      };
    if (p.includes("collect_client("))
      return { rows: [{ Flow: fake.noFlow ? null : { flow_id: "F.BUILD1" } }], raw: "" };
    if (p.includes("FROM flows(")) return { rows: [{ state: fake.flowState.value, status: "" }], raw: "" };
    if (p.includes("cancel_flow(")) return { rows: [{ Cancelled: true }], raw: "" };
    if (p.includes("FROM source("))
      return {
        rows: [
          {
            Repacked: {
              Path: "/Collector_velociraptor-windows-amd64.exe",
              Size: fake.repacked?.size ?? fake.payload.length,
              sha256: fake.repacked?.sha256 ?? createHash("sha256").update(fake.payload).digest("hex"),
            },
          },
        ],
        raw: "",
      };
    if (p.includes("read_file(")) {
      await fake.onRead?.();
      const path = Buffer.from(/filename=base64decode\(string='([^']+)'\)/.exec(p)![1], "base64").toString();
      if (path !== EXE) return { rows: [], raw: "" };
      const m = /offset=(\d+), length=(\d+)/.exec(p)!;
      const off = Number(m[1]);
      return {
        rows: [{ Chunk: fake.payload.subarray(off, off + Number(m[2])).toString("base64") }],
        raw: "",
      };
    }
    return { rows: [], raw: "" };
  };
  return fake;
}

export async function makeApp(
  fake: Fake,
  opts: { activityLogStore?: (store: CaseStore) => ActivityLogStore; serverClients?: ServerClients } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "dfir-velocollector-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const activityLogStore = opts.activityLogStore?.(store) ?? new ActivityLogStore(store);
  const custodyStore = new CustodyStore(store);
  const app = createApp(store, {
    pipeline,
    stateStore,
    serverClients: opts.serverClients ?? veloServerClients(new VelociraptorClient(veloCfg, fake.runner)),
    artifactBundleStore: new ArtifactBundleStore(privateBundleDir(root)),
    activityLogStore,
    custodyStore,
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await request(app).post("/cases").send({ caseId: "c2", name: "n", investigator: "i", aiProvider: null });
  return { app, store, root, activityLogStore, custodyStore };
}

export async function saveBundle(app: Parameters<typeof request>[0], encryption: string) {
  const res = await request(app)
    .post("/bundles")
    .send({
      name: "Win triage",
      os: "windows",
      artifacts: ["Windows.System.Pslist", "Generic.System.Pstree"],
      filters: { "Windows.System.Pslist": "Name =~ 'x'" },
      collector: { encryption },
    });
  expect(res.status).toBe(201);
  return res.body.id as string;
}

export async function waitFor(app: Parameters<typeof request>[0], buildId: string, state: string) {
  return pollFor<{ state: string; [k: string]: unknown }>(
    () => `build to reach ${state}`,
    async () => {
      const b = (await request(app).get(`/cases/c1/velociraptor/collector-builds/${buildId}`)).body;
      return b.state === state ? b : undefined;
    },
  );
}
