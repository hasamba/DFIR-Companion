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
  throwOn?: (program: string) => string | Error | undefined;
  /** The OS choices the server's CreateCollector lists (default: all six, lab-verified). */
  osChoices?: string[];
  /** The server has no Server.Utils.CreateCollector artifact. */
  noDefinition?: boolean;
  /** #3377: a one-file (non-Generic) build ends ERROR "config file is too large to embed". */
  tooLarge?: boolean | "always"; // "always": the Generic rebuild fails the same way
  /** #3377: the stock program the server's tool inventory holds (absent = none). */
  program?: { payload: Buffer; fileName: string; sha256?: string };
  /** The CreateCollector OS each launched flow was built for, by flow id. */
  launchedOs: Record<string, string>;
}

export const PROGRAM_STORE = "c".repeat(64);
export const PACKAGE_NAME = "Collector_velociraptor-collector";
const flowOf = (p: string) => /flow_id='(F\.[A-Za-z0-9]+)'/.exec(p)?.[1] ?? "";
const repackedName = (fake: Fake, flow: string) =>
  fake.launchedOs[flow] === "Generic" ? PACKAGE_NAME : "Collector_velociraptor-windows-amd64.exe";
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

function launchedEnv(p: string): Record<string, string> {
  const b64 = /base64decode\(string='([^']+)'\)/.exec(p)?.[1] ?? "";
  return JSON.parse(Buffer.from(b64, "base64").toString("utf8")) as Record<string, string>;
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
    launchedOs: {},
    ...opts,
    runner: async () => ({ rows: [], raw: "" }),
  };
  fake.runner = async (statements, o) => {
    const p = statements[0];
    fake.calls.push({ program: p, quiet: o.quiet });
    const failure = fake.throwOn?.(p);
    if (failure) throw typeof failure === "string" ? new Error(failure) : failure;
    if (p.includes("names='Server.Utils.CreateCollector'") && fake.noDefinition) return { rows: [], raw: "" };
    if (p.includes("names='Server.Utils.CreateCollector'"))
      return {
        rows: [
          {
            name: "Server.Utils.CreateCollector",
            parameters: REQUIRED_COLLECTOR_PARAMS.filter((n) => n !== fake.dropParam).map((name) => ({
              name,
              ...(name === "OS"
                ? {
                    choices: fake.osChoices ?? [
                      "Windows",
                      "WindowsArm64",
                      "Linux",
                      "MacOS",
                      "MacOSArm",
                      "Generic",
                    ],
                  }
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
    if (p.includes("collect_client(")) {
      if (fake.noFlow) return { rows: [{ Flow: null }], raw: "" };
      const flow = `F.BUILD${Object.keys(fake.launchedOs).length + 1}`;
      fake.launchedOs[flow] = launchedEnv(p).OS;
      return { rows: [{ Flow: { flow_id: flow } }], raw: "" };
    }
    if (p.includes("FROM flows(")) {
      const embedded = fake.launchedOs[flowOf(p)] !== "Generic";
      if (fake.tooLarge && (embedded || fake.tooLarge === "always") && fake.flowState.value !== "RUNNING")
        return {
          rows: [{ state: "ERROR", status: "client_repack: config file is too large to embed." }],
          raw: "",
        };
      return { rows: [{ state: fake.flowState.value, status: "" }], raw: "" };
    }
    if (p.includes("inventory_get(")) {
      const pr = fake.program;
      return {
        rows: [
          pr
            ? {
                FileName: pr.fileName,
                StorePath: PROGRAM_STORE,
                Hash: pr.sha256 ?? sha(pr.payload),
                Version: "0.77.3",
                Size: pr.payload.length,
              }
            : { FileName: null, StorePath: null, Hash: null, Version: null, Size: null },
        ],
        raw: "",
      };
    }
    if (p.includes("cancel_flow(")) return { rows: [{ Cancelled: true }], raw: "" };
    if (p.includes("FROM source("))
      return {
        rows: [
          {
            Repacked: {
              Path: `/${repackedName(fake, flowOf(p))}`,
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
      const flow = /^\/clients\/server\/collections\/(F\.[A-Za-z0-9]+)\/uploads\/scope\/(.+)$/.exec(path);
      const body =
        path === `/public/${PROGRAM_STORE}`
          ? fake.program?.payload
          : flow && flow[2] === repackedName(fake, flow[1])
            ? fake.payload
            : undefined;
      if (!body) return { rows: [], raw: "" };
      const m = /offset=(\d+), length=(\d+)/.exec(p)!;
      const off = Number(m[1]);
      return {
        rows: [{ Chunk: body.subarray(off, off + Number(m[2])).toString("base64") }],
        raw: "",
      };
    }
    return { rows: [], raw: "" };
  };
  return fake;
}

export async function makeApp(
  fake: Fake,
  opts: {
    activityLogStore?: (store: CaseStore) => ActivityLogStore;
    custodyStore?: (store: CaseStore) => CustodyStore;
    serverClients?: ServerClients;
  } = {},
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
  const custodyStore = opts.custodyStore?.(store) ?? new CustodyStore(store);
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

export async function saveBundle(app: Parameters<typeof request>[0], encryption: string, os = "windows") {
  const res = await request(app)
    .post("/bundles")
    .send({
      name: "Win triage",
      os,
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
