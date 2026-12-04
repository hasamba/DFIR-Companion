/**
 * #3336 review finding G: a build is bound to the Velociraptor server it was launched on. A server
 * set edited in place (same set id, a different server behind it) must not have its flow ids read,
 * cancelled or downloaded from the wrong server. The build records a non-secret identity of the
 * launch server — a hash of the API connection string, the server CA's fingerprint and the org, never
 * the key — and every later step checks it.
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import type { ServerClients } from "../../src/integrations/serverSets/types.js";
import { VelociraptorClient } from "../../src/integrations/velociraptor/velociraptorApi.js";
import { collectorJobTiming } from "../../src/routes/veloCollectorJob.js";
import { stubServerClients } from "../helpers/serverClientsStub.js";
import {
  makeApp,
  makeFake,
  saveBundle,
  veloCfg,
  waitFor,
  type Fake,
} from "../helpers/veloCollectorHarness.js";

const SERVER_CHANGED = "The Velociraptor server for this build changed";

const saved = { ...collectorJobTiming };
beforeEach(() => {
  collectorJobTiming.pollMs = 5;
});
afterEach(() => {
  Object.assign(collectorJobTiming, saved);
});

/** An api_client config with only the non-secret fields the identity reads (synthetic values). */
async function apiConfig(dir: string, name: string, connection: string, ca: string): Promise<string> {
  const path = join(dir, name);
  await writeFile(
    path,
    `ca_certificate: |\n  -----BEGIN CERTIFICATE-----\n  ${ca}\n  -----END CERTIFICATE-----\napi_connection_string: ${connection}\nname: synthetic\n`,
  );
  return path;
}

/** One server set ("set-1") whose Velociraptor client the test can swap, as an in-place edit does. */
function editableSet(): { clients: ServerClients; use(c: VelociraptorClient): void } {
  let current: ServerClients | undefined;
  const clients: ServerClients = {
    forCase: () => current!.forCase(""),
    forDefault: () => current!.forDefault(),
    forSet: () => current!.forSet(""),
    forInput: (s) => current!.forInput(s),
    invalidate: () => undefined,
  };
  return { clients, use: (c) => (current = stubServerClients({ velociraptor: c })) };
}

async function setup(fake: Fake) {
  const dir = await mkdtemp(join(tmpdir(), "dfir-velo-identity-"));
  const a = await apiConfig(dir, "a.yaml", "velo-a.example.com:8001", "QUFBQUFB");
  const aMoved = await apiConfig(dir, "a-moved.yaml", "velo-a.example.com:8001", "QUFBQUFB");
  const b = await apiConfig(dir, "b.yaml", "velo-b.example.com:8001", "QkJCQkJC");
  const client = (path: string) => new VelociraptorClient({ ...veloCfg, apiConfigPath: path }, fake.runner);
  const set = editableSet();
  set.use(client(a));
  const h = await makeApp(fake, { serverClients: set.clients });
  const id = await saveBundle(h.app, "auto");
  const post = await request(h.app)
    .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
    .send({ arch: "amd64" });
  expect(post.status).toBe(202);
  return {
    ...h,
    set,
    buildId: post.body.buildId as string,
    a: client(a),
    aMoved: client(aMoved),
    b: client(b),
  };
}

describe("a build is bound to the server it was launched on (finding G)", () => {
  it("a set edited to another server while building fails the build, recording nothing", async () => {
    const fake = makeFake();
    const h = await setup(fake);
    h.set.use(h.b);
    fake.flowState.value = "FINISHED";
    const failed = await waitFor(h.app, h.buildId, "failed");
    expect(failed.error).toBe(SERVER_CHANGED);
    expect(fake.calls.some((c) => c.program.includes("FROM source("))).toBe(false);
    expect((await h.custodyStore.load("c1")).length).toBe(0);
  });

  it("the same server under a moved config file is still the same server", async () => {
    const fake = makeFake();
    const h = await setup(fake);
    h.set.use(h.aMoved);
    fake.flowState.value = "FINISHED";
    await waitFor(h.app, h.buildId, "ready");
  });

  it("a config that cannot be read for a moment (sync client, antivirus) does not fail the build", async () => {
    const fake = makeFake();
    const h = await setup(fake);
    h.set.use(
      new VelociraptorClient(
        { ...veloCfg, apiConfigPath: join(tmpdir(), "locked-missing.yaml") },
        fake.runner,
      ),
    );
    await new Promise((r) => setTimeout(r, 40)); // several polls against the unreadable config
    h.set.use(h.a);
    fake.flowState.value = "FINISHED";
    await waitFor(h.app, h.buildId, "ready");
  });

  it("a cancel against another server is refused and never sent there", async () => {
    const fake = makeFake();
    const h = await setup(fake);
    h.set.use(h.b);
    const del = await request(h.app).delete(`/cases/c1/velociraptor/collector-builds/${h.buildId}`);
    expect(del.status).toBe(409);
    expect(del.body.error).toBe(SERVER_CHANGED);
    expect(fake.calls.some((c) => c.program.includes("cancel_flow("))).toBe(false);
    const after = (await request(h.app).get(`/cases/c1/velociraptor/collector-builds/${h.buildId}`)).body;
    expect(after.state).toBe("failed");
  });

  it("a ready build's download from another server is refused; the build (and its password) stay", async () => {
    const fake = makeFake();
    const h = await setup(fake);
    fake.flowState.value = "FINISHED";
    await waitFor(h.app, h.buildId, "ready");
    h.set.use(h.b);
    const reads = fake.calls.length;
    const dl = await request(h.app).get(`/cases/c1/velociraptor/collector-builds/${h.buildId}/download`);
    expect(dl.status).toBe(409);
    expect(dl.body.error).toBe(SERVER_CHANGED);
    expect(fake.calls.slice(reads).some((c) => c.program.includes("read_file("))).toBe(false);
    const after = (await request(h.app).get(`/cases/c1/velociraptor/collector-builds/${h.buildId}`)).body;
    expect(after.state).toBe("ready");
    h.set.use(h.a);
    expect(
      (await request(h.app).get(`/cases/c1/velociraptor/collector-builds/${h.buildId}/download`)).status,
    ).toBe(200);
  });
});
