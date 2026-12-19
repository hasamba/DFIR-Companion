// #3334 §4: the cleanup routes — preview, cleanup, the stale-preview re-check, input refusals and access.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { AuthStore } from "../../src/auth/authStore.js";
import { TeamAuth } from "../../src/auth/teamAuth.js";
import { resolveRequestPolicy } from "../../src/auth/policy.js";
import { ServerSetStore } from "../../src/integrations/serverSets/serverSetStore.js";
import { deriveServerSetKey } from "../../src/integrations/serverSets/secretBox.js";
import { createServerClients } from "../../src/composition/serverSetClients.js";
import { VelociraptorClient } from "../../src/integrations/velociraptor/velociraptorApi.js";
import {
  createTempArtifactRegistries,
  type TempArtifactRegistries,
} from "../../src/integrations/velociraptor/tempArtifactRegistry.js";
import type { IrisClient } from "../../src/integrations/iris/irisClient.js";
import type { TimesketchClient } from "../../src/integrations/timesketch/timesketchClient.js";
import { FakeVeloTempServer } from "../helpers/fakeVeloTempServer.js";

const DAY = 86_400_000;
const BOOTSTRAP_TOKEN = "test-bootstrap-token-with-enough-entropy";

let dir: string;
let sets: ServerSetStore;
let cases: CaseStore;
let server: FakeVeloTempServer;
let regs: TempArtifactRegistries;
const authStores: AuthStore[] = [];

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "ss-temp-route-"));
  sets = new ServerSetStore(join(dir, "server-sets"), deriveServerSetKey(Buffer.alloc(32, 7)));
  cases = new CaseStore(join(dir, "cases"));
  server = new FakeVeloTempServer();
  regs = createTempArtifactRegistries(join(dir, "velociraptor"), { log: () => undefined });
});
afterEach(() => {
  vi.useRealTimers();
  for (const s of authStores.splice(0)) s.close();
  rmSync(dir, { recursive: true, force: true });
});

function veloSet(name = "Lab") {
  const apiConfigPath = join(dir, `${name}.yaml`);
  writeFileSync(apiConfigPath, "api_connection_string: velo.example.test:8001\nca_certificate: FAKECA\n");
  return sets.create({ name, velociraptor: { apiConfigPath } });
}

function clients() {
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

function app(extra: Record<string, unknown> = {}) {
  return createApp(cases, {
    serverClients: clients(),
    serverSetStore: sets,
    veloTempArtifacts: regs,
    ...extra,
  });
}

async function launchFinished(setId: string): Promise<string> {
  const r = clients().forSet(setId);
  if (!r.ok || !r.servers.velociraptor) throw new Error("no client");
  const l = await r.servers.velociraptor.collectOnClient("C.1", "SELECT * FROM info()", "svc check");
  server.flows.get(l.flowId)!.state = "FINISHED";
  return l.artifact;
}

const later = () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(Date.now() + 30 * DAY);
};

describe("velo-temp-artifacts routes", () => {
  it("preview lists the set's artifacts; cleanup deletes the eligible one", async () => {
    const set = veloSet();
    const name = await launchFinished(set.id);
    later();
    const a = app();
    const preview = await request(a).get(`/server-sets/${set.id}/velo-temp-artifacts`);
    expect(preview.status).toBe(200);
    expect(preview.body.items).toEqual([
      expect.objectContaining({
        name,
        label: "Custom.Collect.Companion.svc_check",
        launches: 1,
        eligible: true,
      }),
    ]);
    const out = await request(a)
      .post(`/server-sets/${set.id}/velo-temp-artifacts/cleanup`)
      .send({ names: [name] });
    expect(out.status).toBe(200);
    expect(out.body).toEqual({ deleted: [name], kept: [], failed: [] });
    expect(server.definitions.has(name)).toBe(false);
  });

  it("cleanup re-checks: a relaunch after the preview keeps the name (AC 6)", async () => {
    const set = veloSet();
    const name = await launchFinished(set.id);
    later();
    const a = app();
    expect((await request(a).get(`/server-sets/${set.id}/velo-temp-artifacts`)).body.items[0].eligible).toBe(
      true,
    );
    const r = clients().forSet(set.id);
    if (!r.ok || !r.servers.velociraptor) throw new Error("no client");
    await r.servers.velociraptor.collectOnClient("C.1", "SELECT * FROM info()", "svc check"); // RUNNING again
    const out = await request(a)
      .post(`/server-sets/${set.id}/velo-temp-artifacts/cleanup`)
      .send({ names: [name] });
    expect(out.body.deleted).toEqual([]);
    expect(out.body.kept[0]).toMatchObject({ name });
    expect(server.definitions.has(name)).toBe(true);
  });

  it("refuses a bad body with 400 and deletes nothing (AC 7)", async () => {
    const set = veloSet();
    const name = await launchFinished(set.id);
    later();
    const a = app();
    for (const body of [
      {},
      { names: [] },
      { names: ["Windows.System.Pslist"] },
      { names: [name, "Custom.Hunt.Companion.x"] },
      { names: [`${name}/Pivot0`] },
      { names: Array.from({ length: 501 }, () => name) },
    ]) {
      const res = await request(a).post(`/server-sets/${set.id}/velo-temp-artifacts/cleanup`).send(body);
      expect(res.status, JSON.stringify(body).slice(0, 80)).toBe(400);
    }
    expect(server.programs.some((p) => p.includes("artifact_delete"))).toBe(false);
  });

  it("501 without Velociraptor in the set, 404 for an unknown set, 501 without the registry", async () => {
    const noVelo = sets.create({ name: "IrisOnly", iris: { url: "https://iris.example.com", apiKey: "k" } });
    const a = app();
    expect((await request(a).get(`/server-sets/${noVelo.id}/velo-temp-artifacts`)).status).toBe(501);
    const unknown = await request(a).get(`/server-sets/nope/velo-temp-artifacts`);
    expect(unknown.status).toBe(404);
    expect(unknown.body).toEqual({ error: "Server set not found." });
    const set = veloSet();
    const bare = createApp(cases, { serverClients: clients(), serverSetStore: sets });
    expect((await request(bare).get(`/server-sets/${set.id}/velo-temp-artifacts`)).status).toBe(501);
  });

  it("answers 404 for an unknown set on the cleanup too, and deletes nothing (#3874)", async () => {
    const set = veloSet();
    const name = await launchFinished(set.id);
    later();
    const res = await request(app())
      .post(`/server-sets/nope/velo-temp-artifacts/cleanup`)
      .send({ names: [name] });
    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: "Server set not found." });
    expect(server.programs.some((p) => p.includes("artifact_delete"))).toBe(false);
  });

  it("is global-admin only: policy, and a team-mode member gets 403 (AC 7)", async () => {
    expect(resolveRequestPolicy("GET", "/server-sets/s1/velo-temp-artifacts")).toEqual({
      kind: "global",
      permission: "admin",
    });
    expect(resolveRequestPolicy("POST", "/server-sets/s1/velo-temp-artifacts/cleanup")).toEqual({
      kind: "global",
      permission: "admin",
    });
    const set = veloSet();
    const store = new AuthStore(join(dir, "auth.sqlite"));
    authStores.push(store);
    const a = app({
      teamAuth: new TeamAuth({
        store,
        bootstrapToken: BOOTSTRAP_TOKEN,
        cookieSecure: false,
        sessionTtlMs: 3_600_000,
      }),
    });
    const admin = request.agent(a);
    await admin.post("/auth/bootstrap").send({
      bootstrapToken: BOOTSTRAP_TOKEN,
      username: "admin",
      password: "correct horse battery staple",
      displayName: "Admin",
    });
    const csrf = (await admin.get("/auth/me")).body.csrfToken as string;
    await admin.post("/auth/users").set("X-DFIR-CSRF", csrf).send({
      username: "member",
      password: "a different sufficiently long password",
      displayName: "Member",
    });
    const member = request.agent(a);
    await member
      .post("/auth/local/login")
      .send({ username: "member", password: "a different sufficiently long password" });
    const mcsrf = (await member.get("/auth/me")).body.csrfToken as string;
    expect((await member.get(`/server-sets/${set.id}/velo-temp-artifacts`)).status).toBe(403);
    const post = await member
      .post(`/server-sets/${set.id}/velo-temp-artifacts/cleanup`)
      .set("X-DFIR-CSRF", mcsrf)
      .send({ names: [`Custom.Hunt.Companion.x.D${"a".repeat(32)}`] });
    expect(post.status).toBe(403);
    // the admin's run is audited in the team audit table, with the actor
    const run = await admin
      .post(`/server-sets/${set.id}/velo-temp-artifacts/cleanup`)
      .set("X-DFIR-CSRF", csrf)
      .send({ names: [`Custom.Hunt.Companion.x.D${"a".repeat(32)}`] });
    expect(run.status).toBe(200);
    const rows = store.listAudit();
    expect(JSON.stringify(rows)).toContain("temp-artifact-cleanup");
  });
});
