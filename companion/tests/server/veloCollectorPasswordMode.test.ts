import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import request from "supertest";
import { COLLECTOR_SECRETS_FILE, listCollectorBuildSecrets } from "../../src/analysis/collectorBuildStore.js";
import { collectorJobTiming } from "../../src/routes/veloCollectorJob.js";
import { makeApp, makeFake, saveBundle, waitFor, type Fake } from "../helpers/veloCollectorHarness.js";

// #3378: the Create collector form picks the password per build — random, the analyst's own, or none —
// overriding the bundle's setting for that build only.

const saved = { ...collectorJobTiming };
beforeEach(() => {
  collectorJobTiming.pollMs = 5;
});
afterEach(() => {
  Object.assign(collectorJobTiming, saved);
});

/** The CreateCollector parameters the launch sent (the program carries them as one base64 JSON). */
function launchedEnv(fake: Fake): Record<string, string> {
  const launch = fake.calls.find((c) => c.program.includes("collect_client("))!;
  const b64 = /base64decode\(string='([^']+)'\)/.exec(launch.program)![1];
  return JSON.parse(Buffer.from(b64, "base64").toString("utf8")) as Record<string, string>;
}

const secretsOf = async (h: Awaited<ReturnType<typeof makeApp>>) =>
  readFile(join(h.store.stateDir("c1"), COLLECTOR_SECRETS_FILE), "utf8").catch(() => "");

describe("per-build password choice (#3378)", () => {
  it('"none" on an auto-password bundle builds unencrypted and stores no password', async () => {
    const fake = makeFake();
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "auto");
    const post = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64", encryption: "none" });
    expect(post.status).toBe(202);
    expect(post.body.password).toBeUndefined();
    const env = launchedEnv(fake);
    expect(env.encryption_scheme).toBe("None");
    expect(JSON.parse(env.encryption_args).password).toBe("");
    fake.flowState.value = "FINISHED";
    const ready = await waitFor(h.app, post.body.buildId, "ready");
    expect(ready.encryption).toBe("none");
    expect(await secretsOf(h)).not.toContain(post.body.buildId);
    expect((await listCollectorBuildSecrets("c1"))[0].password).toBeUndefined();
  });

  it('"analyst" on a no-password bundle needs the typed password, sends it, and never stores it', async () => {
    const fake = makeFake();
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "none");
    const missing = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64", encryption: "analyst" });
    expect(missing.status).toBe(400);
    const post = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64", encryption: "analyst", password: "pw-x" });
    expect(post.status).toBe(202);
    expect(post.body.password).toBeUndefined();
    const env = launchedEnv(fake);
    expect(env.encryption_scheme).toBe("Password");
    expect(JSON.parse(env.encryption_args).password).toBe("pw-x");
    expect(await secretsOf(h)).not.toContain("pw-x");
    const listed = (await request(h.app).get("/cases/c1/velociraptor/collector-builds")).body;
    expect(listed[0].encryption).toBe("analyst");
  });

  it('"auto" on an analyst bundle returns a random password once and keeps it for import', async () => {
    const fake = makeFake();
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "analyst");
    const post = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64", encryption: "auto" });
    expect(post.status).toBe(202);
    expect(post.body.password).toHaveLength(24);
    fake.flowState.value = "FINISHED";
    await waitFor(h.app, post.body.buildId, "ready");
    expect((await listCollectorBuildSecrets("c1"))[0].password).toBe(post.body.password);
  });

  it("the bundle's own setting stays the default, and an unknown mode is refused", async () => {
    const fake = makeFake();
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "auto");
    const bad = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64", encryption: "plaintext" });
    expect(bad.status).toBe(400);
    expect(bad.body.error).toMatch(/password choice/);
    const dflt = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    expect(dflt.status).toBe(202);
    expect(dflt.body.password).toHaveLength(24);
    const bundle = (await request(h.app).get(`/bundles`)).body as Array<{
      id: string;
      collector?: { encryption?: string };
    }>;
    expect(bundle.find((b) => b.id === id)?.collector?.encryption).toBe("auto");
  });
});
