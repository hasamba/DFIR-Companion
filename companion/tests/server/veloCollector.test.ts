import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import request from "supertest";
import { COLLECTOR_SECRETS_FILE, listCollectorBuildSecrets } from "../../src/analysis/collectorBuildStore.js";
import { collectorJobTiming } from "../../src/routes/veloCollectorJob.js";
import { pollFor } from "../helpers/poll.js";
import { binary, makeApp, makeFake, saveBundle, waitFor } from "../helpers/veloCollectorHarness.js";

// #3336: Create collector — the routes, driven end to end against a FAKE Velociraptor runner.

const saved = { ...collectorJobTiming };
beforeEach(() => {
  collectorJobTiming.pollMs = 5;
});
afterEach(() => {
  Object.assign(collectorJobTiming, saved);
});

describe("Create collector (#3336)", () => {
  it("builds → ready with size + SHA-256, records activity and custody without the password", async () => {
    const fake = makeFake();
    const { app, root, activityLogStore, custodyStore } = await makeApp(fake);
    const id = await saveBundle(app, "auto");
    const post = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64", timeScope: { preset: "7d" } });
    expect(post.status).toBe(202);
    const pw = post.body.password as string;
    expect(pw).toHaveLength(24);
    expect(post.body.filtersNotApplied).toEqual(["Windows.System.Pslist"]);
    // the launch is quiet; the definition was read before it
    const launch = fake.calls.find((c) => c.program.includes("collect_client("))!;
    expect(launch.quiet).toBe(true);

    fake.flowState.value = "FINISHED";
    const ready = await waitFor(app, post.body.buildId, "ready");
    expect(ready.size).toBe(3000);
    expect(ready.sha256).toBe(createHash("sha256").update(fake.payload).digest("hex"));
    expect(ready.fileName).toBe("Collector_velociraptor-windows-amd64.exe");
    expect(String(ready.outputFileTemplate)).toMatch(/-c[A-Za-z0-9]{8}$/);

    // the password is never returned again, and never in any record
    const listed = JSON.stringify((await request(app).get("/cases/c1/velociraptor/collector-builds")).body);
    expect(listed).not.toContain(pw);
    const activity = JSON.stringify(await activityLogStore.load("c1"));
    const custody = JSON.stringify(await custodyStore.load("c1"));
    expect(activity).toContain("collector-build");
    expect(custody).toContain(String(ready.sha256));
    expect(activity + custody).not.toContain(pw);
    // nothing of the program is left on the companion's disk
    expect(await readdir(join(root, ".export-staging")).catch(() => [])).toEqual([]);

    // the import contract
    const secrets = await listCollectorBuildSecrets("c1");
    expect(secrets).toEqual([
      {
        buildId: post.body.buildId,
        password: pw,
        artifacts: ["Windows.System.Pslist", "Generic.System.Pstree"],
        superTimelineOnly: false,
        bundleId: id,
      },
    ]);
  });

  it("download re-reads and verifies, serves the exact bytes and removes its temp copy", async () => {
    const fake = makeFake();
    const { app, root } = await makeApp(fake);
    const id = await saveBundle(app, "none");
    const post = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "arm64" });
    expect(post.status).toBe(202);
    expect(post.body.password).toBeUndefined();
    fake.flowState.value = "FINISHED";
    await waitFor(app, post.body.buildId, "ready");
    const dl = await request(app)
      .get(`/cases/c1/velociraptor/collector-builds/${post.body.buildId}/download`)
      .buffer(true)
      .parse((res, cb) => {
        const parts: Buffer[] = [];
        res.on("data", (c: Buffer) => parts.push(c));
        res.on("end", () => cb(null, Buffer.concat(parts)));
      });
    expect(dl.status).toBe(200);
    expect(Buffer.compare(dl.body as Buffer, fake.payload)).toBe(0);
    await pollFor(
      () => "temp copy removed",
      async () =>
        (await readdir(join(root, ".export-staging")).catch(() => [])).length === 0 ? true : undefined,
    );

    // a server whose file changed is refused, with no bytes sent
    fake.payload = binary(3000).fill(1, 0, 10);
    const bad = await request(app).get(
      `/cases/c1/velociraptor/collector-builds/${post.body.buildId}/download`,
    );
    expect(bad.status).toBe(409);
    expect(bad.body.error).toMatch(/no longer matches/);
  });

  it("analyst mode needs a password and never stores it", async () => {
    const fake = makeFake();
    const { app, store } = await makeApp(fake);
    const id = await saveBundle(app, "analyst");
    const none = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    expect(none.status).toBe(400);
    const ok = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64", password: "pw-typed" });
    expect(ok.status).toBe(202);
    expect(ok.body.password).toBeUndefined();
    const secretsFile = await readFile(join(store.stateDir("c1"), COLLECTOR_SECRETS_FILE), "utf8").catch(
      () => "",
    );
    expect(secretsFile).not.toContain("pw-typed");
  });

  it("a server missing a parameter fails naming it: no record, no activity", async () => {
    const fake = makeFake({ dropParam: "opt_cpu_limit" });
    const { app, activityLogStore } = await makeApp(fake);
    const id = await saveBundle(app, "auto");
    const res = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    expect(res.status).toBe(502);
    expect(res.body.error).toMatch(/"opt_cpu_limit"/);
    expect(fake.calls.some((c) => c.program.includes("collect_client("))).toBe(false);
    expect((await request(app).get("/cases/c1/velociraptor/collector-builds")).body).toEqual([]);
    expect(JSON.stringify(await activityLogStore.load("c1"))).not.toContain("collector");
  });

  it("refuses a bundle with no OS and a CPU type the OS does not have", async () => {
    const fake = makeFake();
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "none");
    const wrong = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "x86" });
    expect(wrong.status).toBe(400);
    const opts = await request(app).get(`/cases/c1/velociraptor/bundles/${id}/collector-options`);
    expect(opts.body.arches.map((a: { arch: string }) => a.arch)).toEqual(["amd64", "arm64"]);
  });

  it("cancel stops the build and cancels the server flow; another case cannot see it", async () => {
    const fake = makeFake();
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "none");
    const post = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    expect(
      (await request(app).get(`/cases/c2/velociraptor/collector-builds/${post.body.buildId}`)).status,
    ).toBe(404);
    expect(
      (await request(app).delete(`/cases/c2/velociraptor/collector-builds/${post.body.buildId}`)).status,
    ).toBe(404);
    const del = await request(app).delete(`/cases/c1/velociraptor/collector-builds/${post.body.buildId}`);
    expect(del.status).toBe(200);
    expect(del.body.state).toBe("cancelled");
    expect(
      fake.calls.some((c) => c.program.includes("cancel_flow(client_id='server', flow_id='F.BUILD1')")),
    ).toBe(true);
    fake.flowState.value = "FINISHED"; // a late finish never revives a cancelled build
    await new Promise((r) => setTimeout(r, 50));
    expect(
      (await request(app).get(`/cases/c1/velociraptor/collector-builds/${post.body.buildId}`)).body.state,
    ).toBe("cancelled");
  });

  it("a closed case refuses a build (423) and a download (423)", async () => {
    const fake = makeFake();
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "none");
    const post = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    fake.flowState.value = "FINISHED";
    await waitFor(app, post.body.buildId, "ready");
    expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    const build = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    expect(build.status).toBe(423);
    const dl = await request(app).get(
      `/cases/c1/velociraptor/collector-builds/${post.body.buildId}/download`,
    );
    expect(dl.status).toBe(423);
  });

  it("cancel on a closed case stops the server build and records nothing but the build's state (#3357)", async () => {
    const fake = makeFake();
    const { app, activityLogStore, custodyStore } = await makeApp(fake);
    const id = await saveBundle(app, "none");
    const post = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    const del = await request(app).delete(`/cases/c1/velociraptor/collector-builds/${post.body.buildId}`);
    expect(del.status).toBe(200);
    expect(del.body.state).toBe("cancelled");
    expect(
      fake.calls.some((c) => c.program.includes("cancel_flow(client_id='server', flow_id='F.BUILD1')")),
    ).toBe(true);
    expect(JSON.stringify(await activityLogStore.load("c1"))).not.toContain("collector-build");
    expect(await custodyStore.load("c1")).toEqual([]);
    expect(
      (await request(app).get(`/cases/c1/velociraptor/collector-builds/${post.body.buildId}`)).body.state,
    ).toBe("cancelled");
  });

  it("a case closed while building fails the build and records nothing", async () => {
    const fake = makeFake();
    const { app, activityLogStore, custodyStore } = await makeApp(fake);
    const id = await saveBundle(app, "none");
    const post = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    fake.flowState.value = "FINISHED";
    const failed = await waitFor(app, post.body.buildId, "failed");
    expect(failed.error).toMatch(/Case closed/);
    expect(JSON.stringify(await activityLogStore.load("c1"))).not.toContain("collector-build");
    expect(await custodyStore.load("c1")).toEqual([]);
  });

  it("no flow id from the launch fails loudly (COLLECT_SERVER) and leaves no record", async () => {
    const fake = makeFake({ noFlow: true });
    const { app } = await makeApp(fake);
    const id = await saveBundle(app, "auto");
    const res = await request(app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    expect(res.status).toBe(502);
    expect(res.body.error).toMatch(/COLLECT_SERVER/);
    expect((await request(app).get("/cases/c1/velociraptor/collector-builds")).body).toEqual([]);
  });
});
