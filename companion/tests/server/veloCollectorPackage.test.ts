import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { createHash } from "node:crypto";
import request from "supertest";
import { collectorJobTiming } from "../../src/routes/veloCollectorJob.js";
import { listCollectorBuildSecrets } from "../../src/analysis/collectorBuildStore.js";
import {
  binary,
  makeApp,
  makeFake,
  PACKAGE_NAME,
  PROGRAM_STORE,
  saveBundle,
  waitFor,
  type Fake,
} from "../helpers/veloCollectorHarness.js";

// #3377: a bundle too large for a one-file collector is rebuilt ONCE as Velociraptor's Generic
// collector — a package plus the server's stock Velociraptor program, both verified and recorded.

const saved = { ...collectorJobTiming };
beforeEach(() => {
  collectorJobTiming.pollMs = 5;
});
afterEach(() => {
  Object.assign(collectorJobTiming, saved);
});

const PROGRAM = "velociraptor-v0.77.3-windows-amd64.exe";
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

function envs(fake: Fake): Array<Record<string, string>> {
  return fake.calls
    .filter((c) => c.program.includes("collect_client("))
    .map((c) => {
      const b64 = /base64decode\(string='([^']+)'\)/.exec(c.program)![1];
      return JSON.parse(Buffer.from(b64, "base64").toString("utf8")) as Record<string, string>;
    });
}

const bytes = (r: request.Request) =>
  r.buffer(true).parse((res, cb) => {
    const parts: Buffer[] = [];
    res.on("data", (c: Buffer) => parts.push(c));
    res.on("end", () => cb(null, Buffer.concat(parts)));
  });

function packageFake(): Fake {
  const fake = makeFake();
  fake.tooLarge = true;
  fake.program = { payload: binary(5000).reverse(), fileName: PROGRAM };
  return fake;
}

describe("too large to embed → one Generic rebuild (#3377)", () => {
  it("rebuilds once as Generic with the same settings, and is ready with both files", async () => {
    const fake = packageFake();
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "auto");
    const post = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64", timeScope: { preset: "7d" } });
    expect(post.status).toBe(202);
    fake.flowState.value = "FINISHED";
    const ready = await waitFor(h.app, post.body.buildId, "ready");

    const [first, second, ...more] = envs(fake);
    expect(more).toEqual([]);
    expect(first.OS).toBe("Windows");
    expect(second).toEqual({ ...first, OS: "Generic" }); // artifacts, parameters, password, file name
    expect(second.opt_filename_template).toMatch(/-c[A-Za-z0-9]{8}$/);

    expect(ready.kind).toBe("package");
    expect(String(ready.fallbackReason)).toMatch(/too large to embed/);
    expect(ready.fileName).toBe(PACKAGE_NAME);
    expect(ready.program).toEqual({
      fileName: PROGRAM,
      size: 5000,
      sha256: sha(fake.program!.payload),
      version: "0.77.3",
    });
    expect(ready.run).toEqual({
      command: `.\\${PROGRAM} -- --embedded_config ${PACKAGE_NAME}`,
      note: expect.stringMatching(/administrator/),
    });
    // the import contract is unchanged: the same build id and password
    const secrets = await listCollectorBuildSecrets("c1");
    expect(secrets[0]).toMatchObject({ buildId: post.body.buildId, password: post.body.password });
  });

  it("serves both downloads, each verified before any byte is sent", async () => {
    const fake = packageFake();
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "none");
    const post = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    fake.flowState.value = "FINISHED";
    await waitFor(h.app, post.body.buildId, "ready");
    const base = `/cases/c1/velociraptor/collector-builds/${post.body.buildId}`;
    const pkg = await bytes(request(h.app).get(`${base}/download`));
    expect(pkg.status).toBe(200);
    expect(pkg.headers["content-disposition"]).toContain(PACKAGE_NAME);
    expect(Buffer.compare(pkg.body as Buffer, fake.payload)).toBe(0);
    const prog = await bytes(request(h.app).get(`${base}/program`));
    expect(prog.status).toBe(200);
    expect(prog.headers["content-disposition"]).toContain(PROGRAM);
    expect(Buffer.compare(prog.body as Buffer, fake.program!.payload)).toBe(0);

    fake.program!.payload = binary(5000); // the server's program changed since the build
    const bad = await request(h.app).get(`${base}/program`);
    expect(bad.status).toBe(409);
    expect(bad.body.error).toMatch(/no longer matches/);
  });

  it("an embedded build has no program download", async () => {
    const fake = makeFake();
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "none");
    const post = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    fake.flowState.value = "FINISHED";
    const ready = await waitFor(h.app, post.body.buildId, "ready");
    expect(ready.kind ?? "embedded").toBe("embedded");
    expect(ready.run).toBeUndefined();
    const prog = await request(h.app).get(
      `/cases/c1/velociraptor/collector-builds/${post.body.buildId}/program`,
    );
    expect(prog.status).toBe(409);
  });

  it("the fallback triggers once: a Generic rebuild that fails the same way fails the build", async () => {
    const fake = packageFake();
    fake.tooLarge = "always";
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "none");
    const post = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    fake.flowState.value = "FINISHED";
    const failed = await waitFor(h.app, post.body.buildId, "failed");
    expect(String(failed.error)).toMatch(/too large to embed/);
    expect(envs(fake).map((e) => e.OS)).toEqual(["Windows", "Generic"]);
  });

  it("a server with no stock program for the OS fails the package build and records nothing", async () => {
    const fake = packageFake();
    delete fake.program;
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "none");
    const post = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    fake.flowState.value = "FINISHED";
    const failed = await waitFor(h.app, post.body.buildId, "failed");
    expect(String(failed.error)).toMatch(/no VelociraptorWindows program/);
    expect(await h.custodyStore.load("c1")).toEqual([]);
  });
});

describe("macOS always builds a Generic package (#3377)", () => {
  it("launches Generic first, and tells the analyst which macOS program to run it with", async () => {
    const fake = makeFake();
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "none", "macos");
    const post = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "arm64" });
    expect(post.status).toBe(202);
    fake.flowState.value = "FINISHED";
    const ready = await waitFor(h.app, post.body.buildId, "ready");
    expect(envs(fake).map((e) => e.OS)).toEqual(["Generic"]);
    expect(ready.kind).toBe("package");
    expect(ready.program).toBeUndefined();
    expect(ready.run).toEqual({
      command: `chmod +x velociraptor-darwin-arm64 && sudo ./velociraptor-darwin-arm64 -- --embedded_config ${PACKAGE_NAME}`,
      note: expect.stringMatching(/no macOS Velociraptor program.*releases/),
    });
    const custody = await h.custodyStore.load("c1");
    expect(custody).toHaveLength(1);
  });
});

describe("a package build is ready only with BOTH files verified and recorded (#3377)", () => {
  it("hashes and records the package and the program: two custody records, one activity entry", async () => {
    const fake = packageFake();
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "none");
    const post = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    fake.flowState.value = "FINISHED";
    await waitFor(h.app, post.body.buildId, "ready");
    const readPaths = fake.calls
      .filter((c) => c.program.includes("read_file("))
      .map((c) =>
        Buffer.from(/filename=base64decode\(string='([^']+)'\)/.exec(c.program)![1], "base64").toString(),
      );
    expect(readPaths).toContain(`/public/${PROGRAM_STORE}`); // the program was streamed at finalization
    const custody = (await h.custodyStore.load("c1")).filter((r) => r.trigger === "collector-build");
    expect(custody.map((r) => r.sha256).sort()).toEqual(
      [sha(fake.payload), sha(fake.program!.payload)].sort(),
    );
    expect(custody.find((r) => r.sha256 === sha(fake.program!.payload))?.artifactPath).toContain(PROGRAM);
    const activity = (await h.activityLogStore.load("c1")).filter((e) => e.action === "collector-build");
    expect(activity).toHaveLength(1);
    expect(activity[0].detail).toMatch(/Generic collector package \(rebuilt after .*too large to embed/);
    expect(activity[0].detail).toContain(PROGRAM);
  });

  it("a program that does not match the server's own hash fails the build and records nothing", async () => {
    const fake = packageFake();
    fake.program!.sha256 = sha(Buffer.from("something else"));
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "none");
    const post = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    fake.flowState.value = "FINISHED";
    const failed = await waitFor(h.app, post.body.buildId, "failed");
    expect(String(failed.error)).toMatch(/Velociraptor program on the server does not match/);
    expect(await h.custodyStore.load("c1")).toEqual([]);
    expect(JSON.stringify(await h.activityLogStore.load("c1"))).not.toContain("collector-build");
  });
});
