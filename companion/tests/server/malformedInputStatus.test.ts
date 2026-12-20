/**
 * #3794: a malformed or over-long id, filename or path sent by hand answered 500 with the raw errno
 * text (ENAMETOOLONG, ENOENT, EISDIR) — as if the server had failed. Each of these routes already has a
 * 4xx contract for bad input; these tests pin the status codes.
 */
import { describe, expect, it } from "vitest";
import { mkdir, mkdtemp, truncate, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { KevStore } from "../../src/analysis/kevStore.js";

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-malformed-3794-"));
  const store = new CaseStore(join(root, "cases"));
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const app = createApp(store, {
    pipeline,
    stateStore,
    jobManager: new JobManager(),
    kevStore: new KevStore(join(root, "kev", "catalog.json")),
  });
  return { app, store, root };
}

describe("GET /cases/:id/evidence/:file — over-long filename (#3794)", () => {
  it("answers 400 invalid evidence filename, not a 500 ENAMETOOLONG", async () => {
    const { app } = await makeApp();
    const res = await request(app).get(`/cases/c1/evidence/${"a".repeat(300)}.png`);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid evidence filename");
  });
});

describe("POST /kev/import-file — a path that cannot be read as a feed (#3794)", () => {
  const importFile = (app: Parameters<typeof request>[0], path: string) =>
    request(app).post("/kev/import-file").send({ path });

  it("answers 400 for a missing file, a directory, a NUL-byte path and an over-long name", async () => {
    const { app, root } = await makeApp();
    for (const path of [
      join(root, "no-such-feed.json"),
      root,
      `${join(root, "feed")}\u0000.json`,
      join(root, `${"a".repeat(300)}.json`),
    ]) {
      const res = await importFile(app, path);
      expect(res.status, path.slice(0, 80)).toBe(400);
    }
  });

  it("answers 400 for a file that is not JSON, and still 400 for JSON that is not a KEV feed", async () => {
    const { app, root } = await makeApp();
    await writeFile(join(root, "notjson.json"), "this is not json");
    await writeFile(join(root, "notkev.json"), JSON.stringify({ hello: "world" }));
    expect((await importFile(app, join(root, "notjson.json"))).status).toBe(400);
    expect((await importFile(app, join(root, "notkev.json"))).status).toBe(400);
  });

  it("refuses a device with a 400 before reading it (#3955)", async () => {
    if (process.platform === "win32") return;
    const { app } = await makeApp();
    const res = await importFile(app, "/dev/null");
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/not a regular file/);
  });

  it("refuses a file larger than a KEV feed can be with a 400 (#3955)", async () => {
    const { app, root } = await makeApp();
    const big = join(root, "huge.json");
    await writeFile(big, "");
    await truncate(big, 10 * 1024 * 1024 + 1);
    const res = await importFile(app, big);
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/byte limit/);
  });
});

describe("POST /cases/:id/drop/encrypted/unlock — a rel that names nothing (#3794)", () => {
  const unlock = (app: Parameters<typeof request>[0], rel: string) =>
    request(app).post("/cases/c1/drop/encrypted/unlock").send({ rel, password: "pw" });

  it("answers 404 for a parked collection that does not exist, and releases the scan lock", async () => {
    const { app, store } = await makeApp();
    await mkdir(join(store.caseDir("c1"), "drop", "_encrypted"), { recursive: true });
    const first = await unlock(app, "_encrypted/sub/none.zip");
    expect(first.status).toBe(404);
    const second = await unlock(app, "_encrypted/none.zip");
    expect(second.status).toBe(404);
  });

  it("answers 400 for an over-long name", async () => {
    const { app, store } = await makeApp();
    await mkdir(join(store.caseDir("c1"), "drop", "_encrypted"), { recursive: true });
    const res = await unlock(app, `_encrypted/${"a".repeat(300)}.zip`);
    expect(res.status).toBe(400);
  });
});
