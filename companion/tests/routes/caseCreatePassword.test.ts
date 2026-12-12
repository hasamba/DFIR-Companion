import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { StateStore } from "../../src/analysis/stateStore.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// The New case dialog can set a case password. It is saved with the case itself, so the case is
// never on disk unprotected, and the hash never travels back to the browser.

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-createpw-"));
  const store = new CaseStore(join(root, "cases"));
  const app = createApp(store, { stateStore: new StateStore(store), aiConfigured: false });
  return { app, store };
}

const body = (extra: Record<string, unknown> = {}) => ({
  caseId: "c1",
  name: "n",
  investigator: "i",
  aiProvider: null,
  ...extra,
});

describe("POST /cases with a password", () => {
  it("creates the case locked and never returns the hash", async () => {
    const { app, store } = await makeApp();
    const res = await request(app)
      .post("/cases")
      .send(body({ password: "s3cret-pass" }));
    expect(res.status).toBe(201);
    expect(res.body.hasPassword).toBe(true);
    expect(res.body.password).toBeUndefined();
    const onDisk = JSON.parse(await readFile(join(store.caseDir("c1"), "case.json"), "utf8"));
    expect(onDisk.password?.hash).toBeTruthy();
    expect(JSON.stringify(onDisk)).not.toContain("s3cret-pass");
    const status = await request(app).get("/cases/c1/lock-status");
    expect(status.body).toMatchObject({ hasPassword: true, unlocked: false });
  });

  it("the password it was created with unlocks the case", async () => {
    const { app } = await makeApp();
    await request(app)
      .post("/cases")
      .send(body({ password: "s3cret-pass" }));
    const wrong = await request(app).post("/cases/c1/unlock").send({ password: "nope-nope" });
    expect(wrong.status).not.toBe(200);
    const right = await request(app).post("/cases/c1/unlock").send({ password: "s3cret-pass" });
    expect(right.status).toBe(200);
  });

  it("a blank or absent password creates an unlocked case", async () => {
    const { app } = await makeApp();
    const a = await request(app)
      .post("/cases")
      .send(body({ caseId: "c1", password: "" }));
    const b = await request(app)
      .post("/cases")
      .send(body({ caseId: "c2" }));
    expect(a.status).toBe(201);
    expect(b.status).toBe(201);
    expect(a.body.hasPassword).toBe(false);
    expect(b.body.hasPassword).toBe(false);
  });

  it("refuses a too-short or non-string password without creating the case", async () => {
    const { app, store } = await makeApp();
    const short = await request(app)
      .post("/cases")
      .send(body({ password: "abc" }));
    expect(short.status).toBe(400);
    expect(short.body.error).toMatch(/at least 6 characters/);
    const wrongType = await request(app)
      .post("/cases")
      .send(body({ password: 123456 }));
    expect(wrongType.status).toBe(400);
    expect(await store.caseExists("c1")).toBe(false);
  });
});
