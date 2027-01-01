import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";

// #3841: a wrong-shaped body to the exposure-targets PUT used to sanitize to empty lists and
// silently wipe the saved targets with a 200.
async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-exposure-targets-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const app = createApp(store, { stateStore });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await stateStore.save(emptyState("c1"));
  return app;
}

const SAVED = { domains: ["example.com"], emails: ["alice@example.com"], providers: ["Shodan"] };

describe("PUT /cases/:id/customer-exposure/targets body shape (#3841)", () => {
  it.each([
    ["an array body", [1]],
    ["a numeric list field", { domains: "example.org", emails: 5 }],
    ["an object list field", { providers: { a: 1 } }],
    ["a list holding something that is not text", { providers: [{ a: 1 }, null, 7] }],
  ])("refuses %s with 400 and keeps the saved targets", async (_label, body) => {
    const app = await makeApp();
    expect((await request(app).put("/cases/c1/customer-exposure/targets").send(SAVED)).status).toBe(200);
    const put = await request(app).put("/cases/c1/customer-exposure/targets").send(body);
    expect(put.status).toBe(400);
    const get = await request(app).get("/cases/c1/customer-exposure");
    expect(get.body.targets).toEqual(SAVED);
  });

  it("still accepts string lists and partial bodies", async () => {
    const app = await makeApp();
    const put = await request(app)
      .put("/cases/c1/customer-exposure/targets")
      .send({ domains: "example.com", emails: "" });
    expect(put.status).toBe(200);
    expect(put.body.targets).toEqual({ domains: ["example.com"], emails: [] });
  });
});
