/**
 * #3336 review finding F: a collector download takes a while (the program is re-read from the
 * server and verified before a byte is sent). A case closed during that transfer must not get a
 * download recorded in it or served from it: the case is re-checked after the transfer, before the
 * activity line is written or the response starts — closed → 423 and the staged copy deleted.
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { readdir } from "node:fs/promises";
import { join } from "node:path";
import request from "supertest";
import { collectorJobTiming } from "../../src/routes/veloCollectorJob.js";
import { pollFor } from "../helpers/poll.js";
import { makeApp, makeFake, saveBundle, waitFor } from "../helpers/veloCollectorHarness.js";

const saved = { ...collectorJobTiming };
beforeEach(() => {
  collectorJobTiming.pollMs = 5;
});
afterEach(() => {
  Object.assign(collectorJobTiming, saved);
});

describe("a case closed while a collector downloads (finding F)", () => {
  it("is refused 423 after the transfer: no activity line, no bytes, no staged copy left", async () => {
    const fake = makeFake();
    const h = await makeApp(fake);
    const id = await saveBundle(h.app, "none");
    const post = await request(h.app)
      .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
      .send({ arch: "amd64" });
    fake.flowState.value = "FINISHED";
    await waitFor(h.app, post.body.buildId, "ready");

    fake.onRead = async () => {
      fake.onRead = undefined;
      expect((await request(h.app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    };
    const dl = await request(h.app).get(
      `/cases/c1/velociraptor/collector-builds/${post.body.buildId}/download`,
    );
    expect(dl.status).toBe(423);
    expect(String(dl.body.error)).toMatch(/closed/);
    const actions = (await h.activityLogStore.load("c1")).map((e) => e.action);
    expect(actions.filter((a) => a.startsWith("collector-download"))).toEqual([]);
    await pollFor(
      () => "staged copy removed",
      async () =>
        (await readdir(join(h.root, ".export-staging")).catch(() => [])).length === 0 ? true : undefined,
    );
  });
});
