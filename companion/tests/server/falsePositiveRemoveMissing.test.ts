// #3882: un-marking a false-positive marker that does not exist (stale tab, a second analyst, a
// double click) answered 200, wrote an "unmark-false-positive" entry to the activity log, rewrote the
// marker file and marked the conclusions out of date — although nothing was removed. A non-string id
// was coerced with String(), so `{ id: {} }` logged "marker [object Object]". Same rule as the
// comment/tag/notebook removals: an unknown id is a 404 with no side effect; a bad id is a 400.
import { describe, it, expect, beforeEach, vi } from "vitest";
import { mkdtemp, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SynthMetaStore } from "../../src/analysis/synthMeta.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { FalsePositiveStore } from "../../src/analysis/falsePositive.js";
import { createApp } from "../../src/server.js";

let app: ReturnType<typeof createApp>;
let cases: CaseStore;
let meta: SynthMetaStore;
let activity: ActivityLogStore;
let onFalsePositive: ReturnType<typeof vi.fn<(caseId: string) => void>>;
let markerId: string;

const fpFile = () => join(cases.stateDir("c1"), "false-positive.json");
const settle = () => new Promise((r) => setTimeout(r, 50));
const remove = (body: unknown) =>
  request(app)
    .post("/cases/c1/false-positive/remove")
    .send(body as object);

async function unmarkEntries() {
  return (await activity.load("c1", { limit: 1000 })).filter((e) => e.action === "unmark-false-positive");
}

beforeEach(async () => {
  cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-fp-remove-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  meta = new SynthMetaStore(cases);
  activity = new ActivityLogStore(cases);
  onFalsePositive = vi.fn();
  app = createApp(cases, {
    stateStore: new StateStore(cases),
    synthMetaStore: meta,
    activityLogStore: activity,
    onFalsePositive,
  });
  await request(app)
    .post("/cases/c1/false-positive")
    .send({ kind: "ioc", ref: "10.0.0.1", reason: "known-good-tool" });
  [markerId] = (await new FalsePositiveStore(cases).load("c1")).map((m) => m.id);
  // Conclusions exist and are current, so a wrong "out of date" mark would show.
  await meta.record("c1", null as never, "2026-04-22T12:00:00.000Z");
  onFalsePositive.mockClear();
});

describe("POST /false-positive/remove with no such marker (#3882)", () => {
  it("answers 404 and has no side effect", async () => {
    const before = (await stat(fpFile())).mtimeMs;
    await settle();
    const res = await remove({ id: "ioc:does-not-exist" });
    await settle();
    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: "false-positive marker not found" });
    expect(onFalsePositive).not.toHaveBeenCalled();
    expect(await unmarkEntries()).toEqual([]);
    expect((await meta.load("c1")).outOfDate ?? null).toBeNull();
    expect((await stat(fpFile())).mtimeMs).toBe(before);
    expect(await new FalsePositiveStore(cases).load("c1")).toHaveLength(1);
  });

  it("a second remove of the same marker is a 404", async () => {
    expect((await remove({ id: markerId })).status).toBe(200);
    await settle();
    const res = await remove({ id: markerId });
    await settle();
    expect(res.status).toBe(404);
    expect(await unmarkEntries()).toHaveLength(1);
  });

  it.each([[{ id: { a: 1 } }], [{ id: 5 }], [{}], [{ id: "" }], [{ id: "   " }]])(
    "rejects %j with 400 and no side effect",
    async (body) => {
      const res = await remove(body);
      await settle();
      expect(res.status).toBe(400);
      expect(res.body).toEqual({ error: "id (string) is required" });
      expect(onFalsePositive).not.toHaveBeenCalled();
      expect(await unmarkEntries()).toEqual([]);
      expect((await meta.load("c1")).outOfDate ?? null).toBeNull();
      expect(await new FalsePositiveStore(cases).load("c1")).toHaveLength(1);
    },
  );

  it("a real marker is still removed, logged and stales the conclusions", async () => {
    const res = await remove({ id: markerId });
    await settle();
    expect(res.status).toBe(200);
    expect(res.body).toEqual([]);
    expect(onFalsePositive).toHaveBeenCalledWith("c1");
    const entries = await unmarkEntries();
    expect(entries).toHaveLength(1);
    expect(entries[0].detail).toBe("ioc 10.0.0.1");
    expect((await meta.load("c1")).outOfDate?.reason).toBe("false positive removed");
  });
});
