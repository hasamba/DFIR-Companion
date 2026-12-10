import { describe, it, expect, afterEach } from "vitest";
import { mkdtemp, readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { huntHeldStoreFor } from "../../src/analysis/huntHeldStore.js";
import { onePcHold, rowBytes } from "../../src/analysis/huntArtifactLimits.js";
import { heldSourceFolder, heldUploadFileName, loadSourceHolds } from "../../src/analysis/veloSourceHolds.js";

// Size holds for uploaded report files (a bundle hunt's and /import-external's) and for a flow's rows.
// Synthetic data only.

const KB = 1024;
const big = "x".repeat(6 * KB);

afterEach(() => {
  delete process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB;
  delete process.env.DFIR_HUNT_ARTIFACT_TOTAL_MAX_MB;
});

async function caseStore() {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-src-holds-")));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { store, drop: join(store.caseDir("c1"), "drop") };
}

describe("onePcHold", () => {
  const limits = { hostMb: 0.002, totalMb: 0 };
  it("holds data from one PC over the per-PC limit, whatever the several-PCs limit", () => {
    expect(onePcHold("a", 6 * KB, "PC-1", limits)).toMatchObject({
      reason: "host",
      hosts: ["PC-1"],
      overBytes: 6 * KB,
      limitMb: 0.002,
    });
  });
  it("lets data under the limit through, and 0 turns it off", () => {
    expect(onePcHold("a", KB, "PC-1", limits)).toBeUndefined();
    expect(onePcHold("a", 6 * KB, "PC-1", { hostMb: 0, totalMb: 1 })).toBeUndefined();
  });
  it("measures rows as their JSON bytes", () => {
    expect(rowBytes([{ a: 1 }, { b: "xy" }])).toBe('{"a":1}'.length + '{"b":"xy"}'.length);
  });
});

describe("held file names", () => {
  it("keeps an upload's extension and refuses path characters and leading dots", () => {
    expect(heldUploadFileName("thor.json")).toBe("thor.json");
    expect(heldUploadFileName("../a/b:c.csv")).toBe("_a_b_c.csv");
    expect(heldUploadFileName("..")).toBe("upload");
  });
  it("puts a flow under its host's asset= folder, and only a valid host", () => {
    expect(heldSourceFolder({ kind: "hunt", huntId: "H.1" })).toBe("_held/H.1");
    expect(heldSourceFolder({ kind: "flow", flowId: "F.1", clientId: "C.1", host: "PC-1" })).toBe(
      "_held/asset=PC-1/F.1",
    );
    expect(heldSourceFolder({ kind: "flow", flowId: "F.1", clientId: "C.1", host: "" })).toBe("_held/F.1");
  });
});

describe("loadSourceHolds — uploads (a bundle hunt's uploaded reports)", () => {
  it("holds an upload over the per-PC limit, keeps the rest, and reports it as held", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    const { store, drop } = await caseStore();
    const holds = await loadSourceHolds(store, "c1", { kind: "hunt", huntId: "H.1" });
    const ups = [
      { name: "hayabusa.csv", clientId: "C.1", content: big },
      { name: "thor.json", clientId: "C.2", content: "{}" },
    ];
    expect((await holds.uploads(ups)).map((u) => u.name)).toEqual(["thor.json"]);
    expect(holds.skippedRecords()).toEqual([
      expect.objectContaining({ name: "hayabusa.csv (uploaded by C.1)", notImported: "held" }),
    ]);
    const rel = "_held/H.1/uploads/C.1/hayabusa.csv";
    expect(await readFile(join(drop, ...rel.split("/")), "utf8")).toBe(big);
    const held = (await huntHeldStoreFor(store).load("c1")).held;
    expect(held).toEqual([expect.objectContaining({ rel, huntId: "H.1", host: "C.1" })]);
  });

  it("two PCs' uploads with the same name never overwrite each other", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    const { store, drop } = await caseStore();
    const holds = await loadSourceHolds(store, "c1", { kind: "hunt", huntId: "H.1" });
    await holds.uploads([
      { name: "thor.json", clientId: "C.1", content: big + "1" },
      { name: "thor.json", clientId: "C.2", content: big + "2" },
    ]);
    expect(existsSync(join(drop, "_held", "H.1", "uploads", "C.1", "thor.json"))).toBe(true);
    expect(existsSync(join(drop, "_held", "H.1", "uploads", "C.2", "thor.json"))).toBe(true);
  });

  it("two uploads of one name from the same PC are held as two files", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    const { store, drop } = await caseStore();
    const holds = await loadSourceHolds(store, "c1", { kind: "hunt", huntId: "H.1" });
    await holds.uploads([
      { name: "thor.json", clientId: "C.1", content: big + "1" },
      { name: "thor.json", clientId: "C.1", content: big + "2" },
    ]);
    const dir = join(drop, "_held", "H.1", "uploads", "C.1");
    expect(await readFile(join(dir, "thor.json"), "utf8")).toBe(big + "1");
    expect(await readFile(join(dir, "thor_2.json"), "utf8")).toBe(big + "2");
    expect(holds.skippedRecords().map((r) => r.name)).toEqual([
      "thor.json (uploaded by C.1)",
      "thor.json #2 (uploaded by C.1)",
    ]);
  });

  it("a numbered copy never overwrites a real file of that name (#3475)", async () => {
    // A log-folder upload from one PC: a\app.log, b\app.log and a real a\app_2.log.
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    const { store, drop } = await caseStore();
    const holds = await loadSourceHolds(store, "c1", { kind: "hunt", huntId: "H.1" });
    await holds.uploads([
      { name: "app.log", clientId: "C.1", content: big + "1" },
      { name: "app.log", clientId: "C.1", content: big + "2" },
      { name: "app_2.log", clientId: "C.1", content: big + "3" },
    ]);
    const held = (await huntHeldStoreFor(store).load("c1")).held;
    expect(new Set(held.map((h) => h.rel)).size).toBe(3);
    const contents = await Promise.all(held.map((h) => readFile(join(drop, ...h.rel.split("/")), "utf8")));
    expect(contents.sort()).toEqual([big + "1", big + "2", big + "3"]);
    expect(holds.skippedRecords().map((r) => r.name)).toEqual([
      "app.log (uploaded by C.1)",
      "app.log #2 (uploaded by C.1)",
      "app_2.log (uploaded by C.1)",
    ]);
  });

  it("a small upload never deletes a held copy that took its file name (#3475)", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    const { store, drop } = await caseStore();
    const holds = await loadSourceHolds(store, "c1", { kind: "hunt", huntId: "H.1" });
    const kept = await holds.uploads([
      { name: "app_2.log", clientId: "C.1", content: big },
      { name: "app.log", clientId: "C.1", content: "small 1" },
      { name: "app.log", clientId: "C.1", content: "small 2" },
    ]);
    expect(kept.map((u) => u.content)).toEqual(["small 1", "small 2"]);
    const held = (await huntHeldStoreFor(store).load("c1")).held;
    expect(held).toHaveLength(1);
    expect(await readFile(join(drop, ...held[0].rel.split("/")), "utf8")).toBe(big);
  });

  it("follows the hunt's decision for an upload: import lets it through, skip leaves it out", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    const { store } = await caseStore();
    const heldStore = huntHeldStoreFor(store);
    await heldStore.decideHunt("c1", "H.1", "a.csv (uploaded by C.1)", "import");
    await heldStore.decideHunt("c1", "H.1", "b.csv (uploaded by C.1)", "skip");
    const holds = await loadSourceHolds(store, "c1", { kind: "hunt", huntId: "H.1" });
    const kept = await holds.uploads([
      { name: "a.csv", clientId: "C.1", content: big },
      { name: "b.csv", clientId: "C.1", content: "small" },
    ]);
    expect(kept.map((u) => u.name)).toEqual(["a.csv"]);
    expect(holds.skippedRecords()[0].error).toContain("skipped by the analyst");
  });

  it("never holds on a super-timeline-only read", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    const { store, drop } = await caseStore();
    const holds = await loadSourceHolds(store, "c1", { kind: "hunt", huntId: "H.1" }, true);
    expect(await holds.uploads([{ name: "a.csv", clientId: "C.1", content: big }])).toHaveLength(1);
    expect(existsSync(join(drop, "_held"))).toBe(false);
  });
});

describe("loadSourceHolds — a flow's rows", () => {
  it("measures a flow's rows (no ClientId) against the per-PC limit", async () => {
    process.env.DFIR_HUNT_ARTIFACT_HOST_MAX_MB = "0.002";
    process.env.DFIR_HUNT_ARTIFACT_TOTAL_MAX_MB = "200";
    const { store, drop } = await caseStore();
    const source = { kind: "flow" as const, flowId: "F.1", clientId: "C.1", host: "PC-1" };
    const holds = await loadSourceHolds(store, "c1", source);
    expect(await holds.note("Art", [{ v: big }])).toBe(0);
    expect(existsSync(join(drop, "_held", "asset=PC-1", "F.1", "Art.json"))).toBe(true);
    const held = (await huntHeldStoreFor(store).load("c1")).held[0];
    expect(held).toMatchObject({ source: "F.1", host: "PC-1", reason: "host" });
    expect(held.huntId).toBeUndefined(); // decisions are kept per hunt only
  });
});
