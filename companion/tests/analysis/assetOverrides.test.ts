import { describe, it, expect } from "vitest";
import { applyAssetOverrides, emptyOverrides } from "../../src/analysis/assetOverrides.js";
import { buildAssetGraph } from "../../src/analysis/assetGraph.js";
import { emptyState } from "../../src/analysis/stateTypes.js";

const HASH = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

function baseGraph() {
  const s = emptyState("c1");
  s.iocs.push(
    { id: "i1", type: "hash", value: HASH, firstSeen: "" },
    { id: "i2", type: "ip", value: "10.0.0.5", firstSeen: "" },
  );
  s.forensicTimeline.push(
    {
      id: "e1",
      timestamp: "2026-01-01T00:00:00Z",
      description: "malware on WIN-01",
      severity: "Critical",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset: "WIN-01",
      sha256: HASH,
    },
    {
      id: "e2",
      timestamp: "2026-01-01T00:05:00Z",
      description: "beacon to 10.0.0.5",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset: "WIN-02",
    },
  );
  return buildAssetGraph(s);
}

describe("applyAssetOverrides", () => {
  it("returns the graph unchanged when overrides are empty", () => {
    const g = baseGraph();
    const result = applyAssetOverrides(g, emptyOverrides());
    expect(result.assets.map((a) => a.name).sort()).toEqual(["WIN-01", "WIN-02"]);
    expect(result.iocs.length).toBe(2);
    expect(result.edges.length).toBe(2);
  });

  it("renames an asset by its id", () => {
    const g = baseGraph();
    const win01 = g.assets.find((a) => a.name === "WIN-01")!;
    const result = applyAssetOverrides(g, { ...emptyOverrides(), renames: { [win01.id]: "CORP-WS-01" } });
    const names = result.assets.map((a) => a.name);
    expect(names).toContain("CORP-WS-01");
    expect(names).not.toContain("WIN-01");
  });

  it("clears a rename when the override name is empty", () => {
    const g = baseGraph();
    const win01 = g.assets.find((a) => a.name === "WIN-01")!;
    // First apply rename
    const renamed = applyAssetOverrides(g, { ...emptyOverrides(), renames: { [win01.id]: "CORP-WS-01" } });
    expect(renamed.assets.map((a) => a.name)).toContain("CORP-WS-01");
    // Then clear the rename (empty renames object)
    const cleared = applyAssetOverrides(g, emptyOverrides());
    expect(cleared.assets.map((a) => a.name)).toContain("WIN-01");
    expect(cleared.assets.map((a) => a.name)).not.toContain("CORP-WS-01");
  });

  it("suppresses an auto-derived asset and its edges", () => {
    const g = baseGraph();
    const win01 = g.assets.find((a) => a.name === "WIN-01")!;
    const result = applyAssetOverrides(g, { ...emptyOverrides(), removed: [win01.id] });
    expect(result.assets.map((a) => a.name)).not.toContain("WIN-01");
    // i1 (linked only to WIN-01) should disappear from graph; i2 (linked to WIN-02) stays
    expect(result.iocs.some((i) => i.id === "i1")).toBe(false);
    expect(result.iocs.some((i) => i.id === "i2")).toBe(true);
    // No edges for the suppressed asset
    expect(result.edges.some((e) => e.asset === win01.id)).toBe(false);
  });

  it("adds a manual asset", () => {
    const g = baseGraph();
    const manual = { id: "manual:pivot", name: "JUMP-SERVER", type: "host" as const };
    const result = applyAssetOverrides(g, { ...emptyOverrides(), added: [manual] });
    const added = result.assets.find((a) => a.id === "manual:pivot");
    expect(added).toBeDefined();
    expect(added!.name).toBe("JUMP-SERVER");
    expect(added!.type).toBe("host");
    expect(added!.compromised).toBe(false);
    expect(added!.iocIds).toEqual([]);
  });

  it("applies a rename to a manually-added asset, not just an auto-derived one", () => {
    const g = baseGraph();
    const manual = { id: "manual:pivot", name: "JUMP-SERVER", type: "host" as const };
    const result = applyAssetOverrides(g, {
      ...emptyOverrides(),
      added: [manual],
      renames: { "manual:pivot": "JUMP-SERVER-RENAMED" },
    });
    const added = result.assets.find((a) => a.id === "manual:pivot");
    expect(added!.name).toBe("JUMP-SERVER-RENAMED");
  });

  it("adds a manual link between an existing asset and IoC", () => {
    const g = baseGraph();
    const win02 = g.assets.find((a) => a.name === "WIN-02")!;
    // WIN-02 is currently linked to i2; manually link it to i1 as well
    const result = applyAssetOverrides(g, {
      ...emptyOverrides(),
      addedLinks: [{ asset: win02.id, ioc: "i1" }],
    });
    expect(result.edges.some((e) => e.asset === win02.id && e.ioc === "i1")).toBe(true);
    const win02out = result.assets.find((a) => a.id === win02.id)!;
    expect(win02out.iocIds).toContain("i1");
    const i1out = result.iocs.find((i) => i.id === "i1")!;
    expect(i1out.assetIds).toContain(win02.id);
  });

  it("ignores an added link whose IoC does not exist in the graph", () => {
    const g = baseGraph();
    const win01 = g.assets.find((a) => a.name === "WIN-01")!;
    const result = applyAssetOverrides(g, {
      ...emptyOverrides(),
      addedLinks: [{ asset: win01.id, ioc: "nonexistent" }],
    });
    expect(result.edges.every((e) => e.ioc !== "nonexistent")).toBe(true);
  });

  it("suppresses an auto-derived link", () => {
    const g = baseGraph();
    const win01 = g.assets.find((a) => a.name === "WIN-01")!;
    // WIN-01 → i1 (hash field). Suppress this edge.
    const result = applyAssetOverrides(g, {
      ...emptyOverrides(),
      removedLinks: [{ asset: win01.id, ioc: "i1" }],
    });
    expect(result.edges.some((e) => e.asset === win01.id && e.ioc === "i1")).toBe(false);
    const win01out = result.assets.find((a) => a.id === win01.id)!;
    expect(win01out.iocIds).not.toContain("i1");
  });

  it("removes an IoC from the graph when its last asset link is suppressed", () => {
    const g = baseGraph();
    const win01 = g.assets.find((a) => a.name === "WIN-01")!;
    // i1 is only linked to WIN-01 via sha256. Suppress that link → i1 disappears.
    const result = applyAssetOverrides(g, {
      ...emptyOverrides(),
      removedLinks: [{ asset: win01.id, ioc: "i1" }],
    });
    expect(result.iocs.find((i) => i.id === "i1")).toBeUndefined();
  });

  it("does not add a manual asset whose id is already in the auto-derived graph", () => {
    const g = baseGraph();
    const win01 = g.assets.find((a) => a.name === "WIN-01")!;
    // Try to add a manual asset with the same id — it should be ignored
    const manual = { id: win01.id, name: "OVERRIDE", type: "host" as const };
    const result = applyAssetOverrides(g, { ...emptyOverrides(), added: [manual] });
    // The original WIN-01 should still be there (auto-derived takes precedence)
    const node = result.assets.find((a) => a.id === win01.id);
    expect(node?.name).not.toBe("OVERRIDE");
  });

  it("merges a duplicate asset onto its canonical node, folding IOC/finding/event links", () => {
    const g = baseGraph();
    const win01 = g.assets.find((a) => a.name === "WIN-01")!;
    const win02 = g.assets.find((a) => a.name === "WIN-02")!;
    const result = applyAssetOverrides(g, { ...emptyOverrides(), merges: { [win01.id]: win02.id } });
    // Duplicate node is gone
    expect(result.assets.some((a) => a.id === win01.id)).toBe(false);
    // Canonical node now carries the duplicate's IOC link (i1, via sha256) plus its own (i2)
    const canonical = result.assets.find((a) => a.id === win02.id)!;
    expect(canonical.iocIds.sort()).toEqual(["i1", "i2"]);
    // Canonical severity is the worse of the two (Critical from WIN-01's malware finding)
    expect(canonical.maxSeverity).toBe("Critical");
    // Edges reflect the redirect: i1 is now linked to win02.id, not win01.id
    expect(result.edges.some((e) => e.asset === win01.id)).toBe(false);
    expect(result.edges.some((e) => e.asset === win02.id && e.ioc === "i1")).toBe(true);
  });

  it("resolves a merge chain (A -> B -> C) to the final canonical node", () => {
    const g = baseGraph();
    const win01 = g.assets.find((a) => a.name === "WIN-01")!;
    const win02 = g.assets.find((a) => a.name === "WIN-02")!;
    const result = applyAssetOverrides(g, {
      ...emptyOverrides(),
      added: [{ id: "manual:c", name: "FINAL", type: "host" }],
      merges: { [win01.id]: win02.id, [win02.id]: "manual:c" },
    });
    expect(result.assets.some((a) => a.id === win01.id)).toBe(false);
    expect(result.assets.some((a) => a.id === win02.id)).toBe(false);
    const final = result.assets.find((a) => a.id === "manual:c")!;
    expect(final.iocIds.sort()).toEqual(["i1", "i2"]);
  });

  it("ignores a merge that would create a cycle instead of hanging", () => {
    const g = baseGraph();
    const win01 = g.assets.find((a) => a.name === "WIN-01")!;
    const win02 = g.assets.find((a) => a.name === "WIN-02")!;
    // A -> B -> A: resolveCanonical must bail out rather than loop forever.
    const result = applyAssetOverrides(g, {
      ...emptyOverrides(),
      merges: { [win01.id]: win02.id, [win02.id]: win01.id },
    });
    expect(result.assets.length).toBeGreaterThan(0); // did not hang / throw
  });

  it("un-merging (removing the entry) restores the duplicate as its own node", () => {
    const g = baseGraph();
    const win01 = g.assets.find((a) => a.name === "WIN-01")!;
    const win02 = g.assets.find((a) => a.name === "WIN-02")!;
    const merged = applyAssetOverrides(g, { ...emptyOverrides(), merges: { [win01.id]: win02.id } });
    expect(merged.assets.some((a) => a.id === win01.id)).toBe(false);
    const restored = applyAssetOverrides(g, emptyOverrides());
    expect(restored.assets.some((a) => a.id === win01.id)).toBe(true);
  });

  it("combined: rename + add manual asset + suppress link", () => {
    const g = baseGraph();
    const win01 = g.assets.find((a) => a.name === "WIN-01")!;
    const win02 = g.assets.find((a) => a.name === "WIN-02")!;
    const result = applyAssetOverrides(g, {
      renames: { [win01.id]: "CORP-WS-01" },
      added: [{ id: "manual:pivot", name: "JUMP-SERVER", type: "host" }],
      removed: [],
      merges: {},
      addedLinks: [],
      removedLinks: [{ asset: win02.id, ioc: "i2" }],
    });
    expect(result.assets.map((a) => a.name)).toContain("CORP-WS-01");
    expect(result.assets.map((a) => a.name)).toContain("JUMP-SERVER");
    expect(result.edges.some((e) => e.asset === win02.id && e.ioc === "i2")).toBe(false);
  });
});

// #1461: overrides rebuild the edge list from scratch, so the `referenced` flag that assetGraph.ts
// puts on an edge from a mentioned IoC must survive the rebuild — including a merge that redirects
// the edge, and an analyst-added link to a mentioned IoC, which is a reference too.
describe("applyAssetOverrides keeps the #1461 reference marking", () => {
  function graphWithMentioned() {
    const s = emptyState("c1");
    s.iocs.push(
      { id: "i-plain", type: "ip", value: "203.0.113.5", firstSeen: "" },
      { id: "i-ment", type: "ip", value: "91.191.209.46", firstSeen: "", provenance: "mentioned" },
    );
    const ev = (id: string, asset: string, description: string) => ({
      id,
      timestamp: "2026-01-01T00:00:00Z",
      description,
      severity: "High" as const,
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset,
    });
    s.forensicTimeline.push(
      ev("e1", "WIN-01", "EID 3 to 203.0.113.5"),
      ev("e2", "WIN-01", "loader --reported-meterpreter-stage 91.191.209.46:12385"),
      ev("e3", "WIN-02", "nothing here"),
    );
    return buildAssetGraph(s);
  }

  it("carries `referenced` through an untouched rebuild and through a host merge", () => {
    const g = graphWithMentioned();
    const plain = applyAssetOverrides(g, emptyOverrides());
    expect(plain.edges.find((e) => e.ioc === "i-ment")?.referenced).toBe(true);
    expect(plain.edges.find((e) => e.ioc === "i-plain")?.referenced).toBeUndefined();
    expect(plain.iocs.find((i) => i.id === "i-ment")?.mentioned).toBe(true);

    const merged = applyAssetOverrides(g, { ...emptyOverrides(), merges: { "host:win-01": "host:win-02" } });
    const e = merged.edges.find((x) => x.ioc === "i-ment");
    expect(e?.asset).toBe("host:win-02");
    expect(e?.referenced).toBe(true);
  });

  it("an analyst-added link to a mentioned IoC is a reference as well", () => {
    const g = graphWithMentioned();
    const out = applyAssetOverrides(g, {
      ...emptyOverrides(),
      addedLinks: [
        { asset: "host:win-02", ioc: "i-ment" },
        { asset: "host:win-02", ioc: "i-plain" },
      ],
    });
    const added = out.edges.filter((e) => e.asset === "host:win-02");
    expect(added.find((e) => e.ioc === "i-ment")?.referenced).toBe(true);
    expect(added.find((e) => e.ioc === "i-plain")?.referenced).toBeUndefined();
  });
});

describe("AssetOverridesStore.addAsset type guard (#3795)", () => {
  it("rejects an unknown type and leaves existing overrides intact", async () => {
    const { mkdtemp } = await import("node:fs/promises");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const { CaseStore } = await import("../../src/storage/caseStore.js");
    const { AssetOverridesStore } = await import("../../src/analysis/assetOverrides.js");
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-asset-ov-type-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const store = new AssetOverridesStore(cases);
    await store.rename("c1", "host:a", "Renamed");
    await expect(store.addAsset("c1", { name: "x", type: "bogus" as unknown as "host" })).rejects.toThrow(
      /type must be one of/,
    );
    const ov = await store.load("c1");
    expect(ov.renames).toEqual({ "host:a": "Renamed" });
    expect(ov.added).toEqual([]);
  });
});
