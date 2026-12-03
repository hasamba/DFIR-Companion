import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { locateScannedFile, readBaseline } from "../../src/composition/ruleUpdateRescanFile.js";
import type { ToolRunEntry } from "../../src/integrations/tools/toolRunLedger.js";

// #3175 — the re-scan finds the scanned file again by its bytes, never by name. Synthetic data only.

const sha = (s: string): string => createHash("sha256").update(s).digest("hex");

function entry(over: Partial<ToolRunEntry>): ToolRunEntry {
  return {
    toolId: "hayabusa",
    input: "drop/Security.evtx",
    originalName: "Security.evtx",
    scannedPath: "/old/case/drop/Security.evtx",
    sha256: sha("host-b"),
    bytes: 6,
    dropRelpath: "Security.evtx",
    outputs: [],
    firstRunAt: "t",
    lastRunAt: "t",
    ...over,
  };
}

async function caseWith(files: Record<string, string>) {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-rescanfile-")));
  for (const [rel, text] of Object.entries(files)) {
    const abs = join(store.caseDir("c1"), rel);
    await mkdir(join(abs, ".."), { recursive: true });
    await writeFile(abs, text);
  }
  return store;
}

describe("locateScannedFile", () => {
  it("picks the moved drop file with the same bytes, not the first one with the same name", async () => {
    const store = await caseWith({
      "drop/_processed/Security.evtx": "host-a",
      "drop/_processed/Security_1.evtx": "host-b",
    });
    expect(await locateScannedFile(store, "c1", entry({}))).toBe(
      join(store.caseDir("c1"), "drop/_processed/Security_1.evtx"),
    );
  });

  it("returns null when no candidate holds the bytes", async () => {
    const store = await caseWith({ "drop/_processed/Security.evtx": "host-a" });
    expect(await locateScannedFile(store, "c1", entry({}))).toBeNull();
  });

  it("never leaves the case folder", async () => {
    const store = await caseWith({});
    expect(
      await locateScannedFile(store, "c1", entry({ input: "../c2/x", dropRelpath: undefined })),
    ).toBeNull();
  });
});

describe("readBaseline", () => {
  it("maps the path the tool was handed then onto the path it is handed now", async () => {
    const store = await caseWith({ "imports/0002_s.yara.out": "Rule /old/case/.toolwork/up-1/s.bin" });
    const e = entry({ scannedPath: "/old/case/.toolwork/up-1/s.bin", outputs: ["0002_s.yara.out"] });
    expect(await readBaseline(store, "c1", e, "/now/imports/0001_s.bin", 1000)).toEqual([
      "Rule /now/imports/0001_s.bin",
    ]);
  });

  it("is null when an earlier output is missing or too large", async () => {
    const store = await caseWith({ "imports/big.out": "x".repeat(50) });
    expect(await readBaseline(store, "c1", entry({ outputs: ["gone.out"] }), "/t", 1000)).toBeNull();
    expect(await readBaseline(store, "c1", entry({ outputs: ["big.out"] }), "/t", 10)).toBeNull();
  });
});
