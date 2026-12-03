import { describe, it, expect } from "vitest";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import {
  MAX_ENTRY_OUTPUTS,
  ToolRunLedger,
  validEntry,
  type ToolRunRecord,
} from "../../src/integrations/tools/toolRunLedger.js";

// #3175 — the record of which case files each tool scanned. Synthetic data only.

const SHA = "a".repeat(64);

function rec(over: Partial<ToolRunRecord> = {}): ToolRunRecord {
  return {
    toolId: "yara",
    input: "imports/0001_sample.bin",
    originalName: "sample.bin",
    scannedPath: "/cases/c1/.toolwork/up-x/sample.bin",
    sha256: SHA,
    bytes: 10,
    ...over,
  };
}

async function ledger() {
  const root = await mkdtemp(join(tmpdir(), "dfir-toolruns-"));
  const store = new CaseStore(root);
  await mkdir(store.caseDir("c1"), { recursive: true });
  return { store, l: new ToolRunLedger(store) };
}

describe("ToolRunLedger", () => {
  it("records a scan and lists it by tool", async () => {
    const { l } = await ledger();
    await l.record("c1", rec({ output: "0002_sample.bin.yara.out" }));
    const all = await l.list("c1", "yara");
    expect(all).toHaveLength(1);
    expect(all[0].outputs).toEqual(["0002_sample.bin.yara.out"]);
    expect(await l.list("c1", "hayabusa")).toEqual([]);
  });

  it("records a clean scan with no outputs", async () => {
    const { l } = await ledger();
    await l.record("c1", rec());
    expect((await l.list("c1"))[0].outputs).toEqual([]);
  });

  it("the same bytes scanned again are one entry with both outputs", async () => {
    const { l } = await ledger();
    await l.record("c1", rec({ output: "0002_a.out" }));
    await l.record("c1", rec({ input: "drop/_processed/sample.bin", output: "0005_b.out" }));
    const all = await l.list("c1");
    expect(all).toHaveLength(1);
    expect(all[0].input).toBe("drop/_processed/sample.bin");
    expect(all[0].outputs).toEqual(["0002_a.out", "0005_b.out"]);
  });

  it("appendOutput adds a re-scan delta to the entry", async () => {
    const { l } = await ledger();
    await l.record("c1", rec({ output: "0002_a.out" }));
    const [e] = await l.list("c1");
    await l.appendOutput("c1", e, "0007_a.yara.rule-update.out");
    expect((await l.list("c1"))[0].outputs).toEqual(["0002_a.out", "0007_a.yara.rule-update.out"]);
  });

  it("caps the outputs kept per entry", async () => {
    const { l } = await ledger();
    for (let i = 0; i < MAX_ENTRY_OUTPUTS + 3; i++) await l.record("c1", rec({ output: `o${i}.out` }));
    expect((await l.list("c1"))[0].outputs).toHaveLength(MAX_ENTRY_OUTPUTS);
  });

  it("drops entries an imported archive could have planted", async () => {
    const { store, l } = await ledger();
    await mkdir(store.stateDir("c1"), { recursive: true });
    const good = { ...rec(), outputs: [], firstRunAt: "t", lastRunAt: "t" };
    await writeFile(
      join(store.stateDir("c1"), "tool-runs.json"),
      JSON.stringify([
        good,
        { ...good, input: "../other-case/x" },
        { ...good, input: "/etc/passwd" },
        { ...good, outputs: ["../x"] },
        { ...good, sha256: "nope" },
        { ...good, dropRelpath: "../../x" },
      ]),
    );
    expect(await l.list("c1")).toHaveLength(1);
    expect(validEntry(null)).toBeNull();
  });

  it("a missing or corrupt file reads as empty", async () => {
    const { store, l } = await ledger();
    expect(await l.list("c1")).toEqual([]);
    await mkdir(store.stateDir("c1"), { recursive: true });
    await writeFile(join(store.stateDir("c1"), "tool-runs.json"), "{not json");
    expect(await l.list("c1")).toEqual([]);
  });
});
