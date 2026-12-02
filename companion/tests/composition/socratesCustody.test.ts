// #3242 — one SO-CRATES upload records ONE `transferred` entry for the bytes that were sent, on a
// virtual `sent:` path, instead of an `exported` entry for every artifact in the case.
import { describe, expect, it, vi } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createZip } from "../../src/analysis/zipArchive.js";
import { CustodyStore } from "../../src/analysis/custody.js";
import { createExternalTools } from "../../src/composition/externalTools.js";
import { loadAllToolConfigs } from "../../src/integrations/tools/toolConfig.js";

// No network: the sample is "already analyzed", so nothing is uploaded, and the job runner is a stub
// so no poller starts.
vi.mock("../../src/integrations/socrates/socratesApi.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/integrations/socrates/socratesApi.js")>();
  return {
    ...real,
    probeAnalysis: async () => ({ status: "ready" as const }),
    uploadBuffer: async () => ({ md5: "" }),
  };
});
vi.mock("../../src/composition/socratesJobRunner.js", () => ({
  createSocratesJobRunner: () => ({
    jobs: { upsert: async () => {} },
    reserve: () => {},
    launch: () => {},
    openSubmission: () => {},
    sealSubmission: () => {},
    resumeAll: async () => {},
  }),
}));

const SOCRATES = "http://198.51.100.7:8080";
const refuse = (): never => {
  throw new Error("not expected on this path");
};
const sha256 = (data: Uint8Array) => createHash("sha256").update(data).digest("hex");

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-socrates-custody-"));
  const store = new CaseStore(join(root, "cases"));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const custody = new CustodyStore(store);
  for (const name of ["a.csv", "b.csv", "c.csv"]) {
    const path = join(store.importsDir("c1"), name);
    await writeFile(path, `${name}\n`, "utf8");
    await custody.record("c1", {
      artifactPath: path,
      sha256: sha256(Buffer.from(`${name}\n`)),
      collectedBy: "alice",
      collectedAt: "2026-07-28T10:00:00.000Z",
      source: "WS-A",
      trigger: "import",
      caseId: "c1",
    });
  }
  const tools = createExternalTools({
    store,
    options: {
      custodyStore: custody,
      loadToolConfigs: () => loadAllToolConfigs({ DFIR_TOOL_SOCRATES_URL: SOCRATES }),
    },
    resolveImportKind: refuse,
    ingestStreamed: refuse,
    persistRawEvidence: refuse,
    pushImportCheckpoint: refuse,
  });
  return { custody, tools };
}

describe("SO-CRATES upload custody (#3242)", () => {
  it("records one transferred entry for the file sent, not an export of every artifact", async () => {
    const { custody, tools } = await harness();
    const sample = Buffer.from("MZ synthetic sample bytes");

    await tools.startSocratesAnalysis("c1", { data: sample, filename: "sample.exe" });

    const added = (await custody.load("c1")).slice(3);
    expect(added).toHaveLength(1);
    expect(added[0]).toMatchObject({
      event: "transferred",
      sha256: sha256(sample),
      artifactPath: `sent:socrates/sample.exe@${sha256(sample).slice(0, 12)}`,
    });
    expect(added[0].source).toContain(SOCRATES);
    // The virtual path is never re-hashed: verification stays clean, and so does the chain.
    expect(await custody.verifyIntegrity("c1")).toEqual([]);
    expect(await custody.verifyChain("c1")).toEqual([]);
  });

  it("records one transferred entry per zip entry, and no exported entries", async () => {
    const { custody, tools } = await harness();
    const one = Buffer.from("first synthetic entry");
    const two = Buffer.from("second synthetic entry");
    const zip = createZip([
      { path: "one.bin", data: one },
      { path: "dir/two.bin", data: two },
    ]);

    await tools.startSocratesAnalysis("c1", { data: zip, filename: "samples.zip" });

    const added = (await custody.load("c1")).slice(3);
    expect(added.map((r) => r.event)).toEqual(["transferred", "transferred"]);
    expect(added.map((r) => r.sha256).sort()).toEqual([sha256(one), sha256(two)].sort());
    expect(added.every((r) => r.artifactPath.startsWith("sent:socrates/samples.zip!"))).toBe(true);
  });
});
