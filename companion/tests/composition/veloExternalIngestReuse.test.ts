import { describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import {
  createVeloExternalIngest,
  type VeloExternalIngestDeps,
} from "../../src/composition/veloExternalIngest.js";

// #3901: an offline collection's result resumed after a restart hands ingestVeloArtifactMap the copy
// its interrupted attempt stored. The map is then not stored again, and the hook that records the
// copy sees the reused one. Without `reuse` the map is stored as before and the hook sees that copy.

const STOP = "stop after the evidence hook";

async function external() {
  const store = new CaseStore(join(await mkdtemp(join(tmpdir(), "dfir-velo-reuse-")), "cases"));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const persist = vi.fn(async () => ({
    storedName: "0005_m.json",
    importedAt: "2026-12-19T01:00:00Z",
    seq: 5,
  }));
  const ingest = createVeloExternalIngest({
    options: { pipeline: {} },
    store,
    importLock: new ImportLock(),
    persistEvidence: persist,
  } as unknown as VeloExternalIngestDeps);
  return { ingest, persist };
}

describe("ingestVeloArtifactMap with a stored copy to reuse (#3901)", () => {
  it("re-imports the reused copy without storing the map again", async () => {
    const { ingest, persist } = await external();
    const reuse = { storedName: "0002_m.json", importedAt: "2026-12-19T00:00:00Z", seq: 2 };
    const seen: unknown[] = [];
    const onEvidenceStored = async (s: unknown) => {
      seen.push(s);
      throw new Error(STOP);
    };
    await expect(
      ingest.ingestVeloArtifactMap("c1", "{}", { label: "m.json", idBase: "m", reuse, onEvidenceStored }),
    ).rejects.toThrow(STOP);
    expect(persist).not.toHaveBeenCalled();
    expect(seen).toEqual([reuse]);
  });

  it("stores the map and reports that copy when there is nothing to reuse", async () => {
    const { ingest, persist } = await external();
    const seen: unknown[] = [];
    const onEvidenceStored = async (s: unknown) => {
      seen.push(s);
      throw new Error(STOP);
    };
    await expect(
      ingest.ingestVeloArtifactMap("c1", "{}", { label: "m.json", idBase: "m", onEvidenceStored }),
    ).rejects.toThrow(STOP);
    expect(persist).toHaveBeenCalledOnce();
    expect(seen).toEqual([{ storedName: "0005_m.json", importedAt: "2026-12-19T01:00:00Z", seq: 5 }]);
  });
});
