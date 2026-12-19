import { describe, expect, it, vi } from "vitest";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { IngestArtifactMap } from "../../src/composition/offlineCollectionRows.js";
import { plainCollection } from "../helpers/offlineCollectionZip.js";
import { DIE_HERE, dropCrashWorld, dropIncarnation, type DropCrashWorld } from "../helpers/dropCrashWorld.js";

// #3901: an offline collection zip in drop/ whose result file was stored, then the server stopped
// before that result's outcome reached the zip's ledger. The resume must reuse the stored copy — one
// copy, one custody record, one imports-index line per result file. Synthetic collection.

const ZIP = "Collection-HOST-A.zip";

/** ingestVeloArtifactMap's storage contract (composition/veloExternalIngest.ts), over the real case store. */
function mapIngest(
  w: DropCrashWorld,
  dieOnCall?: number,
): { ingest: IngestArtifactMap; calls: () => number } {
  let n = 0;
  const ingest: IngestArtifactMap = async (caseId, mapJson, opts) => {
    const { storedName, importedAt, seq } =
      opts.reuse ?? (await w.ingest.persistEvidence(caseId, opts.label, mapJson));
    await opts.onEvidenceStored?.({ storedName, importedAt, seq });
    if (++n === dieOnCall) return DIE_HERE();
    return { addedEvents: 1, addedIocs: 0, storedName, counts: { added: 1, highCritical: 0 } };
  };
  return { ingest, calls: () => n };
}

const copies = (w: DropCrashWorld) =>
  readdir(w.store.importsDir("c1")).then((n) => n.filter((f) => /^\d{4}_velo-offline_/.test(f)).sort());
const indexLines = async (w: DropCrashWorld) =>
  (await readFile(w.store.importsLogPath("c1"), "utf8"))
    .split("\n")
    .filter((l) => l.includes("velo-offline_"));

describe("an offline collection the server stopped mid-result (#3901)", () => {
  it("reuses the stopped result's stored copy on the resume", async () => {
    const w = await dropCrashWorld();
    await writeFile(join(w.dropDir, ZIP), plainCollection());
    const dying = mapIngest(w, 2); // the second result stored, never recorded as done
    const first = dropIncarnation(w, { ingestVeloArtifactMap: dying.ingest });
    await first.scanCaseDrops("c1");
    void first.scanCaseDrops("c1");
    await vi.waitFor(() => expect(dying.calls()).toBe(2), { timeout: 15_000 });
    expect(await copies(w)).toHaveLength(2);

    const second = dropIncarnation(w, { ingestVeloArtifactMap: mapIngest(w).ingest });
    await second.scanCaseDrops("c1");
    await second.scanCaseDrops("c1");

    expect(await copies(w)).toHaveLength(2); // one per result file
    expect(await indexLines(w)).toHaveLength(2);
    expect(w.announced).toHaveLength(2);
    expect(await readdir(join(w.dropDir, "_processed"))).toContain(ZIP);
  }, 30_000);
});
