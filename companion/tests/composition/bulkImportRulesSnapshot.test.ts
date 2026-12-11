import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { TaggerStore, type PackRulesProvider } from "../../src/analysis/taggerStore.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { hashManifestValue } from "../../src/analysis/analysisRunHash.js";
import { buildBulkImportSink } from "../../src/composition/bulkImportSink.js";
import { runVelociraptorBulk } from "../../src/analysis/ingest/velociraptorBulk.js";

// #3583: the run record's rules hash, its rule-pack label and the rules that actually graded the
// import all come from ONE read of the active rules — a pack switched or a rules file edited while
// the import runs cannot pair one set's hash with another's label.

const PACK_A = `temp-ps1:
  any:
    - { field: path, contains: ['\\Windows\\Temp\\'] }
  tags: ['temp-script']
  severity: High
`;
const PACK_B = `never-matches:
  any:
    - { field: path, contains: ['no-such-folder-anywhere'] }
  tags: ['nothing']
  severity: High
`;

function mftRow(n: number, path: string) {
  const t = new Date(Date.UTC(2026, 0, 1, 0, 0, n)).toISOString();
  return {
    EntryNumber: n,
    InUse: true,
    OSPath: path,
    FileName: path.slice(path.lastIndexOf("\\") + 1),
    FileSize: 10,
    IsDir: false,
    Created0x10: t,
    LastModified0x10: t,
    LastRecordChange0x10: t,
    LastAccess0x10: t,
  };
}

let dir: string;
let runStore: AnalysisRunStore;
let packReads: number;

// A rule pack that is switched from A to B right after its first read — the open of the import.
const switchingPack: PackRulesProvider = {
  async activeRules() {
    const first = packReads++ === 0;
    return first
      ? { text: PACK_A, path: "/packs/a.yaml", id: "pack-a", label: "rule pack A (2026-09-01)" }
      : { text: PACK_B, path: "/packs/b.yaml", id: "pack-b", label: "rule pack B (2026-09-02)" };
  },
};

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-bulk-rules-"));
  packReads = 0;
  delete process.env.TAGGER_AUTO;
  delete process.env.TAGGER_SCOPE;
  delete process.env.TAGGER_RULES_FILE;
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function importWith(pack: PackRulesProvider) {
  const cases = new CaseStore(dir);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const superStore = new SuperTimelineStore(cases);
  runStore = new AnalysisRunStore(cases, { appVersion: "0.0.0" });
  const def = join(dir, "default.yaml");
  await writeFile(def, PACK_B);
  const sink = buildBulkImportSink({
    stateStore,
    superTimelineStore: superStore,
    taggerStore: new TaggerStore(join(dir, "user.yaml"), [def], { pack }),
    tagsStore: new TagsStore(cases, superStore),
    analysisRunStore: runStore,
    forensicGateControlStore: new ForensicGateControlStore(cases),
    log: () => {},
    env: { ...process.env, DFIR_IMPORT_BULK_MIN_MB: "0", DFIR_IMPORT_BATCH_ROWS: "25" },
  })!;
  const rows = [mftRow(1, "\\\\.\\C:\\Windows\\Temp\\dropper.ps1"), mftRow(2, "\\\\.\\C:\\Users\\u\\a.txt")];
  await runVelociraptorBulk(
    sink,
    "c1",
    JSON.stringify({ "Windows.NTFS.MFT": rows }),
    {
      label: "0021_velo-flow_Windows.NTFS.MFT.json",
      idPrefix: "F.ABC-Windows.NTFS.MFT",
      importedAt: "2026-09-20T07:00:00.000Z",
      velociraptor: { artifact: "Windows.NTFS.MFT" },
    },
    "super-only",
  );
  const [record] = await runStore.list("c1");
  return record;
}

describe("batched import — the run record's rules come from one read (#3583)", () => {
  it("a pack switched mid-import: hash, label and grading all describe the pack the import opened with", async () => {
    const record = await importWith(switchingPack);
    expect(record.versions.rules).toBe(hashManifestValue(PACK_A));
    expect(record.configuration?.parameters?.rulePack).toBe("rule pack A (2026-09-01)");
    expect(record.configuration?.parameters?.taggerMatched).toBe(1); // pack A's rule graded the row
  });

  it("matched control: a pack that does not change is recorded the same way", async () => {
    const steady: PackRulesProvider = {
      async activeRules() {
        return { text: PACK_A, path: "/packs/a.yaml", id: "pack-a", label: "rule pack A (2026-09-01)" };
      },
    };
    const record = await importWith(steady);
    expect(record.versions.rules).toBe(hashManifestValue(PACK_A));
    expect(record.configuration?.parameters?.rulePack).toBe("rule pack A (2026-09-01)");
    expect(record.configuration?.parameters?.taggerMatched).toBe(1);
  });
});
