import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { TaggerStore, type PackRulesProvider } from "../../src/analysis/taggerStore.js";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { hashManifestValue } from "../../src/analysis/analysisRunHash.js";
import { autoTagNewEvents } from "../../src/analysis/taggerAuto.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3588: the automatic tagger's run record takes its rules hash, its rule-pack label and the rules
// that grade the events from ONE read of the active rules, as the batched import does (#3583).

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

const EVENT: ForensicEvent = {
  id: "e1",
  timestamp: "2026-06-01T00:00:00Z",
  description: "file created",
  path: "C:\\Windows\\Temp\\dropper.ps1",
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
};

let dir: string;
let cases: CaseStore;
let stateStore: StateStore;
let tagsStore: TagsStore;
let runStore: AnalysisRunStore;
let packReads: number;

// A rule pack switched from A to B right after its first read.
const switchingPack: PackRulesProvider = {
  async activeRules() {
    const first = packReads++ === 0;
    return first
      ? { text: PACK_A, path: "/packs/a.yaml", id: "pack-a", label: "rule pack A (2026-09-01)" }
      : { text: PACK_B, path: "/packs/b.yaml", id: "pack-b", label: "rule pack B (2026-09-02)" };
  },
};

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-tagger-auto-snap-"));
  packReads = 0;
  delete process.env.TAGGER_AUTO;
  delete process.env.TAGGER_SCOPE;
  delete process.env.TAGGER_RULES_FILE;
  cases = new CaseStore(dir);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  tagsStore = new TagsStore(cases);
  runStore = new AnalysisRunStore(cases, { appVersion: "0.0.0" });
  const st = await stateStore.load("c1");
  await stateStore.save({ ...st, forensicTimeline: [EVENT] });
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function tagWith(taggerStore: TaggerStore) {
  const out = await autoTagNewEvents(
    { taggerStore, tagsStore, stateStore, analysisRunStore: runStore },
    "c1",
    [EVENT],
  );
  const [record] = await runStore.list("c1");
  const graded = (await stateStore.load("c1")).forensicTimeline.find((e) => e.id === "e1");
  const tags = await tagsStore.load("c1");
  return { out, record, graded, tags };
}

describe("automatic tagger — the run record's rules come from one read (#3588)", () => {
  it("a pack switched mid-run: hash, label and grading all describe the pack the run opened with", async () => {
    const def = join(dir, "default.yaml");
    await writeFile(def, PACK_B);
    const store = new TaggerStore(join(dir, "user.yaml"), [def], { pack: switchingPack });
    const { out, record, graded, tags } = await tagWith(store);
    expect(out.ungraded).toEqual([]);
    expect(record.versions.rules).toBe(hashManifestValue(PACK_A));
    expect(record.configuration?.parameters?.rulePack).toBe("rule pack A (2026-09-01)");
    expect(graded?.severity).toBe("High"); // pack A's rule graded the row
    expect(JSON.stringify(tags)).toContain("temp-script");
    expect(packReads).toBe(1);
  });

  it("a rule-pack label that cannot be worked out still grades the rows and records the run without it", async () => {
    // Analyst-edited rules whose label reads the bundled default — here unparsable — for its "based on".
    const def = join(dir, "default.yaml");
    await writeFile(def, "broken: [unclosed\n");
    const user = join(dir, "user.yaml");
    await writeFile(user, PACK_A);
    const { out, record, graded } = await tagWith(new TaggerStore(user, [def]));
    expect(out.ungraded).toEqual([]);
    expect(graded?.severity).toBe("High");
    expect(record.versions.rules).toBe(hashManifestValue(PACK_A));
    expect(record.configuration?.parameters).not.toHaveProperty("rulePack");
  });
});
