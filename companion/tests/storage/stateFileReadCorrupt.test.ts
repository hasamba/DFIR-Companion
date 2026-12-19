import { describe, it, expect, vi, afterEach } from "vitest";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateFileCorruptError, readStateJson } from "../../src/storage/stateFileCorrupt.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { ClockSkewStore } from "../../src/analysis/clockSkewStore.js";
import { SynthMetaStore } from "../../src/analysis/synthMeta.js";
import { PlaybookStore } from "../../src/analysis/playbookStore.js";
import { AssetOverridesStore, emptyOverrides } from "../../src/analysis/assetOverrides.js";
import { CorrelationProfileStore, DEFAULT_PROFILE } from "../../src/analysis/correlationProfile.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";

// #3872: a per-case settings file that is not valid JSON threw the bare SyntaxError, so the analyst
// saw raw parser text naming neither the case nor the file. Each store now throws a
// StateFileCorruptError naming both, with a FIXED reason; a missing file is still the store's default.

const RAW_TEXT = /Unexpected|JSON input|position|Expected property/i;

interface Case {
  file: string;
  load: (store: CaseStore) => Promise<unknown>;
  missing: (value: unknown) => void;
}

const CASES: Case[] = [
  {
    file: "forensic-gate.json",
    load: (s) => new ForensicGateControlStore(s).load("INC-1"),
    missing: (v) => expect(v).toEqual({}),
  },
  {
    file: "clock-skew.json",
    load: (s) => new ClockSkewStore(s).load("INC-1"),
    missing: (v) => expect((v as { alignEnabled: boolean }).alignEnabled).toBe(false),
  },
  {
    file: "synth-meta.json",
    load: (s) => new SynthMetaStore(s).load("INC-1"),
    missing: (v) => expect(v).toMatchObject({ lastSynthesizedAt: "", lastDiff: null }),
  },
  {
    file: "playbook.json",
    load: (s) => new PlaybookStore(s).loadStored("INC-1"),
    missing: (v) => expect(v).toBeNull(),
  },
  {
    file: "asset-overrides.json",
    load: (s) => new AssetOverridesStore(s).load("INC-1"),
    missing: (v) => expect(v).toEqual(emptyOverrides()),
  },
  {
    file: "correlation-profile.json",
    load: (s) => new CorrelationProfileStore(s).load("INC-1"),
    missing: (v) => expect(v).toEqual(DEFAULT_PROFILE),
  },
];

async function caseStore(): Promise<{ store: CaseStore; stateDir: string }> {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-state-read-corrupt-")));
  await store.createCase({ caseId: "INC-1", name: "n", investigator: "i", aiProvider: null });
  const stateDir = store.stateDir("INC-1");
  await mkdir(stateDir, { recursive: true });
  return { store, stateDir };
}

afterEach(() => vi.restoreAllMocks());

describe("damaged per-case settings files throw a named StateFileCorruptError (#3872)", () => {
  for (const c of CASES) {
    it(`${c.file}: damaged text names the case and the file, never the parser text`, async () => {
      const { store, stateDir } = await caseStore();
      await writeFile(join(stateDir, c.file), "{x", "utf8");
      const warn = vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
      const err = await c.load(store).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(StateFileCorruptError);
      const named = err as StateFileCorruptError;
      expect(named.file).toBe(c.file);
      expect(named.caseId).toBe("INC-1");
      expect(named.message).toContain(`state/${c.file}`);
      expect(named.message).not.toMatch(RAW_TEXT);
      // The raw parser text stays on the server for diagnosis.
      expect(warn).toHaveBeenCalled();
    });

    it(`${c.file}: a missing file is still the store's default`, async () => {
      const { store } = await caseStore();
      c.missing(await c.load(store));
    });
  }
});

describe("readStateJson (#3872)", () => {
  const where = { caseId: "INC-1", file: "x.json", consequence: "Restore it from a backup." };

  it("returns undefined for a missing file and the parsed value otherwise", async () => {
    const dir = await mkdtemp(join(tmpdir(), "dfir-read-state-json-"));
    expect(await readStateJson(join(dir, "x.json"), where)).toBeUndefined();
    await writeFile(join(dir, "x.json"), '{"a":1}', "utf8");
    expect(await readStateJson(join(dir, "x.json"), where)).toEqual({ a: 1 });
  });

  it("rethrows a read failure that is not a missing file", async () => {
    const dir = await mkdtemp(join(tmpdir(), "dfir-read-state-json-"));
    // A directory where the file should be: EISDIR, not damage the analyst can restore.
    await mkdir(join(dir, "x.json"));
    const err = await readStateJson(join(dir, "x.json"), where).catch((e: unknown) => e);
    expect(err).not.toBeInstanceOf(StateFileCorruptError);
    expect((err as NodeJS.ErrnoException).code).toBe("EISDIR");
  });
});
