import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline, setServerLogger } from "../../src/server.js";
import { createConsoleLogger } from "../../src/logging/logger.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { TaggerStore, type PackRulesProvider } from "../../src/analysis/taggerStore.js";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { hashManifestValue } from "../../src/analysis/analysisRunHash.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import { currentImportPreGrader, runWithoutImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { importWindowsLogFileLogged } from "../../src/routes/importWindowsLogStream.js";
import type { WindowsLogStreamKind } from "../../src/analysis/ingest/windowsLogFileImport.js";
import type { SettleContext } from "../../src/routes/routeSettleDeps.js";
import type { ImportBase } from "../../src/routes/context.js";

// #3752: a file read from disk (drop folder, Import-from-path, resume, cloud collect) cut its rows
// before any tagger rule saw them — only Azure DNS opened the import-time pre-grade (#3746). Every
// disk kind now grades first, and its run record names the rules that graded (#3747). Synthetic data.

const PACK_A = `weekly-report:
  any:
    - { field: description, contains: ['reportgen.exe -mode weekly'] }
  tags: ['report']
  severity: High
`;
const PACK_B = `never-matches:
  any:
    - { field: description, contains: ['no-such-text-anywhere'] }
  tags: ['nothing']
  severity: High
`;

describe("every disk kind opens the import-time pre-grade (#3752)", () => {
  afterEach(() => {
    delete process.env.TAGGER_AUTO;
  });
  const taggerStore = {
    snapshot: vi.fn(async () => ({ text: PACK_A, ruleset: compileRuleset({}), label: undefined })),
  };
  function ctxSeeing(seen: Record<string, boolean>): SettleContext {
    const pipeline = {
      importWindowsLogFile: async (_c: string, kind: string) => {
        seen[kind] = !!currentImportPreGrader();
        return {} as never;
      },
    };
    const log = { info: () => {}, warn: () => {}, error: () => {}, debug: () => {} };
    return { options: { pipeline, taggerStore }, serverLogger: log } as unknown as SettleContext;
  }
  const base = { label: "x", idPrefix: "z", importedAt: "2026-01-01T00:00:00Z" } as ImportBase;
  const kinds: WindowsLogStreamKind[] = ["siem", "evtxxml", "hayabusa", "azuredns", "azuretraffic"];
  const run = (ctx: SettleContext, kind: WindowsLogStreamKind) =>
    importWindowsLogFileLogged(ctx, "c1", kind, `/nonexistent/${kind}`, kind, base);

  it("SIEM JSON Lines, EVTX XML, Hayabusa, Azure DNS and Azure traffic analytics", async () => {
    const seen: Record<string, boolean> = {};
    for (const kind of kinds) await run(ctxSeeing(seen), kind);
    expect(seen).toEqual({ siem: true, evtxxml: true, hayabusa: true, azuredns: true, azuretraffic: true });
  });

  it("none with the tagger off; a held outer scope stays held", async () => {
    const seen: Record<string, boolean> = {};
    process.env.TAGGER_AUTO = "false";
    await run(ctxSeeing(seen), "siem");
    expect(seen.siem).toBe(false);
    delete process.env.TAGGER_AUTO;
    await runWithoutImportPreGrade(() => run(ctxSeeing(seen), "hayabusa"));
    expect(seen.hayabusa).toBe(false);
  });
});

// ───────────────────────────── end to end: Import-from-path ─────────────────────────────

const hayabusaRow = (i: number, details: string) => ({
  Timestamp: `2026-03-01 10:00:${String(i).padStart(2, "0")}.000 +00:00`,
  Computer: "ws-alpha.example.test",
  Channel: "Sec",
  EventID: 4688,
  RecordID: 1000 + i,
  Level: "low",
  RuleTitle: `Synthetic Process Rule ${i}`,
  Details: details,
});
// Six ordinary rows, then the one PACK_A grades High, last in time: a Low cut keeps the earliest.
const timeline = () =>
  [
    ...Array.from({ length: 6 }, (_, i) => hayabusaRow(i, `Cmdline: C:\\Tools\\app${i}.exe --run ${i}`)),
    hayabusaRow(30, "Cmdline: C:\\Tools\\reportgen.exe -mode weekly"),
  ]
    .map((r) => JSON.stringify(r))
    .join("\n") + "\n";

let dir: string;
let packReads: number;
let importLock: ImportLock | undefined;
const switchingPack: PackRulesProvider = {
  async activeRules() {
    const first = packReads++ === 0;
    return first
      ? { text: PACK_A, path: "/packs/a.yaml", id: "pack-a", label: "rule pack A (2026-09-01)" }
      : { text: PACK_B, path: "/packs/b.yaml", id: "pack-b", label: "rule pack B (2026-09-02)" };
  },
};

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-disk-pregrade-"));
  packReads = 0;
  setServerLogger(createConsoleLogger("error"));
});
afterEach(async () => {
  delete process.env.DFIR_MAX_IMPORT_FILE_MB;
  delete process.env.DFIR_MAX_EVENTS;
  const until = Date.now() + 15_000;
  while (importLock?.isBusy("c1") && Date.now() < until) await new Promise((r) => setTimeout(r, 25));
  importLock = undefined;
  await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

async function waitFor<T>(fn: () => Promise<T | null | undefined>, ms = 60_000): Promise<T> {
  const until = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > until) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 50));
  }
}

describe("a Hayabusa timeline read from disk keeps the row a rule grades High (#3752)", () => {
  it("survives a tight event cap, and the run record names the rules that graded it", async () => {
    process.env.DFIR_MAX_IMPORT_FILE_MB = "0.001"; // ~1 KB: the file reads from disk
    process.env.DFIR_MAX_EVENTS = "3";
    const cases = new CaseStore(join(dir, "cases"));
    const stateStore = new StateStore(cases);
    const runStore = new AnalysisRunStore(cases, { appVersion: "0.0.0" });
    importLock = new ImportLock();
    const def = join(dir, "default.yaml");
    await writeFile(def, PACK_B);
    const pipeline = buildRuntimePipeline({
      provider: undefined,
      synthesisProvider: undefined,
      stateStore,
      store: cases,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const fileTwin = vi.spyOn(pipeline, "importWindowsLogFile");
    const app = createApp(cases, {
      pipeline,
      stateStore,
      importMetaStore: new ImportMetaStore(cases),
      taggerStore: new TaggerStore(join(dir, "user.yaml"), [def], { pack: switchingPack }),
      analysisRunStore: runStore,
      importLock,
    });
    await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const path = join(dir, "hayabusa-timeline.jsonl");
    await writeFile(path, timeline());

    const res = await request(app).post("/cases/c1/import-file").send({ path });
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body.kind).toBe("hayabusa");
    const rec = await waitFor(async () => (await runStore.list("c1")).find((r) => r.kind === "import"));
    expect(fileTwin).toHaveBeenCalledTimes(1);
    expect(rec.versions.rules).toBe(hashManifestValue(PACK_A));
    const events = (await stateStore.load("c1")).forensicTimeline;
    const weekly = events.find((e) => e.description.includes("reportgen.exe -mode weekly"));
    expect(weekly?.severity).toBe("High");
  }, 90_000);
});
