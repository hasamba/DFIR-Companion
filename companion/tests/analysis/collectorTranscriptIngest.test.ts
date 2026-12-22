import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { MockProvider } from "../../src/providers/provider.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { createImportIngest, type ImportIngestDeps } from "../../src/composition/importIngest.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { buildCollectionInventory } from "../../src/analysis/collectionInventory.js";
import { collectorRunHosts } from "../../src/analysis/collectionTimeRows.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";

// #4007 through the real import spine: the collection tool's own transcript. Synthetic values.

const SEP = "**********************";
const COMMANDS = [
  "Set-ExecutionPolicy -Scope Process Bypass",
  "Import-Module Microsoft-Extractor-Suite",
  "Connect-M365",
  "Get-UAL -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date)",
  "Get-MailboxRules",
];
const NAME = "PowerShell_transcript.LAPTOP-1.AbCd.20990312070000.txt";
const TEXT = [
  SEP,
  "Windows PowerShell transcript start",
  "Start time: 20990312070000",
  "Username: LAPTOP-1\\dfir",
  "RunAs User: LAPTOP-1\\dfir",
  "Machine: LAPTOP-1 (Microsoft Windows NT 10.0.19045.0)",
  "Host Application: powershell.exe -NoProfile -ExecutionPolicy Bypass",
  "Process ID: 4242",
  SEP,
  ...COMMANDS.flatMap((c, i) => [
    SEP,
    `Command start time: 2099031207${String(i + 1).padStart(2, "0")}00`,
    SEP,
    `PS C:\\Evidence> ${c}`,
  ]),
].join("\n");

async function importTranscript(): Promise<InvestigationState> {
  const root = await mkdtemp(join(tmpdir(), "dfir-collector-transcript-"));
  const caseStore = new CaseStore(root);
  await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  const stateStore = new StateStore(caseStore);
  const pipeline = new AnalysisPipeline({
    provider: new MockProvider("mock", "{}"),
    stateStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const ingest = createImportIngest({
    store: caseStore,
    options: { pipeline },
    runStateExclusive: async (_c: string, fn: () => Promise<unknown>) => fn(),
    importLock: new ImportLock(),
    recordImporterRun: () => {},
    redactErr: (err: unknown) => String(err),
    autoTagImported: async () => {},
    getControl: async () => ({ enabled: true }),
    applyWhitelistToCase: async () => ({ matched: 0, added: 0 }),
    applyNsrlToCase: async () => ({ matchedIocs: 0, matchedEvents: 0, added: 0 }),
    applyDeobfuscationToCase: async () => ({ deobfuscated: 0, newIocs: 0, reanalyzed: 0 }),
    resynthesizeInBackground: () => {},
  } as unknown as ImportIngestDeps);
  const kind = ingest.resolveImportKind(NAME, TEXT);
  expect(kind).toBe("pstranscript");
  return (await ingest.dispatchImport(kind, "c1", TEXT, {
    label: `0001_${NAME}`,
    idPrefix: "1",
    importedAt: "2099-03-12T09:00:00Z",
  })) as InvestigationState;
}

describe("collector transcript import (#4007)", () => {
  it("its merged rows name no collection target", async () => {
    const rows = (await importTranscript()).forensicTimeline;
    expect(rows.length).toBeGreaterThan(0);
    expect([...collectorRunHosts(rows)]).toEqual(["laptop-1"]);
    expect(buildCollectionInventory({ events: rows }).hosts).toEqual([]);
  });
});
