import { describe, it, expect } from "vitest";
import { mkdtemp, mkdir, writeFile, readdir, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { MockProvider } from "../../src/providers/provider.js";
import { createApp } from "../../src/server.js";
import type { CustomToolStore } from "../../src/integrations/tools/customToolStore.js";
import { DROP_LOG_FILE } from "../../src/analysis/dropLog.js";

// #3731: an Azure configuration snapshot dropped next to logs is set aside in _skipped/ with a SKIPPED
// drop-log line that says what it is — never imported, never _failed/. A real Activity Log export
// beside it still imports. Exercises the real drop-folder poller (dropFolder.ts's processDropFile is
// a closure inside createApp). Synthetic ids only.

const SUB = "/subscriptions/00000000-0000-0000-0000-000000000000";
const nsgId = (name: string): string =>
  `${SUB}/resourceGroups/rg-example/providers/Microsoft.Network/networkSecurityGroups/${name}`;
const DIAGNOSTIC_SETTINGS = JSON.stringify(
  [nsgId("nsg-web"), nsgId("nsg-db")].map((r) => ({
    id: `${r}/providers/microsoft.insights/diagnosticSettings/to-workspace`,
    logs: [{ category: "NetworkSecurityGroupEvent", enabled: true }],
    metrics: [],
    name: "to-workspace",
    resourceGroup: "rg-example",
    type: "Microsoft.Insights/diagnosticSettings",
  })),
  null,
  2,
);
const VM_EXTENSIONS = JSON.stringify(
  {
    dc01: [
      {
        id: `${SUB}/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/dc01/extensions/bootstrap`,
        name: "bootstrap",
        provisioningState: "Succeeded",
        publisher: "Microsoft.Compute",
        type: "Microsoft.Compute/virtualMachines/extensions",
      },
    ],
  },
  null,
  2,
);

function findingPipeline(stateStore: StateStore): AnalysisPipeline {
  return new AnalysisPipeline({
    provider: new MockProvider(
      "mock",
      JSON.stringify({
        findings: [],
        iocs: [],
        mitreTechniques: [],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "n",
        summary: "s",
      }),
    ),
    stateStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
}

async function harness(customToolStore?: CustomToolStore) {
  const prevPoll = process.env.DFIR_DROP_POLL_S;
  process.env.DFIR_DROP_POLL_S = "2"; // minimum settle: seen at poll 1, imported at poll 2
  const root = await mkdtemp(join(tmpdir(), "dfir-drop-azsnap-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const jobManager = new JobManager();
  const app = createApp(store, {
    pipeline: findingPipeline(stateStore),
    stateStore,
    jobManager,
    dropStatusStore: new DropStatusStore(store), // presence ARMS the drop-folder poller
    ...(customToolStore ? { customToolStore } : {}),
  });
  const restore = () => {
    if (prevPoll === undefined) delete process.env.DFIR_DROP_POLL_S;
    else process.env.DFIR_DROP_POLL_S = prevPoll;
  };
  return { app, store, stateStore, jobManager, restore };
}

async function importLedgerRows(
  store: CaseStore,
  caseId: string,
): Promise<{ originalName: string; rows: number }[]> {
  const raw = await readFile(store.importsLogPath(caseId), "utf8").catch(() => "");
  return raw
    .split("\n")
    .filter((l) => l.trim())
    .map((l) => JSON.parse(l));
}

// composition/dropFolder.ts's own `scanCaseDrops` calls `jobManager.finish()` BEFORE
// `dropStatusStore.record()` — so a job-status-only wait can resolve before the drop-status record
// (or the file move) it precedes has actually happened (caught by this suite's own first draft,
// which read dropStatus immediately after the job went terminal and flaked). Every assertion below
// polls its own real, final condition instead, mirroring dropFolderSymlink.test.ts's own "wait for
// the CONDITION the assertions need, not a fixed sleep past job creation" precedent.
async function waitForCondition(check: () => Promise<boolean>, deadlineMs = 20_000): Promise<void> {
  const deadline = Date.now() + deadlineMs;
  while (Date.now() < deadline) {
    if (await check()) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("condition not met within the deadline");
}

async function fileExistsIn(dir: string, name: string): Promise<boolean> {
  const entries = await readdir(dir).catch(() => [] as string[]);
  return entries.includes(name);
}

// drop-log.txt is appended at the END of a sweep — composition/dropFolder.ts writes it BELOW both
// the move into _failed/ and the drop-status record. So "the file arrived in _failed" is not a safe
// wait for an assertion about the LOG: the log line is a later, separate write. On a loaded Windows
// runner the gap is wide enough to lose, and the miss did not read as a miss — the assertion's
// `readFile(...).catch(() => "")` turned an ENOENT into an empty string, so a log that had not been
// written yet failed as `expected '' to contain '2097935 bytes'`, which reads like a content bug
// (#1544). Wait for the log's own content, and let a genuinely missing file throw.
async function dropLogMentioning(dropDir: string, relpath: string): Promise<string> {
  let raw = "";
  await waitForCondition(async () => {
    // Only the not-there-yet case is swallowed, and only while polling — the read below is real.
    raw = await readFile(join(dropDir, DROP_LOG_FILE), "utf8").catch(() => "");
    return raw.includes(relpath);
  });
  return readFile(join(dropDir, DROP_LOG_FILE), "utf8");
}

describe("drop folder — Azure configuration snapshots are skipped (#3731)", () => {
  it("moves snapshots to _skipped/ with a SKIPPED line, and still imports an Activity Log beside them", async () => {
    const { app, store, restore } = await harness();
    try {
      await request(app)
        .post("/cases")
        .send({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
      const dropDir = join(store.caseDir("c1"), "drop");
      await mkdir(dropDir, { recursive: true });
      const activity = await readFile(
        join(__dirname, "../fixtures/cloudCompat/mes-4.1.0/ActivityLog.json"),
        "utf8",
      );
      await writeFile(join(dropDir, "diagnostic-settings.json"), DIAGNOSTIC_SETTINGS);
      await writeFile(join(dropDir, "vm-extensions.json"), VM_EXTENSIONS);
      await writeFile(join(dropDir, "ActivityLog.json"), activity);

      await waitForCondition(() => fileExistsIn(join(dropDir, "_skipped"), "vm-extensions.json"));
      await waitForCondition(() => fileExistsIn(join(dropDir, "_processed"), "ActivityLog.json"));
      expect(await fileExistsIn(join(dropDir, "_skipped"), "diagnostic-settings.json")).toBe(true);
      expect(await readdir(join(dropDir, "_failed")).catch(() => [])).toEqual([]);

      const log = await dropLogMentioning(dropDir, "vm-extensions.json");
      expect(log).toMatch(
        /SKIPPED\s+diagnostic-settings\.json\s+— Skipped: Azure configuration snapshot \(diagnostic settings\), not an activity log\./,
      );
      expect(log).toMatch(
        /SKIPPED\s+vm-extensions\.json\s+— Skipped: Azure configuration snapshot \(VM extensions\), not an activity log\./,
      );
      expect(log).not.toMatch(/FAILED\s+(diagnostic-settings|vm-extensions)/);

      // Never imported: no ledger row for either snapshot; never named as a failure in the banner.
      const imports = await importLedgerRows(store, "c1");
      expect(imports.map((i) => i.originalName)).not.toContain("vm-extensions.json");
      expect(imports.map((i) => i.originalName)).not.toContain("diagnostic-settings.json");
      const status = await new DropStatusStore(store).load("c1");
      expect(status?.failed ?? []).toEqual([]);
    } finally {
      restore();
    }
  }, 30_000);
});
