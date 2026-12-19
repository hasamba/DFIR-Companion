import { describe, it, expect, vi } from "vitest";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { registerImportResumeHandler } from "../../src/routes/importRecovery.js";
import type { RouteContext, ImportBase } from "../../src/routes/context.js";
import type { ForensicEvent, InvestigationState } from "../../src/analysis/stateTypes.js";

type ResumeHandler = (job: unknown, signal: AbortSignal) => Promise<unknown>;

// #3866: a resumed import settles inline rather than through the shared commit tail, so it wrote
// neither the activity-log entry nor the #76 undo step a live import writes. After Resume the
// analyst saw no "import" line and Undo skipped over what the resume added.

const STORED = "0007_chainsaw.json";

function ev(id: string): ForensicEvent {
  return {
    id,
    timestamp: "2026-06-01T00:00:00Z",
    description: "service installed on ws01.example.test",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [STORED],
  };
}

async function harness(adds: boolean) {
  const root = await mkdtemp(join(tmpdir(), "dfir-resume-activity-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(store);
  await mkdir(store.importsDir("c1"), { recursive: true });
  await writeFile(join(store.importsDir("c1"), STORED), "[]", "utf8");
  let handler: ResumeHandler | undefined;
  const jobManager = {
    registerResumeHandler: (_kind: string, h: ResumeHandler) => {
      handler = h;
    },
    checkpoint: async () => {},
    progress: () => {},
    warn: async () => {},
  };
  const dispatchImport = vi.fn(async (_kind: string, caseId: string, _text: string, _base: ImportBase) => {
    if (!adds) return undefined;
    const s = await stateStore.load(caseId);
    await stateStore.save({
      ...s,
      forensicTimeline: [...s.forensicTimeline, ev("e1")],
      iocs: [...s.iocs, { id: "i1", type: "ip", value: "198.51.100.7", firstSeen: "2026-06-01T00:00:00Z" }],
    });
    return undefined;
  });
  const append = vi.fn(async (_caseId: string, entry: Record<string, unknown>) => ({ ...entry }));
  const activityLogStore = { add: append };
  const onActivity = vi.fn();
  const pushImportCheckpoint = vi.fn(
    async (_caseId: string, _before: InvestigationState, _label: string, _after?: InvestigationState) => {},
  );
  const ctx = {
    store,
    importLock: new ImportLock(),
    options: { pipeline: {}, stateStore, jobManager, activityLogStore, onActivity },
    dispatchImport,
    pushImportCheckpoint,
    demoteForensicForCase: async (caseId: string) => stateStore.load(caseId),
    applyWhitelistToCase: async () => ({ added: 0 }),
    applyNsrlToCase: async () => ({ added: 0 }),
    applyDeobfuscationToCase: async () => ({ added: 0 }),
    recordImportFailure: () => {},
    resynthesizeInBackground: () => {},
    serverLogger: { info: () => {}, warn: () => {}, debug: () => {}, error: () => {} },
  } as unknown as RouteContext;
  registerImportResumeHandler(ctx);
  if (!handler) throw new Error("handler not registered");
  const resume = handler;
  const run = () =>
    resume(
      {
        id: "j1",
        caseId: "c1",
        kind: "import",
        parameters: {
          kind: "chainsaw",
          storedName: STORED,
          sequence: 7,
          importedAt: "2026-09-21T12:00:00.000Z",
          minSeverity: null,
          streaming: false,
        },
        lastCheckpoint: undefined,
      },
      new AbortController().signal,
    );
  return { run, append, pushImportCheckpoint };
}

// logActivity is fire-and-forget, as on the live routes; let its append settle.
const flush = () => new Promise((r) => setTimeout(r, 20));

describe("import resume — activity log and undo step (#3866)", () => {
  it("logs an import activity entry and pushes an undo checkpoint for what the resume added", async () => {
    const { run, append, pushImportCheckpoint } = await harness(true);
    await run();
    await flush();
    const imports = append.mock.calls.map((c) => c[1]).filter((e) => e.category === "import");
    expect(imports).toHaveLength(1);
    expect(imports[0].action).toBe("import");
    expect(imports[0].detail).toContain(STORED);
    expect(imports[0].detail).toContain("+1 event(s)");
    expect(imports[0].detail).toContain("+1 IOC(s)");
    expect(imports[0].detail).toContain("resumed");
    expect(pushImportCheckpoint).toHaveBeenCalledTimes(1);
    const [caseId, before, label] = pushImportCheckpoint.mock.calls[0];
    expect(caseId).toBe("c1");
    expect(label).toBe(`chainsaw (${STORED})`);
    expect(before.forensicTimeline).toHaveLength(0); // the state when Resume was pressed
  });

  it("a resume that adds nothing still logs activity but pushes no undo step", async () => {
    const { run, append, pushImportCheckpoint } = await harness(false);
    await run();
    await flush();
    const imports = append.mock.calls.map((c) => c[1]).filter((e) => e.category === "import");
    expect(imports).toHaveLength(1);
    expect(imports[0].detail).toContain("+0 event(s)");
    expect(pushImportCheckpoint).not.toHaveBeenCalled();
  });
});
