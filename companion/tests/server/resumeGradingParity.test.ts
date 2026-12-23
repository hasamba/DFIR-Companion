// #4072 — a resumed import grades and flags its rows the same way an uninterrupted one does. The same
// synthetic rows go once through the live settle and once through the real resume handler.
import { describe, it, expect } from "vitest";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { captureImportBaseline, releaseImportBaseline } from "../../src/analysis/importBaseline.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { registerHuntSettle } from "../../src/analysis/huntSettleHook.js";
import { engineBootOf } from "../../src/analysis/defenderEngineBoot.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { settleForensicImport } from "../../src/routes/importSettle.js";
import { recoveryDepsFromSettle } from "../../src/routes/importRowRecovery.js";
import { registerImportResumeHandler } from "../../src/routes/importRecovery.js";
import { regradePendingRows } from "../../src/composition/ungradedRecovery.js";
import type { RouteContext } from "../../src/routes/context.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { HostRenameRecord } from "../../src/analysis/hostRenameRecord.js";

const STORED = "0009_rows.json";
const HOST = "LAB-PC01";

const ev = (id: string, timestamp: string, extra: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp,
  description: `row ${id}`,
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [STORED],
  asset: HOST,
  ...extra,
});

// Lab setup (#1946): a file copied in through a hypervisor drag-and-drop folder.
const LAB_ROWS = [
  ev("dnd", "2026-09-30T13:00:00Z", {
    path: "c:\\staging\\vmware-lab\\vmwarednd\\abc\\x.ps1",
    severity: "High",
  }),
];

// Build time (#1529): provisioning markers on a renamed host.
const RENAMES: HostRenameRecord[] = [
  { formerName: "WIN-TEMPNAME01", currentName: HOST, until: "2025-12-05T03:11:54.000Z", basis: "collector" },
];
const BUILD_ROWS = [
  ev("m1", "2025-12-05T02:43:39Z", { path: "c:\\programdata\\chocolatey\\tools\\7z.exe", severity: "Low" }),
  ev("m2", "2025-12-05T02:50:00Z", { description: "ran C:\\vagrant\\provision.ps1", severity: "Info" }),
  ev("fw", "2025-12-05T02:55:00Z", {
    description: "A firewall rule was deleted (EID 2052)",
    severity: "High",
  }),
  ev("m3", "2025-12-05T03:02:24Z", { description: "choco install git" }),
];

// Defender engine start-up (#2084).
const ENGINE = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe";
const KEY = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring";
const BOOT_ROWS = [
  ev("boot", "2026-10-05T12:00:00Z", {
    severity: "Info",
    description: `Windows System Event log service started (EID 6005) @ ${HOST}`,
    canonical: { event: { category: "other", type: "boot" } } as ForensicEvent["canonical"],
  }),
  ev("rtp", "2026-10-05T12:03:00Z", {
    severity: "Low",
    path: ENGINE,
    description: `Sysmon Registry value set (EID 13) - Image=${ENGINE} - TargetObject=${KEY} @ ${HOST}`,
    canonical: {
      event: { category: "registry", type: "event" },
      registry: { key: KEY, valueData: "DWORD (0x00000001)" },
    } as ForensicEvent["canonical"],
  }),
];

// Look-alike account (#1971).
const win = (eid: number, data: Record<string, string>) => ({
  _index: "win",
  _type: "winevtx",
  _source: {
    "@timestamp": "2026-08-26T13:50:08.000Z",
    log_name: "Security",
    computer_name: HOST,
    event_id: eid,
    event_data: data,
  },
});
const ACCOUNT_ROWS = parseSiemExport(
  JSON.stringify({
    data: [
      win(4624, { TargetUserName: "svc-backup", TargetDomainName: "CORP", LogonType: "3" }),
      win(4720, {
        TargetUserName: "svc-backupl",
        TargetDomainName: "CORP",
        SubjectUserName: "operator",
        SubjectDomainName: "CORP",
      }),
    ],
  }),
).events.map((e, i) => ev(`acct${i}`, e.timestamp, { ...e, id: `acct${i}`, sourceScreenshots: [STORED] }));

// Deletion handle (#3920).
const handleRow = (id: string, type: string, at: string, mask?: string): ForensicEvent =>
  ev(id, at, {
    description: `${type} ${id}`,
    severity: type === "access" ? "Low" : "Info",
    canonical: {
      event: { category: "file", type },
      process: { pid: 420 },
      authentication: { sessionId: "0x5a3c1" },
      file: { access: { rights: [], classes: [], handleId: "0x2c4", ...(mask ? { mask } : {}) } },
    } as unknown as ForensicEvent["canonical"],
  });
const HANDLE_ROWS = [
  handleRow("open", "handle-request", "2026-06-01T09:10:00.000Z"),
  handleRow("del-access", "access", "2026-06-01T09:10:00.100Z", "0x10000"),
  handleRow("deleted", "object-deleted", "2026-06-01T09:10:00.200Z"),
];

async function harness(renames: HostRenameRecord[] = []) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-resumegrade-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  await stateStore.save({ ...(await stateStore.load("c1")), hostRenames: renames });
  const huntSaw: string[] = [];
  registerHuntSettle(stateStore, async (_caseId, added) => {
    huntSaw.push(...added.map((e) => e.id));
    return 0;
  });
  const demoteForensic = async (id: string): Promise<ForensicEvent[]> => {
    const state = await stateStore.load(id);
    const gone = state.forensicTimeline.filter((e) => e.severity === "Info");
    await stateStore.save({
      ...state,
      forensicTimeline: state.forensicTimeline.filter((e) => e.severity !== "Info"),
    });
    return gone;
  };
  const settleDeps = { stateStore, superTimelineStore, autoTagImported: async () => {}, demoteForensic };
  // The importer: inserts the file's rows the forensic timeline does not hold yet.
  const merge = async (rows: ForensicEvent[]): Promise<void> => {
    const state = await stateStore.load("c1");
    const held = new Set(state.forensicTimeline.map((e) => e.id));
    await stateStore.save({
      ...state,
      forensicTimeline: [...state.forensicTimeline, ...rows.filter((e) => !held.has(e.id))],
    });
  };
  const run = async (rows: ForensicEvent[]): Promise<void> => {
    const baseline = await captureImportBaseline(stateStore, "c1");
    try {
      await merge(rows);
      await settleForensicImport(settleDeps, "c1", baseline);
    } finally {
      await releaseImportBaseline(stateStore, baseline);
    }
  };
  await mkdir(cases.importsDir("c1"), { recursive: true });
  await writeFile(join(cases.importsDir("c1"), STORED), "[]", "utf8");
  const resume = async (rows: ForensicEvent[]): Promise<void> => {
    let handler: ((job: unknown, signal: AbortSignal) => Promise<unknown>) | undefined;
    const ctx = {
      store: cases,
      importLock: new ImportLock(),
      options: {
        pipeline: {},
        stateStore,
        superTimelineStore,
        jobManager: {
          registerResumeHandler: (_k: string, h: typeof handler) => {
            handler = h;
          },
          checkpoint: async () => {},
          progress: () => {},
          warn: async () => {},
        },
      },
      dispatchImport: async () => merge(rows),
      pushImportCheckpoint: async () => {},
      demoteForensicForCase: async (id: string) => {
        await superTimelineStore.append(id, await demoteForensic(id));
        return stateStore.load(id);
      },
      applyWhitelistToCase: async () => ({ added: 0 }),
      applyNsrlToCase: async () => ({ added: 0 }),
      applyDeobfuscationToCase: async () => ({ added: 0 }),
      recordImportFailure: () => {},
      resynthesizeInBackground: () => {},
      serverLogger: { info: () => {}, warn: () => {}, debug: () => {}, error: () => {} },
    } as unknown as RouteContext;
    registerImportResumeHandler(ctx);
    await handler!(
      {
        id: "j1",
        caseId: "c1",
        kind: "import",
        parameters: {
          kind: "siem",
          storedName: STORED,
          sequence: 9,
          importedAt: "2026-06-03T00:00:00Z",
          minSeverity: null,
          streaming: false,
        },
        lastCheckpoint: undefined,
      },
      new AbortController().signal,
    );
  };
  // Everything a grading step writes on a row; when and by which batch it arrived differ by design.
  const graded = async () =>
    (await stateStore.load("c1")).forensicTimeline
      .map(({ importedAt: _at, importBatchId: _batch, ...e }) => e)
      .sort((a, b) => a.id.localeCompare(b.id));
  const byId = async () => new Map((await graded()).map((e) => [e.id, e]));
  return { stateStore, settleDeps, merge, run, resume, graded, byId, huntSaw };
}

/** The same rows through the live settle and through a resume. */
async function both(rows: ForensicEvent[], renames: HostRenameRecord[] = []) {
  const live = await harness(renames);
  await live.run(rows);
  const resumed = await harness(renames);
  await resumed.resume(rows);
  return { live, resumed };
}

describe("a resumed import grades like an uninterrupted one (#4072)", () => {
  it("caps a file copied in through a hypervisor shared folder", async () => {
    const { live, resumed } = await both(LAB_ROWS);
    expect((await resumed.byId()).get("dnd")?.severity).toBe("Medium");
    expect(await resumed.graded()).toEqual(await live.graded());
  });

  it("caps rows inside a host build window", async () => {
    const { live, resumed } = await both(BUILD_ROWS, RENAMES);
    expect((await resumed.byId()).get("fw")?.severity).not.toBe("High");
    expect(await resumed.graded()).toEqual(await live.graded());
  });

  it("records the Defender engine start-up from the Info boot row", async () => {
    const { live, resumed } = await both(BOOT_ROWS);
    const row = (await resumed.byId()).get("rtp") as ForensicEvent;
    expect(engineBootOf(row)?.bootAt).toBe("2026-10-05T12:00:00.000Z");
    expect(await resumed.graded()).toEqual(await live.graded());
  });

  it("flags a look-alike account", async () => {
    const { live, resumed } = await both(ACCOUNT_ROWS);
    expect([...(await resumed.byId()).values()].some((e) => e.description.includes("[look-alike"))).toBe(
      true,
    );
    expect(await resumed.graded()).toEqual(await live.graded());
  });

  it("keeps a deletion's handle rows", async () => {
    const { live, resumed } = await both(HANDLE_ROWS);
    expect((await resumed.byId()).get("open")?.severity).toBe("Low");
    expect((await resumed.byId()).get("deleted")?.severity).toBe("Low");
    expect(await resumed.graded()).toEqual(await live.graded());
  });

  it("hands the resumed rows to the hunt summary", async () => {
    const { live, resumed } = await both(HANDLE_ROWS);
    expect(live.huntSaw.sort()).toEqual(["del-access", "deleted", "open"]);
    expect(resumed.huntSaw.sort()).toEqual(live.huntSaw);
  });

  it("grades rows the interrupted attempt had already stamped", async () => {
    const h = await harness();
    const stamp = { importedAt: "2026-06-03T00:00:00.000Z", importBatchId: "batch-first" };
    await h.merge(LAB_ROWS.map((e) => ({ ...e, ...stamp })));
    await h.resume(LAB_ROWS);
    expect((await h.byId()).get("dnd")?.severity).toBe("Medium");
  });

  it("raises the handle rows when the start-up re-grade ran first and the resume reads the file again", async () => {
    const h = await harness();
    const baseline = await captureImportBaseline(h.stateStore, "c1", { markGrade: true });
    await h.merge(HANDLE_ROWS); // the server stops here
    await releaseImportBaseline(h.stateStore, baseline);
    await regradePendingRows(recoveryDepsFromSettle(h.settleDeps), "c1");
    await h.resume(HANDLE_ROWS);
    expect((await h.byId()).get("open")?.severity).toBe("Low");
    expect((await h.byId()).get("deleted")?.severity).toBe("Low");
  });

  it("leaves an older import's account and lab rows alone when the resumed file adds nothing to them", async () => {
    const h = await harness();
    const older = [...LAB_ROWS, ...ACCOUNT_ROWS].map((e) => ({ ...e, sourceScreenshots: ["0001_old.json"] }));
    await h.merge(older);
    const before = await h.graded();
    await h.resume([]);
    expect(await h.graded()).toEqual(before);
    expect(h.huntSaw).toEqual([]);
  });
});
