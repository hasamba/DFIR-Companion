// #4073 — an import that is resumed or recovered and teaches the case a hostname rename moves the rows
// the case already held to the current name, in both timelines, as a live import does. Through the
// real resume handler and recoveries. All values are synthetic.
import { describe, it, expect, vi } from "vitest";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { captureImportBaseline, releaseImportBaseline } from "../../src/analysis/importBaseline.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { settleForensicImport } from "../../src/routes/importSettle.js";
import {
  recoverImportRows,
  recoveryDepsFromSettle,
  settleImportOrRecoverThenThrow,
} from "../../src/routes/importRowRecovery.js";
import { registerImportResumeHandler } from "../../src/routes/importRecovery.js";
import { regradePendingRows } from "../../src/composition/ungradedRecovery.js";
import type { RouteContext } from "../../src/routes/context.js";
import type { ForensicEvent, InvestigationState } from "../../src/analysis/stateTypes.js";

const STORED = "0009_rename.json";
const at = (hhmm: string) => `2026-06-01T${hhmm}:00Z`;

const row = (id: string, over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: at("12:00"),
  description: `Logon ${id}`,
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: ["0001_first.json"],
  asset: "OLD-HOST",
  assetRecord: "OLD-HOST",
  ...over,
});
const OLDER = row("older");
const INFO = row("info-only", { severity: "Info" });

async function harness() {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-renresume-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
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
  const pipeline = {};
  await mkdir(cases.importsDir("c1"), { recursive: true });
  await writeFile(join(cases.importsDir("c1"), STORED), "[]", "utf8");

  // The case as an earlier import left it: one forensic row, its copy, and a row only in the raw record.
  await stateStore.save({ ...(await stateStore.load("c1")), forensicTimeline: [OLDER] });
  await superTimelineStore.append("c1", [OLDER, INFO]);

  /** What an import that carries the rename evidence saves: the ledger, and any rows of its own. */
  const learn = async (rows: ForensicEvent[] = []): Promise<void> => {
    const state = await stateStore.load("c1");
    await stateStore.save({
      ...state,
      hostRenames: [
        { formerName: "OLD-HOST", currentName: "NEW-HOST", until: at("23:59"), basis: "analyst" },
      ],
      forensicTimeline: [...state.forensicTimeline, ...rows],
    });
  };
  const checkpoints: InvestigationState[] = [];
  const resume = async (dispatch: () => Promise<unknown>, extra: object = {}): Promise<void> => {
    let handler: ((job: unknown, signal: AbortSignal) => Promise<unknown>) | undefined;
    const ctx = {
      store: cases,
      importLock: new ImportLock(),
      options: {
        pipeline,
        stateStore,
        superTimelineStore,
        ...extra,
        jobManager: {
          registerResumeHandler: (_k: string, h: typeof handler) => {
            handler = h;
          },
          checkpoint: async () => {},
          progress: () => {},
          warn: async () => {},
        },
      },
      dispatchImport: async () => dispatch(),
      pushImportCheckpoint: async (_c: string, before: InvestigationState) => {
        checkpoints.push(before);
      },
      demoteForensicForCase: async (id: string) => {
        // The real gate also copies what it removes, in case the earlier append failed.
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
          kind: "chainsaw",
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
  const forensic = async () => (await stateStore.load("c1")).forensicTimeline;
  const copies = async () => {
    const out: ForensicEvent[] = [];
    for await (const batch of superTimelineStore.eventBatches("c1")) out.push(...batch);
    return out;
  };
  const expectAllMoved = async (rows: { forensic: number; copies: number } = { forensic: 1, copies: 2 }) => {
    expect(await forensic()).toHaveLength(rows.forensic);
    expect(await copies()).toHaveLength(rows.copies);
    for (const e of [...(await forensic()), ...(await copies())]) expect(e.asset).toBe("NEW-HOST");
  };
  const target = { caseId: "c1", storedNames: [STORED], tag: "import" };
  return { stateStore, settleDeps, learn, resume, checkpoints, expectAllMoved, target };
}

describe("resumed and recovered imports move older rows to a renamed host (#4073)", () => {
  it("control: a live import moves them", async () => {
    const h = await harness();
    const baseline = await captureImportBaseline(h.stateStore, "c1");
    await h.learn();
    await settleForensicImport(h.settleDeps, "c1", baseline);
    await releaseImportBaseline(h.stateStore, baseline);
    await h.expectAllMoved();
  });

  it("moves them when the resume learns the rename, and keeps an Undo step", async () => {
    const h = await harness();
    await h.resume(() => h.learn());
    await h.expectAllMoved();
    expect(h.checkpoints).toHaveLength(1);
    expect(h.checkpoints[0].forensicTimeline[0].asset).toBe("OLD-HOST");
  });

  it("offers Undo for a live import whose rename moves only raw-record rows, once (#4085)", async () => {
    const h = await harness();
    await h.stateStore.save({ ...(await h.stateStore.load("c1")), forensicTimeline: [] });
    const teach = async () => {
      const baseline = await captureImportBaseline(h.stateStore, "c1");
      await h.learn([
        row("fresh", {
          severity: "Info",
          asset: "NEW-HOST",
          assetRecord: "NEW-HOST",
          sourceScreenshots: [STORED],
        }),
      ]);
      const settled = await settleForensicImport(h.settleDeps, "c1", baseline);
      await releaseImportBaseline(h.stateStore, baseline);
      return settled;
    };
    expect((await teach()).principalNamesChanged).toBe(true);
    // The case knows the rename now: the same evidence again teaches nothing.
    expect((await teach()).principalNamesChanged).toBeUndefined();
  });

  it("keeps an Undo step for a resume whose rename moves only raw-record rows (#4085)", async () => {
    const h = await harness();
    await h.stateStore.save({ ...(await h.stateStore.load("c1")), forensicTimeline: [] });
    await h.resume(() =>
      h.learn([
        row("fresh", {
          severity: "Info",
          asset: "NEW-HOST",
          assetRecord: "NEW-HOST",
          sourceScreenshots: [STORED],
        }),
      ]),
    );
    expect(h.checkpoints).toHaveLength(1);
  });

  it("moves them when the rename was saved before the stop", async () => {
    const h = await harness();
    await h.learn();
    await h.resume(async () => {});
    await h.expectAllMoved();
    expect(h.checkpoints).toHaveLength(0);
  });

  it("moves them when a failed settle is recovered", async () => {
    const h = await harness();
    await h.learn();
    await recoverImportRows(recoveryDepsFromSettle(h.settleDeps), {
      ...h.target,
      cause: "whose settle failed",
    });
    await h.expectAllMoved();
  });

  it("moves them when the settle failed after grading, before the copies were moved", async () => {
    const h = await harness();
    const baseline = await captureImportBaseline(h.stateStore, "c1");
    await h.learn();
    let demoted = false;
    let failed = false;
    const rehome = vi.spyOn(SuperTimelineStore.prototype, "rehome").mockRejectedValueOnce(new Error("full"));
    const deps = {
      ...h.settleDeps,
      demoteForensic: async (id: string) => {
        const gone = await h.settleDeps.demoteForensic(id);
        demoted = true;
        return gone;
      },
      runStateExclusive: async <T>(_c: string, fn: () => Promise<T>): Promise<T> => {
        // The first locked step after the grade marks are cleared: grading is complete by then.
        if (demoted && !failed && !new Error().stack?.includes("clearGradePending")) {
          failed = true;
          throw new Error("disk full");
        }
        return fn();
      },
    };
    await expect(settleImportOrRecoverThenThrow(deps, h.target, baseline)).rejects.toThrow("disk full");
    await releaseImportBaseline(h.stateStore, baseline);
    rehome.mockRestore();
    await h.expectAllMoved();
  });

  it("moves them at the start-up re-grade", async () => {
    const h = await harness();
    const baseline = await captureImportBaseline(h.stateStore, "c1", { markGrade: true });
    await h.learn([row("new", { sourceScreenshots: [STORED], gradePending: true })]);
    await releaseImportBaseline(h.stateStore, baseline);
    await regradePendingRows(recoveryDepsFromSettle(h.settleDeps), "c1");
    await h.expectAllMoved({ forensic: 2, copies: 3 });
  });

  it("keeps one copy when the resumed file carries an older row again under a new id", async () => {
    const h = await harness();
    await h.resume(() => h.learn([{ ...OLDER, id: "again", sourceScreenshots: [STORED] }]));
    await h.expectAllMoved({ forensic: 2, copies: 2 });
  });
});
