// #4051 — an import that is resumed or recovered teaches the case a named location or a caller name
// like any other: the older rows are labelled too, in both records. Through the real M365 import and
// the real resume handler / recovery. All values are synthetic.
import { describe, it, expect, vi } from "vitest";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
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

const TENANT = "00000000-0000-4000-8000-00000000000a";
const LOC = "00000000-0000-4000-8000-0000000000c1";
const INSIDE = "203.0.113.20";
const LABEL = `${INSIDE} (trusted named location "branch egress")`;
const PRINCIPAL = "00000000-0000-4000-8000-0000000000d1";
const STORED = "0009_locations.json";
const day = (hhmm: string) => `2026-06-01T${hhmm}:00Z`;

const signIn = (n: number, at: string, over: Record<string, unknown> = {}) => ({
  id: `00000000-0000-4000-9000-${String(n).padStart(12, "0")}`,
  createdDateTime: at,
  userPrincipalName: "adm.user@example.com",
  appDisplayName: "Azure Portal",
  ipAddress: INSIDE,
  resourceTenantId: TENANT,
  homeTenantId: TENANT,
  status: { errorCode: 0 },
  ...over,
});
const SIGN_INS = [
  signIn(1, day("22:59"), { riskLevelDuringSignIn: "medium" }),
  signIn(2, day("23:10"), { appDisplayName: "Office 365" }),
];
const LOCATION = [
  {
    id: "Directory_1",
    activityDisplayName: "Add named location",
    activityDateTime: day("17:21"),
    result: "success",
    category: "Policy",
    initiatedBy: { user: { id: "u-admin", userPrincipalName: "admin@example.com" } },
    targetResources: [
      {
        id: LOC,
        displayName: "branch egress",
        type: "Policy",
        modifiedProperties: [
          {
            displayName: "NamedLocation",
            oldValue: null,
            newValue: JSON.stringify({
              id: LOC,
              displayName: "branch egress",
              ipRanges: [{ cidrAddress: `${INSIDE}/32` }],
              isTrusted: true,
            }),
          },
        ],
      },
    ],
  },
];

async function harness() {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-locresume-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const pipeline = new AnalysisPipeline({
    stateStore,
    superTimelineStore,
    authObservationStore: new AuthObservationStore(cases, 168),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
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
  const merge = (records: unknown[], label: string, idPrefix: string) =>
    pipeline.importM365("c1", JSON.stringify(records), {
      label,
      idPrefix,
      importedAt: "2026-06-03T00:00:00Z",
    });
  // A whole, uninterrupted import.
  const run = async (records: unknown[]): Promise<void> => {
    const baseline = await captureImportBaseline(stateStore, "c1");
    try {
      await merge(records, "0001_signins.json", "1");
      await settleForensicImport(settleDeps, "c1", baseline);
    } finally {
      await releaseImportBaseline(stateStore, baseline);
    }
  };

  await mkdir(cases.importsDir("c1"), { recursive: true });
  await writeFile(join(cases.importsDir("c1"), STORED), JSON.stringify(LOCATION), "utf8");
  const checkpoints: InvestigationState[] = [];
  const resume = async (dispatch: () => Promise<unknown>): Promise<void> => {
    let handler: ((job: unknown, signal: AbortSignal) => Promise<unknown>) | undefined;
    const ctx = {
      store: cases,
      importLock: new ImportLock(),
      options: {
        pipeline,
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
          kind: "m365",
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
  const forensic = async () =>
    (await stateStore.load("c1")).forensicTimeline.filter((e) => e.description.startsWith("Entra sign-in"));
  const copies = async () => {
    const out: ForensicEvent[] = [];
    for await (const batch of superTimelineStore.eventBatches("c1")) out.push(...batch);
    return out.filter((e) => e.description.startsWith("Entra sign-in"));
  };
  const expectAllLabelled = async () => {
    expect(await forensic()).toHaveLength(1);
    expect(await copies()).toHaveLength(2);
    for (const e of [...(await forensic()), ...(await copies())]) expect(e.description).toContain(LABEL);
  };
  return {
    stateStore,
    superTimelineStore,
    settleDeps,
    merge,
    run,
    resume,
    checkpoints,
    forensic,
    copies,
    expectAllLabelled,
  };
}

describe("resumed and recovered imports label the older rows (#4051)", () => {
  it("labels both records when the import stopped before it saved anything", async () => {
    const h = await harness();
    await h.run(SIGN_INS);
    await h.resume(() => h.merge(LOCATION, STORED, "9"));
    await h.expectAllLabelled();
  });

  it("labels both records when the location was saved before the stop, and Undo keeps the labels", async () => {
    const h = await harness();
    await h.run(SIGN_INS);
    await h.merge(LOCATION, STORED, "9"); // the interrupted attempt: merged, never settled
    await h.resume(() => h.merge(LOCATION, STORED, "9"));
    await h.expectAllLabelled();
  });

  it("labels both records when a failed settle is recovered", async () => {
    const h = await harness();
    await h.run(SIGN_INS);
    await h.merge(LOCATION, STORED, "9");
    await recoverImportRows(recoveryDepsFromSettle(h.settleDeps), {
      caseId: "c1",
      storedNames: [STORED],
      tag: "import",
      cause: "whose settle failed",
    });
    await h.expectAllLabelled();
  });

  it("labels both records at the start-up re-grade", async () => {
    const h = await harness();
    await h.run(SIGN_INS);
    const baseline = await captureImportBaseline(h.stateStore, "c1", { markGrade: true });
    await h.merge(LOCATION, STORED, "9"); // the server stops here: the rows keep the grade mark
    await releaseImportBaseline(h.stateStore, baseline);
    await regradePendingRows(recoveryDepsFromSettle(h.settleDeps), "c1");
    await h.expectAllLabelled();
  });

  it("labels the resumed file's own sign-ins in both records", async () => {
    const h = await harness();
    await h.resume(() => h.merge([...SIGN_INS, ...LOCATION], STORED, "9"));
    await h.expectAllLabelled();
  });

  it("keeps one copy per sign-in at the start-up re-grade", async () => {
    const h = await harness();
    await h.run(SIGN_INS);
    const baseline = await captureImportBaseline(h.stateStore, "c1", { markGrade: true });
    await h.merge([...SIGN_INS, ...LOCATION], STORED, "9");
    await releaseImportBaseline(h.stateStore, baseline);
    await regradePendingRows(recoveryDepsFromSettle(h.settleDeps), "c1");
    await h.expectAllLabelled();
  });

  it("keeps one copy per sign-in when the recovered import carries them again", async () => {
    const h = await harness();
    await h.run(SIGN_INS);
    await h.merge([...SIGN_INS, ...LOCATION], STORED, "9");
    await recoverImportRows(recoveryDepsFromSettle(h.settleDeps), {
      caseId: "c1",
      storedNames: [STORED],
      tag: "import",
      cause: "whose settle failed",
    });
    await h.expectAllLabelled();
  });

  it("labels both records when the settle failed after grading", async () => {
    const h = await harness();
    await h.run(SIGN_INS);
    const baseline = await captureImportBaseline(h.stateStore, "c1");
    await h.merge(LOCATION, STORED, "9");
    let demoted = false;
    let failed = false;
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
    const target = { caseId: "c1", storedNames: [STORED], tag: "import" };
    await expect(settleImportOrRecoverThenThrow(deps, target, baseline)).rejects.toThrow("disk full");
    await releaseImportBaseline(h.stateStore, baseline);
    await h.expectAllLabelled();
  });

  const azureRow: ForensicEvent = {
    id: "az1",
    timestamp: day("12:00"),
    description: `Azure Microsoft.Compute/virtualMachines/write by ${PRINCIPAL}`,
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: ["0001_activity.json"],
    sources: ["Azure Activity"],
  };
  const seed = async (h: Awaited<ReturnType<typeof harness>>, rows: ForensicEvent[]) => {
    const state = await h.stateStore.load("c1");
    await h.stateStore.save({ ...state, forensicTimeline: rows });
  };
  const learn = async (h: Awaited<ReturnType<typeof harness>>) => {
    const s = await h.stateStore.load("c1");
    await h.stateStore.save({ ...s, principalNames: [{ id: PRINCIPAL, names: ["deploy-app"] }] });
  };
  const NAMED = `${PRINCIPAL} (deploy-app)`;

  it("names the caller on older Azure rows when the name was learned by a resumed import", async () => {
    const h = await harness();
    await seed(h, [azureRow]);
    await h.resume(() => learn(h));
    expect((await h.stateStore.load("c1")).forensicTimeline[0].description).toContain(NAMED);
    expect(h.checkpoints).toHaveLength(1);
  });

  it("keeps the raw caller id in the super-timeline when the resume's first copy fails", async () => {
    const h = await harness();
    const append = vi.spyOn(h.superTimelineStore, "appendReporting").mockRejectedValueOnce(new Error("full"));
    await h.resume(async () => {
      await seed(h, [{ ...azureRow, severity: "Info", sourceScreenshots: [STORED] }]);
      await learn(h);
    });
    expect(append).toHaveBeenCalled();
    const copy = await h.superTimelineStore.get("c1", azureRow.id);
    expect(copy?.description).toBe(azureRow.description);
  });

  it("does not count a name saved before the stop as something the resume changed", async () => {
    const h = await harness();
    await seed(h, [azureRow]);
    await learn(h);
    await h.resume(async () => {});
    expect((await h.stateStore.load("c1")).forensicTimeline[0].description).toContain(NAMED);
    expect(h.checkpoints).toHaveLength(0);
  });

  it("keeps an Undo step for a resume that only taught a name", async () => {
    const h = await harness();
    await h.resume(() => learn(h));
    expect(h.checkpoints).toHaveLength(1);
  });
});
