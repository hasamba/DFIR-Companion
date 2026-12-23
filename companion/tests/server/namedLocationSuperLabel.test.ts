// #4049 — a named location imported AFTER the sign-ins labels the forensic rows and their
// super-timeline copies alike, and Undo/Redo of that import keeps both records in step.
// Through the real M365 import and the real settle. All values are synthetic.
import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { captureImportBaseline, releaseImportBaseline } from "../../src/analysis/importBaseline.js";
import { settleForensicImport } from "../../src/routes/importSettle.js";
import { relabelSuperCopies } from "../../src/routes/importSettleRelabelSuper.js";
import {
  applyRedo,
  applyUndo,
  deltaCheckpoint,
  ImportUndoStore,
  pushCheckpoint,
  runUndoStep,
} from "../../src/analysis/importUndo.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const TENANT = "00000000-0000-4000-8000-00000000000a";
const LOC = "00000000-0000-4000-8000-0000000000c1";
const INSIDE = "203.0.113.20";
const LABEL = `${INSIDE} (trusted named location "branch egress")`;
const day = (hhmm: string) => `2026-06-01T${hhmm}:00Z`;

let seq = 0;
function signIn(at: string, over: Record<string, unknown> = {}) {
  return {
    id: `00000000-0000-4000-9000-${String(++seq).padStart(12, "0")}`,
    createdDateTime: at,
    userPrincipalName: "adm.user@example.com",
    appDisplayName: "Azure Portal",
    ipAddress: INSIDE,
    resourceTenantId: TENANT,
    homeTenantId: TENANT,
    status: { errorCode: 0 },
    ...over,
  };
}
const risky = () => signIn(day("22:59"), { riskLevelDuringSignIn: "medium" });
const plain = () => signIn(day("23:10"), { appDisplayName: "Office 365" });

const addLocation = () => ({
  id: `Directory_${++seq}`,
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
});

async function harness() {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-locsuper-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const undoStore = new ImportUndoStore(cases);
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
  let n = 0;
  const run = async (records: unknown[]): Promise<void> => {
    const before = await stateStore.load("c1");
    const baseline = await captureImportBaseline(stateStore, "c1");
    try {
      const id = `u${++n}`;
      await pipeline.importM365("c1", JSON.stringify(records), {
        label: `${id}.json`,
        idPrefix: id,
        importedAt: "2026-06-03T00:00:00Z",
      });
      await settleForensicImport(
        { stateStore, superTimelineStore, autoTagImported: async () => {}, demoteForensic },
        "c1",
        baseline,
      );
    } finally {
      await releaseImportBaseline(stateStore, baseline);
    }
    const checkpoint = deltaCheckpoint(`import ${n}`, day("23:59"), before, await stateStore.load("c1"));
    await undoStore.mutate("c1", (stack) => ({
      stack: pushCheckpoint(stack, checkpoint),
      result: undefined,
    }));
  };
  const step = (s: typeof applyUndo) =>
    runUndoStep(
      {
        undoStore,
        stateStore,
        superTimeline: superTimelineStore,
        relabelSuper: (id, ledger) => relabelSuperCopies(superTimelineStore, id, ledger),
        importLock: { runExclusive: <T>(_c: string, fn: () => Promise<T>) => fn() },
        runStateExclusive: <T>(_c: string, fn: () => Promise<T>) => fn(),
      },
      "c1",
      s,
    );
  const forensic = async () =>
    (await stateStore.load("c1")).forensicTimeline.filter((e) => e.description.startsWith("Entra sign-in"));
  const copies = async () => {
    const out: ForensicEvent[] = [];
    for await (const batch of superTimelineStore.eventBatches("c1")) out.push(...batch);
    return out.filter((e) => e.description.startsWith("Entra sign-in"));
  };
  return { run, forensic, copies, step, superTimelineStore };
}

const textById = (rows: readonly ForensicEvent[]): Record<string, string> =>
  Object.fromEntries(rows.map((e) => [e.id, e.description]));

describe("a later named location reaches the super-timeline copies (#4049)", () => {
  it("labels the copy of a forensic row and the Info row kept only in the super-timeline", async () => {
    const h = await harness();
    await h.run([risky(), plain()]);
    expect(await h.forensic()).toHaveLength(1);
    const before = textById(await h.copies());
    expect(Object.keys(before)).toHaveLength(2);
    for (const text of Object.values(before)) expect(text).not.toContain("named location");

    await h.run([addLocation()]);

    expect((await h.forensic())[0].description).toContain(LABEL);
    const after = textById(await h.copies());
    expect(Object.keys(after).sort()).toEqual(Object.keys(before).sort());
    for (const [id, text] of Object.entries(after)) {
      expect(text).toContain(LABEL);
      expect(text.startsWith(before[id])).toBe(true);
    }
  });

  it("leaves a sign-in dated before the location existed", async () => {
    const h = await harness();
    await h.run([signIn(day("09:00"), { riskLevelDuringSignIn: "medium" })]);
    await h.run([addLocation()]);
    const [copy] = await h.copies();
    expect(copy.description).not.toContain("named location");
  });

  it("keeps one copy when the sign-ins are uploaded again with the location", async () => {
    const h = await harness();
    const records = [risky(), plain()];
    await h.run(records);
    await h.run([...records, addLocation()]);
    expect(await h.copies()).toHaveLength(2);
    for (const e of await h.copies()) expect(e.description).toContain(LABEL);
  });

  it("takes the labels off on Undo and puts them back on Redo", async () => {
    const h = await harness();
    await h.run([risky(), plain()]);
    const before = textById(await h.copies());
    await h.run([addLocation()]);
    const labelled = textById(await h.copies());

    expect((await h.step(applyUndo)).superChanged).toBe(true);
    expect(textById(await h.copies())).toEqual(before);

    expect((await h.step(applyRedo)).superChanged).toBe(true);
    expect(textById(await h.copies())).toEqual(labelled);
  });

  it("does not rewrite a row that never went through an import settle", async () => {
    const h = await harness();
    await h.run([risky()]);
    const [copy] = await h.copies();
    const direct = { ...copy, id: "bulk-1", importBatchId: undefined, timestamp: day("23:30") };
    await h.superTimelineStore.append("c1", [direct]);
    await h.run([addLocation()]);
    expect((await h.superTimelineStore.get("c1", "bulk-1"))?.description).toBe(direct.description);
    expect((await h.superTimelineStore.get("c1", copy.id))?.description).toContain(LABEL);
  });

  it("reports a failed rewrite as a possible change and does not throw", async () => {
    const h = await harness();
    await h.run([risky()]);
    const failing = {
      eventBatches: (id: string) => h.superTimelineStore.eventBatches(id),
      rehome: async (): Promise<number> => {
        throw new Error("disk full");
      },
    };
    const ledger = {
      namedLocations: [
        {
          key: LOC,
          at: day("17:21"),
          before: null,
          after: { name: "branch egress", trusted: true, cidrs: [`${INSIDE}/32`] },
        },
      ],
    };
    await expect(relabelSuperCopies(failing, "c1", ledger)).resolves.toBe(true);
  });
});
