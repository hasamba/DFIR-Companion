// #4043 — a derived sign-in row keeps one id in both records. When a later import rebuilds it, the
// super-timeline copy says what the forensic row says, whatever the order or batching of the files.
// Through the real M365 import and the real settle.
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
const ACCOUNT = "user-a@example.com";
const BAD = "203.0.113.7";
const OTHER = "198.51.100.20";
const BASE = Date.parse("2026-06-01T10:00:00Z");
const PREFIX = "Sign-in after failures";

let seq = 0;
const iso = (at: number): string => new Date(BASE + at * 60_000).toISOString();
function signIn(at: number, errorCode: number, ip = BAD, over: Record<string, unknown> = {}) {
  return {
    id: `00000000-0000-4000-9000-${String(++seq).padStart(12, "0")}`,
    createdDateTime: iso(at),
    userPrincipalName: ACCOUNT,
    appDisplayName: "Microsoft Azure CLI",
    ipAddress: ip,
    userAgent: "Mozilla/5.0",
    isInteractive: true,
    resourceTenantId: TENANT,
    status: { errorCode },
    ...over,
  };
}
const wrong = (at: number) => signIn(at, 50126);
// File 1: 10 failures, then the success. File 2: 11 earlier failures from the same address.
const later = () => [...Array.from({ length: 10 }, (_, i) => wrong(100 + i)), signIn(120, 0, OTHER)];
const earlier = () => Array.from({ length: 11 }, (_, i) => wrong(i));

async function harness() {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-restate-")));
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
  let n = 0;
  // One import section: every file merged, then ONE settle — a single upload or a batch.
  const importFiles = async (...files: unknown[][]): Promise<void> => {
    const before = await stateStore.load("c1");
    const baseline = await captureImportBaseline(stateStore, "c1");
    try {
      for (const file of files) {
        const id = `m${++n}`;
        await pipeline.importM365("c1", JSON.stringify(file), {
          label: `${id}.json`,
          idPrefix: id,
          importedAt: "2026-06-03T00:00:00Z",
        });
      }
      await settleForensicImport(
        { stateStore, superTimelineStore, autoTagImported: async () => {} },
        "c1",
        baseline,
      );
    } finally {
      await releaseImportBaseline(stateStore, baseline);
    }
    const checkpoint = deltaCheckpoint(`import ${n}`, iso(0), before, await stateStore.load("c1"));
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
        importLock: { runExclusive: <T>(_c: string, fn: () => Promise<T>) => fn() },
        runStateExclusive: <T>(_c: string, fn: () => Promise<T>) => fn(),
      },
      "c1",
      s,
    );
  /** The one derived row, as each record holds it. */
  const rows = async (prefix = PREFIX) => {
    const found = (await stateStore.load("c1")).forensicTimeline.filter((e) =>
      e.description.startsWith(prefix),
    );
    expect(found).toHaveLength(1);
    return { forensic: found[0], copy: await superTimelineStore.get("c1", found[0].id) };
  };
  return { importFiles, rows, step };
}

const shown = (e: ForensicEvent | null) =>
  e && { id: e.id, timestamp: e.timestamp, description: e.description, count: e.count };
const FINAL = `21 failed sign-ins from ${BAD} between ${iso(0)} and ${iso(109)}`;

describe("a rebuilt derived sign-in row reads the same in both records (#4043)", () => {
  it("earlier failures imported later: both copies take the new count and window", async () => {
    const h = await harness();
    await h.importFiles(later());
    expect((await h.rows()).copy?.description).toContain("10 failed sign-ins");
    await h.importFiles(earlier());
    const { forensic, copy } = await h.rows();
    expect(forensic.description).toContain(FINAL);
    expect(shown(copy)).toEqual(shown(forensic));
    expect(copy?.severity).toBe("High");
  });

  it("the opposite order, and one batch, give the same final row", async () => {
    const [a, b, c] = [await harness(), await harness(), await harness()];
    await a.importFiles(later());
    await a.importFiles(earlier());
    await b.importFiles(earlier());
    await b.importFiles(later());
    await c.importFiles(later(), earlier());
    const all = [await a.rows(), await b.rows(), await c.rows()];
    for (const r of all) {
      expect(r.forensic.description).toContain(FINAL);
      expect(shown(r.copy)).toEqual(shown(r.forensic));
      expect(shown(r.forensic)).toEqual(shown(all[0].forensic));
    }
  });

  it("undo puts both copies back, redo brings both forward", async () => {
    const h = await harness();
    await h.importFiles(later());
    await h.importFiles(earlier());
    const undone = await h.step(applyUndo);
    expect(undone.superChanged).toBe(true);
    let r = await h.rows();
    expect(r.forensic.description).toContain("10 failed sign-ins");
    expect(shown(r.copy)).toEqual(shown(r.forensic));
    await h.step(applyRedo);
    r = await h.rows();
    expect(r.forensic.description).toContain(FINAL);
    expect(shown(r.copy)).toEqual(shown(r.forensic));
  });

  it("undo then a fuller re-import: the copy the undo left behind is rewritten", async () => {
    const h = await harness();
    await h.importFiles(later());
    await h.step(applyUndo);
    await h.importFiles(later(), earlier());
    const { forensic, copy } = await h.rows();
    expect(shown(copy)).toEqual(shown(forensic));
  });
});

// The same id-keeping rebuild: MFA fatigue (#2306) and MFA skipped through a trusted location (#4011).
describe("the other derived sign-in rows are restated too (#4043)", () => {
  const denied = (at: number) =>
    signIn(at, 500121, BAD, {
      status: { errorCode: 500121, additionalDetails: "MFA denied; user declined the authentication" },
    });
  // A trusted named location holding OTHER, so a no-MFA success from it after a block is a skip.
  const location = () => ({
    id: "Directory_1",
    activityDisplayName: "Add named location",
    activityDateTime: iso(-60),
    result: "success",
    category: "Policy",
    initiatedBy: { user: { id: "u-admin", userPrincipalName: "admin@example.com", ipAddress: BAD } },
    targetResources: [
      {
        id: "00000000-0000-4000-8000-0000000000c1",
        displayName: "branch egress",
        type: "Policy",
        modifiedProperties: [
          {
            displayName: "NamedLocation",
            oldValue: null,
            newValue: JSON.stringify({
              id: "00000000-0000-4000-8000-0000000000c1",
              displayName: "branch egress",
              ipRanges: [{ cidrAddress: `${OTHER}/32` }],
              isTrusted: true,
            }),
          },
        ],
      },
    ],
  });

  it("MFA fatigue: an earlier prompt imported later is counted in both copies", async () => {
    const h = await harness();
    await h.importFiles([denied(10), denied(11), denied(12), signIn(14, 0, OTHER)]);
    await h.importFiles([denied(8)]);
    const { forensic, copy } = await h.rows("Possible MFA fatigue");
    expect(forensic.description).toContain("4 rejected or timed-out MFA prompts");
    expect(shown(copy)).toEqual(shown(forensic));
  });

  it("MFA skip: a later block imported afterwards is named in both copies", async () => {
    const h = await harness();
    await h.importFiles([location(), signIn(0, 50079), signIn(60, 0, OTHER)]);
    await h.importFiles([signIn(30, 50079)]);
    const { forensic, copy } = await h.rows("MFA skipped through a trusted location");
    expect(forensic.description).toContain(`at ${iso(30)}`);
    expect(shown(copy)).toEqual(shown(forensic));
  });
});
