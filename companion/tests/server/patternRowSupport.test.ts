// #4048 — a derived sign-in row that later evidence no longer supports is KEPT, with a note saying why,
// the same in the forensic timeline and the super-timeline copy. Through the real M365 import and settle.
import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { parseLoginEvent } from "../../src/analysis/loginGraph.js";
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

const TENANT = "00000000-0000-4000-8000-00000000000a";
const ACCOUNT = "user-a@example.com";
const BAD = "203.0.113.7";
const OTHER = "198.51.100.20";
const INSIDE = "198.51.100.77";
const BASE = Date.parse("2026-06-10T10:00:00Z");
const NOTE = "[later evidence: no longer supported — ";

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
// Three failures from BAD, then a success from OTHER.
const takeover = () => [wrong(0), wrong(1), wrong(2), signIn(20, 0, OTHER)];
// The owner had signed in from OTHER with the same client shortly before the failures.
const ownerEarlier = () => [signIn(-60, 0, OTHER)];

async function harness(retentionHours = 168, demotes = false) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-support-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const undoStore = new ImportUndoStore(cases);
  const authObservationStore = new AuthObservationStore(cases, retentionHours);
  /** The store prunes at most hourly (wall clock): let the next import prune again. */
  const forgetPruned = () =>
    (authObservationStore as unknown as { lastPrunedAtMs: Map<string, number> }).lastPrunedAtMs.clear();
  const pipeline = new AnalysisPipeline({
    stateStore,
    superTimelineStore,
    authObservationStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  let n = 0;
  const demoteForensic = async () => {
    const rows = await stateStore.forensicRowsOutsideSeverities("c1", ["Critical", "High", "Medium", "Low"]);
    await stateStore.deleteForensicRows(
      "c1",
      rows.map((r) => r.rowId),
    );
    return rows.map((r) => r.event);
  };
  const importFiles = async (...files: unknown[][]) => {
    const before = await stateStore.load("c1");
    const baseline = await captureImportBaseline(stateStore, "c1");
    let settled;
    try {
      for (const file of files) {
        const id = `m${++n}`;
        await pipeline.importM365("c1", JSON.stringify(file), {
          label: `${id}.json`,
          idPrefix: id,
          importedAt: "2026-06-12T00:00:00Z",
        });
      }
      settled = await settleForensicImport(
        {
          stateStore,
          superTimelineStore,
          autoTagImported: async () => {},
          ...(demotes ? { demoteForensic } : {}),
        },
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
    return settled;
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
  /** The one derived row of a kind; both copies must read the same. */
  const row = async (prefix = "Sign-in after failures") => {
    const found = (await stateStore.load("c1")).forensicTimeline.filter((e) =>
      e.description.startsWith(prefix),
    );
    expect(found).toHaveLength(1);
    const copy = await superTimelineStore.get("c1", found[0].id);
    expect(copy?.description).toBe(found[0].description);
    return found[0];
  };
  const none = async (prefix = "Sign-in after failures") => {
    const rows = (await stateStore.load("c1")).forensicTimeline;
    expect(rows.filter((e) => e.description.startsWith(prefix))).toEqual([]);
  };
  /** The same file through the streamed importer, two records to a page. */
  const streamFile = async (records: unknown[]) => {
    const id = `s${++n}`;
    const path = join(await mkdtemp(join(tmpdir(), "dfir-support-file-")), `${id}.json`);
    await writeFile(path, JSON.stringify(records));
    const baseline = await captureImportBaseline(stateStore, "c1");
    try {
      await pipeline.importCloudFile("c1", "m365", path, {
        label: `${id}.json`,
        idPrefix: id,
        importedAt: "2026-06-12T00:00:00Z",
        batchRecords: 2,
      });
      await settleForensicImport(
        { stateStore, superTimelineStore, autoTagImported: async () => {} },
        "c1",
        baseline,
      );
    } finally {
      await releaseImportBaseline(stateStore, baseline);
    }
  };
  return { importFiles, streamFile, step, row, none, forgetPruned };
}

describe("derived sign-in rows that later evidence no longer supports (#4048)", () => {
  it("keeps the row, still High, with the reason in both timelines", async () => {
    const h = await harness();
    await h.importFiles(takeover());
    expect((await h.row()).description).not.toContain(NOTE);
    await h.importFiles(ownerEarlier());
    const row = await h.row();
    expect(row.description).toContain(`${NOTE}the account had already signed in successfully`);
    expect(row.severity).toBe("High");
  });

  it("says the failures belong to another sign-in when the count drops", async () => {
    const h = await harness();
    await h.importFiles(takeover());
    await h.importFiles([signIn(10, 0)]); // the failing address and client then signs in: a typo run
    expect((await h.row()).description).toContain(`${NOTE}only 0 of the failed sign-ins`);
  });

  it("notes a row that rested on one MFA block once another sign-in explains the block", async () => {
    const h = await harness();
    await h.importFiles([signIn(0, 50079), signIn(20, 0, OTHER)]);
    await h.importFiles([signIn(10, 0)]); // the blocked address and client then signs in
    const row = await h.row();
    expect(row.description).toContain(`${NOTE}the MFA block it counted`);
    expect(row.severity).toBe("High");
  });

  it("keeps the note when a re-import rebuilds the row after the explaining sign-in was pruned", async () => {
    const h = await harness(24);
    const failuresThenSuccess = takeover();
    await h.importFiles(failuresThenSuccess);
    // Explains the failures; twenty hours older than them, so the one-day store prunes it first.
    await h.importFiles([signIn(-20 * 60, 0, OTHER)]);
    const noted = (await h.row()).description;
    expect(noted).toContain(NOTE);
    await h.importFiles([signIn(8 * 60, 0, INSIDE, { isInteractive: false })]); // moves the pruning edge past it
    await h.forgetPruned();
    await h.importFiles(failuresThenSuccess);
    expect((await h.row()).description).toBe(noted);
  });

  it("writes no row at all when the explaining sign-in was already held, or arrives in the same file", async () => {
    const first = await harness();
    await first.importFiles(ownerEarlier());
    await first.importFiles(takeover());
    await first.none();
    const together = await harness();
    await together.importFiles([...ownerEarlier(), ...takeover()]);
    await together.none();
  });

  it("gives the same row whether the files arrive in one import or two", async () => {
    const two = await harness();
    seq = 500;
    await two.importFiles(takeover());
    await two.importFiles(ownerEarlier());
    const batch = await harness();
    seq = 500;
    await batch.importFiles(takeover(), ownerEarlier());
    expect((await batch.row()).description).toBe((await two.row()).description);
    expect((await batch.row()).severity).toBe((await two.row()).severity);
  });

  it("does the same through the streamed import", async () => {
    const h = await harness();
    await h.streamFile(takeover());
    await h.streamFile(ownerEarlier());
    const row = await h.row();
    expect(row.description).toContain(`${NOTE}the account had already signed in successfully`);
    expect(row.severity).toBe("High");
    const whole = await harness();
    await whole.streamFile([...takeover(), ...ownerEarlier()]);
    await whole.none();
  });

  it("drops the note again when new evidence makes the episode qualify, and does not repeat it", async () => {
    const h = await harness();
    await h.importFiles(takeover());
    await h.importFiles([signIn(10, 0)]);
    await h.importFiles([signIn(10, 0)]); // same file again: still one note
    expect((await h.row()).description.split(NOTE)).toHaveLength(2);
    await h.importFiles([wrong(12), wrong(13), wrong(14)]);
    const row = await h.row();
    expect(row.description).not.toContain("later evidence");
    expect(row.severity).toBe("High");
    expect(JSON.stringify(row.revisions ?? [])).not.toContain("later evidence");
  });

  it("reads the same to the login graph with and without the note", async () => {
    const h = await harness();
    await h.importFiles(takeover());
    const before = parseLoginEvent(await h.row());
    await h.importFiles(ownerEarlier());
    expect(parseLoginEvent(await h.row())).toEqual(before);
  });

  it("shows a note-only change in the settle diff when Info rows leave the forensic timeline", async () => {
    const h = await harness(168, true);
    await h.importFiles(takeover());
    const settled = await h.importFiles(ownerEarlier());
    expect(settled!.timelineDiff.added.map((e) => e.description)).toEqual([(await h.row()).description]);
    await h.step(applyUndo);
    expect((await h.row()).description).not.toContain(NOTE);
  });

  it("Undo takes the note away and Redo brings it back", async () => {
    const h = await harness();
    await h.importFiles(takeover());
    await h.importFiles(ownerEarlier());
    await h.step(applyUndo);
    expect((await h.row()).description).not.toContain(NOTE);
    await h.step(applyRedo);
    expect((await h.row()).description).toContain(NOTE);
  });

  it("leaves a row alone when its own records may have been pruned", async () => {
    const h = await harness(1);
    await h.importFiles(takeover());
    // Two days later: the one-hour store no longer holds the failures. That is not counter-evidence.
    await h.importFiles([signIn(2 * 24 * 60, 0, INSIDE)]);
    await h.importFiles([signIn(2 * 24 * 60 + 5, 0, INSIDE)]);
    expect((await h.row()).description).not.toContain("later evidence");
  });

  it("notes an MFA-fatigue row when a success turns out to sit between the prompts and the sign-in", async () => {
    const h = await harness();
    const prompt = (at: number) =>
      signIn(at, 500121, BAD, {
        status: { errorCode: 500121, additionalDetails: "MFA denied; user declined the authentication" },
      });
    await h.importFiles([prompt(0), prompt(1), prompt(2), signIn(10, 0)]);
    await h.importFiles([signIn(1.5, 0, INSIDE)]);
    const row = await h.row("Possible MFA fatigue");
    expect(row.description).toContain(`${NOTE}a successful sign-in at ${iso(1.5)}`);
    expect(row.severity).toBe("High");
  });

  it.each(["Office", "Office [HQ]"])(
    "notes an MFA-skip row (%s) when MFA turns out to have been completed from the blocked address",
    async (name) => {
      const h = await harness();
      const location = {
        id: "Directory_1",
        activityDisplayName: "Add named location",
        activityDateTime: "2026-06-01T00:00:00Z",
        result: "success",
        category: "Policy",
        targetResources: [
          {
            id: "00000000-0000-4000-8000-0000000000c1",
            displayName: name,
            type: "Policy",
            modifiedProperties: [
              {
                displayName: "NamedLocation",
                oldValue: null,
                newValue: JSON.stringify({
                  id: "00000000-0000-4000-8000-0000000000c1",
                  displayName: name,
                  ipRanges: [{ cidrAddress: `${INSIDE}/32` }],
                  isTrusted: true,
                }),
              },
            ],
          },
        ],
      };
      await h.importFiles([location]);
      await h.importFiles([signIn(0, 50079), signIn(30, 0, INSIDE)]);
      await h.row("MFA skipped through a trusted location");
      await h.importFiles([
        signIn(15, 0, BAD, {
          authenticationDetails: [
            {
              authenticationMethod: "Mobile app notification",
              succeeded: true,
              authenticationStepRequirement: "",
            },
          ],
          authenticationRequirement: "multiFactorAuthentication",
        }),
      ]);
      const row = await h.row("MFA skipped through a trusted location");
      expect(row.description).toContain(`${NOTE}MFA was completed from the blocked address`);
      await h.importFiles([signIn(16, 0, OTHER)]);
      expect((await h.row("MFA skipped through a trusted location")).description.split(NOTE)).toHaveLength(2);
    },
  );
});
