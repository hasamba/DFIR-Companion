import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { crossUploadSprayRows } from "../../src/analysis/ingest/importState.js";
import type { ImportContext } from "../../src/analysis/ingest/importContext.js";
import { sprayLowSlowHours, type SprayCandidate } from "../../src/analysis/passwordSprayFanout.js";
import { tempCase, type TempCase } from "../helpers/cloudCollectFakes.js";
import { spraySignIn } from "../helpers/entraPathRecords.js";

// One ECAR failed-logon record — same shape ecarImport.test.ts's own spray fixtures use.
function loginRec(principal: string, baseMs: number, offsetMs: number, srcIp = "10.44.30.10") {
  return {
    timestamp_ms: baseMs + offsetMs,
    id: "00000000-0000-0000-0000-000000000000",
    hostname: "WEB-BO-01",
    object: "USER_SESSION",
    action: "LOGIN",
    principal,
    properties: { src_ip: srcIp, outcome: "failure", logon_type: "3", failure_reason: "bad password" },
  };
}
function ndjson(...recs: object[]): string {
  return recs.map((r) => JSON.stringify(r)).join("\n");
}

const BASE_MS = Date.parse("2026-06-01T00:00:00Z");
const MIN = 60_000;

const dbDirs = new Map<string, string>();

async function makePipeline(caseId = "c1") {
  const root = await mkdtemp(join(tmpdir(), "dfir-crossspray-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId, name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const authObservationStore = new AuthObservationStore(cases, 168);
  dbDirs.set(caseId, cases.stateDir(caseId));
  const pipeline = new AnalysisPipeline({
    stateStore,
    authObservationStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  return { pipeline, authObservationStore };
}

function sprayRows<T extends { mitreTechniques: string[] }>(events: T[]): T[] {
  return events.filter((e) => e.mitreTechniques.includes("T1110.003"));
}

// One Entra sign-in record — same shape m365Import.test.ts's own spray fixtures use.
function signinRec(upn: string, baseMs: number, offsetMs: number) {
  return {
    createdDateTime: new Date(baseMs + offsetMs).toISOString(),
    userPrincipalName: upn,
    appDisplayName: "Azure CLI",
    ipAddress: "198.51.100.9",
    status: { errorCode: 50126 },
    resourceTenantId: "tenant-a",
  };
}

describe("cross-upload password-spray detection (#1104)", () => {
  it("two uploads each below threshold combine to cross it; exactly one cross-upload row appears", async () => {
    const { pipeline } = await makePipeline();

    // Call 1: 4 distinct accounts, below the default threshold of 5 alone. Spaced 20 minutes
    // apart — outside the 10-minute burst window (so no burst episode ever reaches 2 accounts),
    // inside the 24-hour slow window (so all 4 land in one slow episode).
    const first = ["alice", "bob", "carol", "dave"].map((a, i) => loginRec(a, BASE_MS, i * 20 * MIN));
    const s1 = await pipeline.importEcar("c1", ndjson(...first), {
      label: "batch1.ecar.json",
      idPrefix: "e1",
      importedAt: "2026-06-01T01:05:00Z",
    });
    expect(sprayRows(s1.forensicTimeline)).toHaveLength(0);

    // Call 2: 2 NEW distinct accounts, continuing the same 20-minute cadence — combined distinct
    // count is 6, all inside the same slow episode.
    const second = ["erin", "frank"].map((a, i) => loginRec(a, BASE_MS, (4 + i) * 20 * MIN));
    const s2 = await pipeline.importEcar("c1", ndjson(...second), {
      label: "batch2.ecar.json",
      idPrefix: "e2",
      importedAt: "2026-06-01T01:45:00Z",
    });
    const cross = sprayRows(s2.forensicTimeline).filter((e) => e.description.includes("across"));
    expect(cross).toHaveLength(1);
    expect(cross[0].description).toMatch(/across 2 uploads/);
    // An earlier upload's sign-in is cited under its import; this upload's by its own place (#4191).
    expect(cross[0].canonical!.evidence.rawRecords.map((r) => r.locator)).toEqual([
      ...first.map((_, i) => `e1:record:${i}`),
      ...second.map((_, i) => `record:${i}`),
    ]);
  });

  // #2301: the store also keeps MFA interruptions. The spray query filters outcomes BEFORE its 100k
  // cap, so a flood of newer interruptions can never push the credential failures out of the window.
  it("still detects the spray when more than 100k newer MFA interruptions sit in the store (#2301)", async () => {
    const { pipeline } = await makePipeline("c1m");
    const first = ["alice", "bob", "carol", "dave"].map((a, i) => loginRec(a, BASE_MS, i * 20 * MIN));
    await pipeline.importEcar("c1m", ndjson(...first), {
      label: "batch1.ecar.json",
      idPrefix: "m1",
      importedAt: "2026-06-01T01:05:00Z",
    });
    const { loadDatabaseSync } = await import("../../src/analysis/sqliteRuntime.js");
    const DatabaseSync = loadDatabaseSync();
    const db = new DatabaseSync(join(dbDirs.get("c1m")!, "investigation.sqlite"));
    try {
      // Newer than every failure, inside the 24h window the second batch queries.
      db.exec(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<100005) " +
          "INSERT INTO entities (kind, entity_id, ordinal, version, timestamp_ms, payload) " +
          `SELECT 'authObservation', 'mfa' || i, 1000000+i, 1, ${BASE_MS + 70 * MIN} + i, ` +
          "json_object('timestamp','t','account','victim','sourceIp','10.44.30.10','hostOrTenant','WEB-BO-01'," +
          "'outcome','interrupted','locator','record:' || i,'importer','m365','importBatch','x') FROM n",
      );
    } finally {
      db.close();
    }
    const second = ["erin", "frank"].map((a, i) => loginRec(a, BASE_MS, (4 + i) * 20 * MIN));
    const s2 = await pipeline.importEcar("c1m", ndjson(...second), {
      label: "batch2.ecar.json",
      idPrefix: "m2",
      importedAt: "2026-06-01T01:45:00Z",
    });
    expect(sprayRows(s2.forensicTimeline).filter((e) => e.description.includes("across"))).toHaveLength(1);
  }, 30_000);

  it("a backdated upload (importedAt far after the events it carries) still finds the prior batch's observations (#1237)", async () => {
    const { pipeline } = await makePipeline("c1b");

    // Call 1: imported the same day its events happened, same shape as the first test above.
    const first = ["alice", "bob", "carol", "dave"].map((a, i) => loginRec(a, BASE_MS, i * 20 * MIN));
    const s1 = await pipeline.importEcar("c1b", ndjson(...first), {
      label: "batch1.ecar.json",
      idPrefix: "b1",
      importedAt: "2026-06-01T01:05:00Z",
    });
    expect(sprayRows(s1.forensicTimeline)).toHaveLength(0);

    // Call 2 carries events from the SAME day (so the combined episode is still one slow episode),
    // but was actually uploaded to the companion 3 days later — a re-upload, a delayed bulk export,
    // exactly the lag DFIR uploads routinely have. `importedAt` is real wall-clock upload time, far
    // outside the default 24h slow-spray window measured from event time. Before the #1237 fix, the
    // window was anchored on `importedAt`, so the query for batch 1's stored observations would miss
    // them entirely and no cross-upload row would appear.
    const second = ["erin", "frank"].map((a, i) => loginRec(a, BASE_MS, (4 + i) * 20 * MIN));
    const s2 = await pipeline.importEcar("c1b", ndjson(...second), {
      label: "batch2.ecar.json",
      idPrefix: "b2",
      importedAt: "2026-06-04T09:00:00Z",
    });
    const cross = sprayRows(s2.forensicTimeline).filter((e) => e.description.includes("across"));
    expect(cross).toHaveLength(1);
    expect(cross[0].description).toMatch(/across 2 uploads/);
  });

  it("dominance: a batch that already crosses the threshold alone suppresses the cross-upload row", async () => {
    const { pipeline } = await makePipeline("c2");

    // Call 1 alone already has 5 distinct accounts (spaced 20 minutes apart — one slow episode,
    // no burst episode, same reasoning as the test above) — the within-upload pass reports it.
    const first = ["alice", "bob", "carol", "dave", "erin"].map((a, i) => loginRec(a, BASE_MS, i * 20 * MIN));
    const s1 = await pipeline.importEcar("c2", ndjson(...first), {
      label: "batch1.ecar.json",
      idPrefix: "d1",
      importedAt: "2026-06-01T01:25:00Z",
    });
    expect(sprayRows(s1.forensicTimeline)).toHaveLength(1);

    // Call 2 adds 2 more distinct accounts — combined batch d1 ALONE still has 5 >= threshold,
    // so the dominance filter must suppress a second, duplicate cross-upload row.
    const second = ["frank", "grace"].map((a, i) => loginRec(a, BASE_MS, (5 + i) * 20 * MIN));
    const s2 = await pipeline.importEcar("c2", ndjson(...second), {
      label: "batch2.ecar.json",
      idPrefix: "d2",
      importedAt: "2026-06-01T02:05:00Z",
    });
    expect(sprayRows(s2.forensicTimeline)).toHaveLength(1);
    expect(sprayRows(s2.forensicTimeline).some((e) => e.description.includes("across"))).toBe(false);
  });

  it("re-importing the same file writes no new observations and no duplicate cross-upload row", async () => {
    const { pipeline, authObservationStore } = await makePipeline("c3");

    const first = ["alice", "bob", "carol", "dave"].map((a, i) => loginRec(a, BASE_MS, i * 20 * MIN));
    const firstText = ndjson(...first);
    await pipeline.importEcar("c3", firstText, {
      label: "batch1.ecar.json",
      idPrefix: "r1",
      importedAt: "2026-06-01T01:05:00Z",
    });
    const second = ["erin", "frank"].map((a, i) => loginRec(a, BASE_MS, (4 + i) * 20 * MIN));
    const s2 = await pipeline.importEcar("c3", ndjson(...second), {
      label: "batch2.ecar.json",
      idPrefix: "r2",
      importedAt: "2026-06-01T01:45:00Z",
    });
    const crossAfterTwo = sprayRows(s2.forensicTimeline).filter((e) => e.description.includes("across"));
    expect(crossAfterTwo).toHaveLength(1);

    const before = await authObservationStore.queryWindow("c3", "2026-01-01T00:00:00Z");
    expect(before.observations).toHaveLength(6); // 4 + 2 distinct observations so far

    // Re-import call 1's exact text under a NEW idPrefix, as a real re-upload would arrive.
    const s3 = await pipeline.importEcar("c3", firstText, {
      label: "batch1-again.ecar.json",
      idPrefix: "r3",
      importedAt: "2026-06-01T02:00:00Z",
    });
    const after = await authObservationStore.queryWindow("c3", "2026-01-01T00:00:00Z");
    expect(after.observations).toHaveLength(6); // no new rows for the duplicate observations

    const crossAfterThree = sprayRows(s3.forensicTimeline).filter((e) => e.description.includes("across"));
    // The recomputed pattern has the identical aggKey, so it collapses onto the existing row
    // rather than adding a second one.
    expect(crossAfterThree).toHaveLength(1);
  });

  it("a burst cross-upload pattern (Medium) survives a minSeverity floor that drops the call's own Low source rows", async () => {
    const { pipeline } = await makePipeline("c4");

    const first = ["alice", "bob", "carol", "dave"].map((a, i) => loginRec(a, BASE_MS, i * 1000));
    await pipeline.importEcar("c4", ndjson(...first), {
      label: "batch1.ecar.json",
      idPrefix: "f1",
      importedAt: "2026-06-01T00:00:00Z",
    });

    // This call's own 2 records are Low-severity failed logons — minSeverity: Medium floors them
    // to zero on their own. The combined burst pattern (Medium) must still survive.
    const second = ["erin", "frank"].map((a, i) => loginRec(a, BASE_MS, (4 + i) * 1000));
    const s2 = await pipeline.importEcar("c4", ndjson(...second), {
      label: "batch2.ecar.json",
      idPrefix: "f2",
      importedAt: "2026-06-01T00:05:00Z",
      minSeverity: "Medium",
    });
    const cross = sprayRows(s2.forensicTimeline).filter((e) => e.description.includes("across"));
    expect(cross).toHaveLength(1);
    expect(cross[0].severity).toBe("Medium");
  });

  it("a batch whose evidence spans more than the retention window discloses that later uploads cannot correlate with it (#1286, #1299, #2301)", async () => {
    const { pipeline } = await makePipeline("c6");

    // Two logons eight days apart — more than the store's 168h (7-day) retention span. Retention
    // is measured in EVIDENCE time (#2301): `pruneIfDue` drops rows older than the newest stored
    // observation minus the span, so this batch's earliest row is pruned by its own latest one and
    // a later upload cannot be cross-matched with it; the analyst must be told.
    const staleBaseMs = Date.parse("2025-01-01T00:00:00Z");
    const first = ["alice", "bob"].map((a, i) => loginRec(a, staleBaseMs, i * 8 * 24 * 60 * MIN));
    const s1 = await pipeline.importEcar("c6", ndjson(...first), {
      label: "stale-batch.ecar.json",
      idPrefix: "st1",
      importedAt: new Date().toISOString(),
    });
    // No cross-upload row from a single batch below threshold — the disclosure is independent of
    // whether any spray pattern was actually detected.
    expect(sprayRows(s1.forensicTimeline).filter((e) => e.description.includes("across"))).toHaveLength(0);

    const note = s1.timeline.find((t) => t.description.includes("ECAR import"));
    expect(note).toBeDefined();
    expect(note?.description).toMatch(/retention window/i);
    // The query DID run for this batch (anchored on its own earliest event, #1237), and it can
    // still match prior observations of the same age — the limit is one-directional: later
    // uploads cannot reach it once the wall-clock prune removes it. The note must not claim more.
    expect(note?.description).toMatch(/later uploads cannot be correlated with it/);
    expect(note?.description).not.toMatch(/could not run/);
  });

  it("the retention disclosure on an EMPTY import is a '; '-joined clause, the same shape as the non-empty note (#1300)", async () => {
    const { pipeline } = await makePipeline("c8");

    // A batch spanning more than the 168h retention, whose two Low failed logons are floored out by
    // minSeverity: Medium — zero events, so the importer takes the noteEmptyImport path with the
    // retention disclosure as its `detail`. That path used to parenthesise the detail while the
    // non-empty path joined it with "; ", so the same fact rendered two ways.
    const staleBaseMs = Date.parse("2025-01-01T00:00:00Z");
    const first = ["alice", "bob"].map((a, i) => loginRec(a, staleBaseMs, i * 8 * 24 * 60 * MIN));
    const s1 = await pipeline.importEcar("c8", ndjson(...first), {
      label: "stale-empty.ecar.json",
      idPrefix: "se1",
      importedAt: new Date().toISOString(),
      minSeverity: "Medium",
    });
    expect(s1.forensicTimeline).toHaveLength(0);

    const note = s1.timeline.find((t) => t.description.includes("ECAR import"));
    expect(note).toBeDefined();
    expect(note?.description).toContain("nothing added to the case; cross-upload spray matching");
    expect(note?.description).not.toContain("(cross-upload");
  });

  it("an old export inside one retention span does NOT carry the disclosure — retention is evidence time (#2301)", async () => {
    const { pipeline } = await makePipeline("c9");
    const oldBaseMs = Date.parse("2024-03-01T00:00:00Z"); // years before the wall clock
    const first = ["alice", "bob"].map((a, i) => loginRec(a, oldBaseMs, i * 20 * MIN));
    const s1 = await pipeline.importEcar("c9", ndjson(...first), {
      label: "old-batch.ecar.json",
      idPrefix: "ol1",
      importedAt: new Date().toISOString(),
    });
    const note = s1.timeline.find((t) => t.description.includes("ECAR import"));
    expect(note).toBeDefined();
    expect(note?.description).not.toMatch(/retention window/i);
  });

  it("a fresh batch (recent events) does NOT carry the retention-exceeded disclosure", async () => {
    const { pipeline } = await makePipeline("c7");

    const freshBaseMs = Date.now() - 5 * MIN;
    const first = ["alice", "bob"].map((a, i) => loginRec(a, freshBaseMs, i * MIN));
    const s1 = await pipeline.importEcar("c7", ndjson(...first), {
      label: "fresh-batch.ecar.json",
      idPrefix: "fr1",
      importedAt: new Date().toISOString(),
    });

    const note = s1.timeline.find((t) => t.description.includes("ECAR import"));
    expect(note).toBeDefined();
    expect(note?.description).not.toMatch(/retention window/i);
  });

  it("importM365 detects the same cross-upload pattern over Entra sign-ins", async () => {
    const { pipeline } = await makePipeline("c5");

    const first = ["alice", "bob", "carol", "dave"].map((a, i) =>
      signinRec(`${a}@victim.com`, BASE_MS, i * 20 * MIN),
    );
    const s1 = await pipeline.importM365("c5", JSON.stringify(first), {
      label: "batch1.json",
      idPrefix: "m1",
      importedAt: "2026-06-01T01:05:00Z",
    });
    expect(sprayRows(s1.forensicTimeline)).toHaveLength(0);

    const second = ["erin", "frank"].map((a, i) => signinRec(`${a}@victim.com`, BASE_MS, (4 + i) * 20 * MIN));
    const s2 = await pipeline.importM365("c5", JSON.stringify(second), {
      label: "batch2.json",
      idPrefix: "m2",
      importedAt: "2026-06-01T01:45:00Z",
    });
    const cross = sprayRows(s2.forensicTimeline).filter((e) => e.description.includes("across"));
    expect(cross).toHaveLength(1);
  });
});

// #4199: a sign-in export read in batches takes its earlier sign-ins from the store. Each one is cited
// under its own import, as on the whole-file path (#4191); a bare number means this file's record.
describe("a streamed sign-in export cites earlier sign-ins under their import (#4199)", () => {
  const signIns = (names: string[], fromMinute: number) =>
    names.map((n, i) => spraySignIn(`${n}@example.invalid`, fromMinute + i * 20));
  // Another address: no part of the spray, so the second file's own records do not start at 0.
  const unrelated: Record<string, unknown> = {
    ...spraySignIn("zoe@example.invalid", 50),
    ipAddress: "203.0.113.20",
  };
  const FIRST = signIns(["alice", "bob", "carol"], 0);
  const SECOND = [unrelated, ...signIns(["dave", "erin"], 60)];

  async function stream(t: TempCase, idPrefix: string, records: object[]) {
    const path = join(t.root, `${idPrefix}.json`);
    await writeFile(path, JSON.stringify(records));
    const { state } = await t.pipeline.importCloudFile("c1", "m365", path, {
      label: `${idPrefix}.json`,
      idPrefix,
      importedAt: "2026-06-02T00:00:00Z",
      batchRecords: 2,
    });
    return sprayRows(state.forensicTimeline);
  }
  const locators = (row: Awaited<ReturnType<typeof stream>>[number]) =>
    row.canonical!.evidence.rawRecords.map((r) => r.locator);

  /** The account each pointer leads to, a bare pointer read against `own`, the row's own file. */
  function accountsAt(pointers: string[], own: string, files: Record<string, Record<string, unknown>[]>) {
    return pointers.map((pointer) => {
      const [, batch = own, index] = /^(?:(.+):)?record:(\d+)$/.exec(pointer)!;
      return files[batch][Number(index)].userPrincipalName;
    });
  }
  const SPRAYED = ["alice", "bob", "carol", "dave", "erin"].map((n) => `${n}@example.invalid`);

  it("two streamed uploads", async () => {
    const t = await tempCase();
    expect(await stream(t, "s1", FIRST)).toHaveLength(0);
    const rows = await stream(t, "s2", SECOND);
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain("across 2 uploads");
    expect(locators(rows[0])).toEqual(["s1:record:0", "s1:record:1", "s1:record:2", "record:1", "record:2"]);
    expect(accountsAt(locators(rows[0]), "s2", { s1: FIRST, s2: SECOND })).toEqual(SPRAYED);
  });

  it("a whole-file upload, then a streamed one", async () => {
    const t = await tempCase();
    await t.pipeline.importM365("c1", JSON.stringify(FIRST), {
      label: "m1.json",
      idPrefix: "m1",
      importedAt: "2026-06-02T00:00:00Z",
    });
    const rows = await stream(t, "s2", SECOND);
    expect(rows).toHaveLength(1);
    expect(locators(rows[0])).toEqual(["m1:record:0", "m1:record:1", "m1:record:2", "record:1", "record:2"]);
    expect(accountsAt(locators(rows[0]), "s2", { m1: FIRST, s2: SECOND })).toEqual(SPRAYED);
  });

  it("one streamed upload keeps plain record numbers", async () => {
    const t = await tempCase();
    const rows = await stream(t, "s1", [...FIRST, ...signIns(["dave", "erin"], 60)]);
    expect(rows).toHaveLength(1);
    expect(locators(rows[0])).toEqual([0, 1, 2, 3, 4].map((i) => `record:${i}`));
  });
});

// An upload's spray candidates are one per sign-in or logon and are not limited by DFIR_MAX_EVENTS.
// Spreading them into Math.min / Math.max passes one argument each and overflows the call stack
// at about 125,000 (#2827).
describe("crossUploadSprayRows on a very large upload (#2827)", () => {
  const COUNT = 130_000;
  const RETENTION_HOURS = 168;

  function stubContext() {
    const queried: string[] = [];
    const store = {
      retentionHours: () => RETENTION_HOURS,
      queryWindow: async (_caseId: string, sinceIso: string) => {
        queried.push(sinceIso);
        return { observations: [], truncated: false };
      },
      append: async () => 0,
    };
    const ctx = { opts: { authObservationStore: store } } as unknown as ImportContext;
    return { ctx, queried };
  }

  // One account from one address, a second apart: no spray pattern, so only the window is measured.
  // The earliest and the latest are placed mid-list, so a first-or-last shortcut cannot pass.
  function candidates(earliestMs: number, latestMs: number): SprayCandidate[] {
    const rows: SprayCandidate[] = [];
    for (let i = 0; i < COUNT; i++) {
      rows.push({
        timestamp: new Date(BASE_MS + i * 1000).toISOString(),
        account: "alice@example.test",
        sourceIp: "198.51.100.9",
        hostOrTenant: "tenant-a",
        outcome: "failed",
        locator: `row ${i}`,
      });
    }
    rows[40_000] = { ...rows[40_000], timestamp: new Date(earliestMs).toISOString() };
    rows[90_000] = { ...rows[90_000], timestamp: new Date(latestMs).toISOString() };
    return rows;
  }

  const run = (ctx: ImportContext, rows: SprayCandidate[]) =>
    crossUploadSprayRows(
      ctx,
      "c1",
      { idPrefix: "big", importedAt: "2026-07-01T00:00:00Z", label: "big.json" },
      rows,
      {
        source: "ECAR",
        importer: "ecar",
        mappingVersion: "test",
      },
    );

  it("anchors the query window on the earliest of 130,000 candidates", async () => {
    const { ctx, queried } = stubContext();
    const earliestMs = BASE_MS - 3_600_000;
    const result = await run(ctx, candidates(earliestMs, BASE_MS + COUNT * 1000));

    const windowHours = Math.min(sprayLowSlowHours(), RETENTION_HOURS);
    expect(queried).toEqual([new Date(earliestMs - windowHours * 3_600_000).toISOString()]);
    expect(result.events).toEqual([]);
    // About 37 hours of evidence, inside the retention span.
    expect(result.retentionNote).toBe("");
  });

  it("measures the span to the latest of 130,000 candidates for the retention disclosure", async () => {
    const { ctx } = stubContext();
    const latestMs = BASE_MS + (RETENTION_HOURS + 100) * 3_600_000;
    const result = await run(ctx, candidates(BASE_MS - 3_600_000, latestMs));

    expect(result.retentionNote).toContain(`${RETENTION_HOURS}h auth-observation retention window`);
  });
});
