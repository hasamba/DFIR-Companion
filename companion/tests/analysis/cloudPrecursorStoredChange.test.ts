// #3739: the S3 precursor promotion looks up a stored privileged change by access key in the forensic
// timeline. The lookup's key filter must actually narrow the read: a change stored after more than
// PRECURSOR_SCAN_ROWS unrelated forensic rows is still found. Real StateStore (SQLite worker).
import { describe, it, expect } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import {
  PRECURSOR_SCAN_ROWS,
  emptyPrecursorSeen,
  promoteCrossUploadPrecursors,
  withPrecursorRows,
} from "../../src/analysis/ingest/cloudPrecursorPromote.js";

const KEY = "TESTKEYEXAMPLESTORED739";

const canonical = (over: Record<string, unknown>) =>
  ({
    schemaVersion: "1.1.0",
    event: { category: "cloud", type: "api" },
    ...over,
  }) as ForensicEvent["canonical"];

const row = (id: string, timestamp: string, over: Partial<ForensicEvent> = {}): ForensicEvent =>
  ({ id, timestamp, description: `row ${id}`, severity: "Low", sources: ["test"], ...over }) as ForensicEvent;

const precursor = (id: string, timestamp: string, role: "change" | "check", call: string) =>
  row(id, timestamp, {
    canonical: canonical({ authentication: { credentialId: KEY }, awsPrecursor: { role, call } }),
  });

describe("stored-change lookup past the scan cap (#3739)", () => {
  it("finds a change stored after more unrelated rows than the scan cap", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-precursor-stored-"));
    try {
      const cases = new CaseStore(root);
      await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
      const store = new StateStore(cases);
      const filler = Array.from({ length: PRECURSOR_SCAN_ROWS + 1_000 }, (_, i) =>
        row(`f${i}`, `2021-07-29T0${Math.floor(i / 1000) % 10}:00:00Z`, {
          canonical: canonical({ authentication: { credentialId: "TESTKEYEXAMPLEOTHER0000" } }),
        }),
      );
      const change = precursor("chg", "2021-07-29T13:10:42Z", "change", "iam CreateAccessKey");
      await store.save({ ...emptyState("c1"), forensicTimeline: [...filler, change] });

      const check = precursor("chk", "2021-07-29T14:00:00Z", "check", "s3 GetBucketVersioning");
      const seen = withPrecursorRows(emptyPrecursorSeen(), [
        precursor("own", "2021-07-29T14:05:00Z", "check", "s3 GetBucketVersioning"),
      ]);
      expect(seen.changes.size).toBe(0); // only a check: the change must come from the store
      const result = await promoteCrossUploadPrecursors(
        {
          superTimeline: {
            query: async (_c, q) => ({
              events: (q.offset ?? 0) === 0 ? [{ ...check, severity: "Info" }] : [],
              total: 1,
              origins: [],
              hosts: [],
              labelsAvailable: [],
            }),
          },
          forensic: store,
        },
        "c1",
        seen,
      );
      expect(result.events.map((e) => [e.id, e.severity])).toEqual([["chk", "High"]]);
      expect(result.events[0].description).toMatch(/iam CreateAccessKey at 2021-07-29T13:10:42Z/);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("asks the store for stored text only, so legacy rows without an envelope cannot fill the budget", async () => {
    const queries: Record<string, unknown>[] = [];
    await promoteCrossUploadPrecursors(
      {
        superTimeline: {
          query: async () => ({ events: [], total: 0, origins: [], hosts: [], labelsAvailable: [] }),
        },
        forensic: {
          queryForensicTimeline: async (_c, q) => {
            queries.push(q as Record<string, unknown>);
            return { entities: [], nextCursor: null, total: 0 };
          },
          hasForensicEventIds: async () => new Set<string>(),
        },
      },
      "c1",
      withPrecursorRows(emptyPrecursorSeen(), [
        precursor("own", "2021-07-29T14:05:00Z", "check", "s3 GetBucketVersioning"),
      ]),
    );
    expect(queries[0]).toMatchObject({ searchPrefilter: true, searchStoredOnly: true });
  });
});
