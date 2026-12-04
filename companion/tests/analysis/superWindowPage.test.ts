import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import type { SuperWindowCursor } from "../../src/analysis/superWindowPage.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3345: the second look's lean window read must return exactly what paging query() returns over
// the same window — the same rows, upgraded the same way, in the same order — only cheaper.

function ev(p: Partial<ForensicEvent> & { id: string; timestamp: string }): ForensicEvent {
  return {
    description: `MFT entry ${p.id}`,
    asset: "WS01",
    artifactName: "Windows.NTFS.MFT",
    sources: ["Velociraptor"],
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}

async function lean(store: SuperTimelineStore, window: { from?: string; to?: string }, limit: number) {
  const events: ForensicEvent[] = [];
  let cursor: SuperWindowCursor | null = null;
  let total: number | undefined;
  let pages = 0;
  do {
    const page = await store.windowPage("c1", { ...window, cursor, limit });
    if (pages === 0) total = page.total;
    else expect(page.total).toBeUndefined(); // counted once, on the first page
    pages += 1;
    expect(page.events.length).toBeLessThanOrEqual(limit);
    if (page.nextCursor) expect(page.events.length).toBe(limit); // only the last page is short
    events.push(...page.events);
    cursor = page.nextCursor;
  } while (cursor);
  return { events, total };
}

describe("SuperTimelineStore.windowPage (#3345)", () => {
  let store: SuperTimelineStore;
  beforeEach(async () => {
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-superwin-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new SuperTimelineStore(cases, 100000);
  });

  it("returns the rows paged query() returns, in its order, for open and closed windows", async () => {
    const same = "2026-06-02T08:00:00.000Z";
    await store.append("c1", [
      ev({ id: "u1", timestamp: "", description: "installed application (no clock)" }),
      ev({ id: "early", timestamp: "2026-05-01T00:00:00Z" }),
      ev({ id: "t2", timestamp: same }),
      ev({ id: "d1", timestamp: "2026-06-01T00:00:00Z" }),
      ev({ id: "t1", timestamp: same }),
      ev({ id: "u2", timestamp: "not a date", description: "unparseable time" }),
      ev({ id: "t3", timestamp: same }),
      ev({ id: "d4", timestamp: "2026-06-04T00:00:00Z" }),
      ev({ id: "late", timestamp: "2026-09-01T00:00:00Z" }),
      ev({ id: "u3", timestamp: "", description: "another undated row" }),
    ]);
    const windows = [
      {},
      { from: "2026-05-15T00:00:00Z" },
      { to: "2026-07-01T00:00:00Z" },
      { from: "2026-05-15T00:00:00Z", to: "2026-07-01T00:00:00Z" },
    ];
    for (const window of windows) {
      const paged = await store.query("c1", { ...window, offset: 0, limit: 10_000 });
      // 5 dated rows in the closed window: a page of 5 ends exactly on the dated/undated boundary.
      for (const limit of [1, 2, 3, 5, 100]) {
        const read = await lean(store, window, limit);
        expect(read.events, JSON.stringify({ window, limit })).toEqual(paged.events);
        expect(read.total).toBe(paged.total);
      }
    }
  });

  it("reads a window of undated rows only — no empty first page that would end the sweep", async () => {
    await store.append("c1", [
      ev({ id: "u1", timestamp: "" }),
      ev({ id: "u2", timestamp: "" }),
      ev({ id: "u3", timestamp: "" }),
    ]);
    const first = await store.windowPage("c1", { from: "2026-05-01T00:00:00Z", limit: 2 });
    expect(first.events.map((e) => e.id)).toEqual(["u1", "u2"]);
    expect(first.total).toBe(3);
    const read = await lean(store, { from: "2026-05-01T00:00:00Z" }, 2);
    expect(read.events.map((e) => e.id)).toEqual(["u1", "u2", "u3"]);
  });

  it("answers an empty case with an empty last page", async () => {
    expect(await store.windowPage("c1", { limit: 10 })).toEqual({ events: [], nextCursor: null, total: 0 });
  });
});
