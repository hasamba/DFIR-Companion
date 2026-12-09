// #3460: a Hunt Workbench `ioc="<value>"` also returns the events a case IOC records it was extracted
// from (extractedFrom), when the saved event no longer names the value — e.g. a SIEM message whose
// indicator sits past the 600-character description cut. Real SIEM parse, real stores, real worker.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { SqliteHuntEventSource } from "../../src/analysis/huntQuerySource.js";
import { executeHuntQuery } from "../../src/analysis/huntQueryExecutor.js";
import { parseHuntQuery } from "../../src/analysis/huntQueryParser.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { IOC_LINKED_IDS_SQL } from "../../src/analysis/caseSqliteWorkerTextIoc.js";
import { parseSiemExport, resolveExtractedFrom } from "../../src/analysis/siemImport.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { emptyState, type ForensicEvent, type IOC } from "../../src/analysis/stateTypes.js";
import type { HuntDataset } from "../../src/analysis/huntQueryTypes.js";

const CASE = "c1";
const LINKED_IP = "198.51.100.44";

function event(p: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: "2026-01-01T00:00:01Z",
    description: "",
    severity: "Medium",
    sources: ["test"],
    ...p,
  } as ForensicEvent;
}

// The importer path: parse a SIEM record whose only mention of the IP is past the description cut,
// give events case ids, and resolve the IOC's aggKeys into extractedFrom, as logImports.ts does.
function siemImport(): { events: ForensicEvent[]; iocs: IOC[] } {
  const message = "lorem ipsum dolor sit amet ".repeat(26) + `... callback to ${LINKED_IP}`;
  const parsed = parseSiemExport(
    JSON.stringify([{ "@timestamp": "2026-01-01T00:00:00Z", message, host: { name: "ws1" } }]),
  );
  const idByAggKey = new Map<string, string>();
  const events = parsed.events.map((e, i) => {
    const { aggKey, ...rest } = e;
    const id = `siem${i + 1}`;
    if (aggKey) idByAggKey.set(aggKey, id);
    return { ...rest, id } as ForensicEvent;
  });
  const iocs = resolveExtractedFrom(parsed.iocs, idByAggKey).map((c, i) => ({
    id: `i${i + 1}`,
    type: c.type,
    value: c.value,
    ...(c.extractedFrom ? { extractedFrom: c.extractedFrom } : {}),
  })) as IOC[];
  return { events, iocs };
}

let root: string;
let stateStore: StateStore;
let superStore: SuperTimelineStore;
let source: SqliteHuntEventSource;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-3460-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: CASE, name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  superStore = new SuperTimelineStore(cases);
  source = new SqliteHuntEventSource(stateStore, superStore);
  const siem = siemImport();
  const events = [
    ...siem.events,
    // Structured hit on the same value AND linked: must come back once.
    event({ id: "dup", description: "net flow", srcIp: LINKED_IP, timestamp: "2026-01-01T00:00:02Z" }),
    // Linked only, with its own structured source IP, on another host.
    event({
      id: "flow",
      description: "net flow",
      srcIp: "203.0.113.9",
      asset: "ws2",
      timestamp: "2026-01-01T00:00:03Z",
    }),
    event({ id: "other", description: "unrelated", timestamp: "2026-01-01T00:00:04Z" }),
    event({ id: "merged", description: "dns lookup", timestamp: "2026-01-01T00:00:05Z" }),
  ];
  const ioc = siem.iocs.find((i) => i.value === LINKED_IP)!;
  expect(ioc.extractedFrom).toEqual(["siem1"]); // the importer really linked it
  expect(siem.events[0].description).not.toContain(LINKED_IP); // and the saved text really lost it
  const iocs: IOC[] = [
    { ...ioc, extractedFrom: ["siem1", "dup", "flow", "missing-id"] },
    {
      id: "i9",
      type: "domain",
      value: "beacon.example.com",
      aliasValues: ["old.example.com"],
      extractedFrom: ["merged"],
    } as IOC,
  ];
  await stateStore.save({ ...emptyState(CASE), forensicTimeline: events, iocs });
  await superStore.append(CASE, events);
});

afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

async function hunt(dataset: HuntDataset, query: string, scanPageSize?: number): Promise<string[]> {
  const result = await executeHuntQuery({
    caseId: CASE,
    dataset,
    parsed: parseHuntQuery(query),
    source,
    ...(scanPageSize ? { limits: { scanPageSize } } : {}),
  });
  return result.events.map((e) => e.id);
}

describe.each(["forensic", "super"] as const)("Hunt ioc= through IOC extractedFrom links (%s)", (dataset) => {
  it("finds the SIEM event whose saved description lost the indicator", async () => {
    expect(await hunt(dataset, `ioc="${LINKED_IP}"`)).toEqual(["siem1", "dup", "flow"]);
  });

  it("stays exact: a prefix of the value links nothing", async () => {
    expect(await hunt(dataset, `ioc="198.51.100.4"`)).toEqual([]);
  });

  it("returns each row once while paging one row at a time", async () => {
    expect(await hunt(dataset, `ioc="${LINKED_IP}"`, 1)).toEqual(["siem1", "dup", "flow"]);
  });

  it("matches the same rows through a full scan under or, and not excludes them", async () => {
    expect([...(await hunt(dataset, `ioc="${LINKED_IP}" or host.name="nobody"`))].sort()).toEqual([
      "dup",
      "flow",
      "siem1",
    ]);
    expect([...(await hunt(dataset, `not ioc="${LINKED_IP}"`))].sort()).toEqual(["merged", "other"]);
  });

  it("uses links for equality only", async () => {
    expect(await hunt(dataset, `ioc contains "198.51.100.44"`)).toEqual(["dup"]);
  });

  it("combines with structured and host predicates in either order", async () => {
    expect(await hunt(dataset, `ioc="${LINKED_IP}" and source.ip="203.0.113.9"`)).toEqual(["flow"]);
    expect(await hunt(dataset, `source.ip="203.0.113.9" and ioc="${LINKED_IP}"`)).toEqual(["flow"]);
    expect(await hunt(dataset, `ioc="${LINKED_IP}" and host.name="ws2"`)).toEqual(["flow"]);
  });

  it("follows an analyst-merged alias to the merged IOC's events", async () => {
    expect(await hunt(dataset, `ioc="old.example.com"`)).toEqual(["merged"]);
  });
});

describe("IOC link lookup", () => {
  it("stays read-only on a warm hunt", async () => {
    await hunt("forensic", `ioc="${LINKED_IP}"`);
    const path = stateStore.databasePath(CASE);
    const before = caseSqliteWorker.writeSequence(path);
    await hunt("forensic", `ioc="${LINKED_IP}"`);
    await hunt("super", `ioc="${LINKED_IP}" or host.name="nobody"`);
    expect(caseSqliteWorker.writeSequence(path)).toBe(before);
  });

  it("drops the link when the IOC is removed", async () => {
    const state = await stateStore.load(CASE);
    await stateStore.save({ ...state, iocs: state.iocs.filter((i) => i.value !== LINKED_IP) });
    expect(await hunt("forensic", `ioc="${LINKED_IP}"`)).toEqual(["dup"]);
  });

  it("is index-backed: the one-time lookup finds rows by id, never walks the timeline", () => {
    const DatabaseSync = loadDatabaseSync();
    const db = new DatabaseSync(stateStore.databasePath(CASE));
    try {
      const plan = db
        .prepare(
          "EXPLAIN QUERY PLAN SELECT ordinal FROM entities INDEXED BY entities_id_idx " +
            `WHERE kind=? AND entity_id IN (${IOC_LINKED_IDS_SQL}) ORDER BY ordinal`,
        )
        .all("superTimeline", LINKED_IP) as { detail: string }[];
      const details = plan.map((row) => row.detail).join("\n");
      expect(details).toMatch(/entities_id_idx/);
      expect(details).toMatch(/entity_values_(host_)?lookup_idx/);
      expect(details).not.toMatch(/SCAN entities(?! USING)/);
    } finally {
      db.close();
    }
  });
});

describe("IOC links with many linked events", () => {
  const HOT_IP = "203.0.113.77";
  beforeEach(async () => {
    const many = Array.from({ length: 300 }, (_, i) =>
      event({ id: `hot${i}`, description: `proxy request ${i}`, asset: i === 299 ? "ws9" : "ws1" }),
    );
    const state = await stateStore.load(CASE);
    await stateStore.save({
      ...state,
      forensicTimeline: [...state.forensicTimeline, ...many],
      iocs: [
        ...state.iocs,
        { id: "i7", type: "ip", value: HOT_IP, extractedFrom: many.map((e) => e.id) } as IOC,
      ],
    });
    await superStore.append(CASE, many);
  });

  it.each(["forensic", "super"] as const)(
    "resolves the links once per hunt and pages them all (%s)",
    async (dataset) => {
      const spy = vi.spyOn(caseSqliteWorker, "request");
      const result = await executeHuntQuery({
        caseId: CASE,
        dataset,
        parsed: parseHuntQuery(`ioc="${HOT_IP}" | count`),
        source,
        limits: { scanPageSize: 25 },
      });
      expect(result.rows).toEqual([{ count: 300 }]);
      const ops = spy.mock.calls.map(([message]) => String(message.op));
      expect(ops.filter((op) => op === "iocLinkedIds")).toHaveLength(1);
      expect(ops.filter((op) => op === "iocLinkedPage").length).toBeGreaterThan(1);
      spy.mockRestore();
    },
  );

  it.each(["forensic", "super"] as const)(
    "moves past linked slices the host filter empties (%s)",
    async (dataset) => {
      expect(await hunt(dataset, `ioc="${HOT_IP}" and host.name="ws9"`, 10)).toEqual(["hot299"]);
    },
  );
});
