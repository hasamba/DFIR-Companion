// #3507: the login graph is reused through the scan memo, and an edge's events are read through a
// host prefilter. Both must answer exactly what the full scans they replace answered.
import { describe, it, expect, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import {
  buildLoginGraph,
  loginEdgeEvents,
  type LoginEdgeEventsQuery,
} from "../../src/analysis/loginGraph.js";
import { loadLoginEdgeEvents } from "../../src/analysis/loginGraphLoad.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const base = (id: string, timestamp: string, asset?: string): ForensicEvent => ({
  id,
  timestamp,
  description: `row ${id}`,
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...(asset !== undefined ? { asset } : {}),
});

/** A current-format logon row. `target` is the canonical host; `asset` may differ or be absent. */
function logon(
  id: string,
  timestamp: string,
  o: { account: string; target?: string; asset?: string; type?: number; failed?: boolean },
): ForensicEvent {
  return {
    ...base(id, timestamp, o.asset),
    canonical: createCanonicalEvent({
      time: { observed: timestamp, normalized: timestamp },
      evidence: { rawRecords: [{ source: "synthetic", locator: `synthetic.log:${id}` }] },
      producer: { importer: "synthetic", parserVersion: "1", mappingVersion: "synthetic-v1" },
      event: { category: "authentication", type: "logon", outcome: o.failed ? "failed" : "success" },
      actor: { kind: "account", name: o.account },
      ...(o.target !== undefined ? { target: { kind: "host", name: o.target } } : {}),
      authentication: { logonType: o.type ?? 3 },
      network: { source: { address: "192.0.2.7" } },
    }),
  };
}

/** A pre-schema row: no envelope, the logon recovered from its description on read. */
const legacy = (id: string, timestamp: string, account: string, host: string): ForensicEvent => ({
  ...base(id, timestamp, host),
  description: `Windows Security Successful logon (EID 4624) - ${account} - LogonType=3 - IpAddress=192.0.2.8 @ ${host}`,
});

const filler = (id: string, timestamp: string, asset: string): ForensicEvent => ({
  ...base(id, timestamp, asset),
  canonical: createCanonicalEvent({
    time: { observed: timestamp, normalized: timestamp },
    evidence: { rawRecords: [{ source: "synthetic", locator: `synthetic.log:${id}` }] },
    producer: { importer: "synthetic", parserVersion: "1", mappingVersion: "synthetic-v1" },
    event: { category: "process", type: "observation" },
    process: { name: "cmd.exe", commandLine: "cmd.exe /c whoami" },
  }),
});

const at = (i: number): string => new Date(Date.UTC(2026, 5, 10) + i * 1000).toISOString();

/**
 * More than two of the route's 1,000-row batches. The edge rows straddle the batch edges with
 * mixed timestamp precision (storage order and string order disagree), and some rows are undated.
 */
function caseRows(): ForensicEvent[] {
  const hosts = ["SRV-01", "Srv-02", "Kiosk-03", "ΟΔΟΣ", "SRV_%04"];
  const rows: ForensicEvent[] = [];
  for (let i = 0; i < 2600; i++) {
    const ts = at(i);
    const host = hosts[i % hosts.length];
    if (i % 7 === 0) rows.push(logon(`l${i}`, ts, { account: "EXAMPLE\\alice", target: host, asset: host }));
    else if (i % 11 === 0)
      rows.push(logon(`t${i}`, ts, { account: "EXAMPLE\\bob", target: host, asset: "OTHER" }));
    else if (i % 13 === 0)
      rows.push(logon(`a${i}`, ts, { account: "EXAMPLE\\carol", asset: host, type: 10 }));
    else if (i % 17 === 0) rows.push(legacy(`g${i}`, ts, "EXAMPLE\\dave", host));
    else if (i % 19 === 0)
      rows.push(logon(`f${i}`, ts, { account: "EXAMPLE\\alice", target: host, failed: true }));
    else rows.push(filler(`p${i}`, ts, host));
  }
  // Batch edges at rank 999/1000 and 1999/2000: same edge, mixed precision, on both sides.
  const edge = (id: string, ts: string) => logon(id, ts, { account: "EXAMPLE\\alice", target: "SRV-01" });
  rows[999] = edge("edge-a", "2026-06-10T00:16:39Z");
  rows[1000] = edge("edge-b", "2026-06-10T00:16:39.000Z");
  rows[1999] = edge("edge-c", "2026-06-10T00:33:19.5Z");
  rows[2000] = edge("edge-d", "2026-06-10T00:33:19.500Z");
  // Undated rows sort after every dated one, in the last batch.
  rows.push(
    edge("undated-1", ""),
    edge("undated-2", "not a time"),
    legacy("undated-3", "", "EXAMPLE\\dave", "SRV-01"),
  );
  return rows;
}

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-logingraph-parity-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const superTimelineStore = new SuperTimelineStore(store, 10_000);
  const app = createApp(store, { stateStore, superTimelineStore });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, superTimelineStore };
}

/** The pre-#3507 route, verbatim, over the whole store's batches (read once per test). */
function fullReadEdgeEvents(batches: readonly ForensicEvent[][], q: LoginEdgeEventsQuery) {
  let total = 0;
  const events: ReturnType<typeof loginEdgeEvents>["events"] = [];
  for (const batch of batches) {
    const partial = loginEdgeEvents(batch, q);
    total += partial.total;
    if (events.length < q.limit) events.push(...partial.events.slice(0, q.limit - events.length));
  }
  return { events, total };
}

async function storeBatches(store: SuperTimelineStore): Promise<ForensicEvent[][]> {
  const out: ForensicEvent[][] = [];
  for await (const batch of store.eventBatches("c1")) out.push(batch);
  return out;
}

async function allRows(store: SuperTimelineStore): Promise<ForensicEvent[]> {
  const out: ForensicEvent[] = [];
  for await (const batch of store.eventBatches("c1")) out.push(...batch);
  return out;
}

describe("login-graph edge events through the host prefilter (#3507)", () => {
  it("answers every edge, at every limit, exactly as the full read did", async () => {
    const { app, superTimelineStore } = await harness();
    await superTimelineStore.append("c1", caseRows());
    const batches = await storeBatches(superTimelineStore);
    expect(batches.length).toBe(3);
    const graph = buildLoginGraph(batches.flat(), 10_000);
    expect(graph.edges.length).toBeGreaterThan(15);
    const hostName = new Map(graph.nodes.map((n) => [n.id, n.name]));
    for (const edge of graph.edges) {
      for (const limit of [1, 50]) {
        const account = edge.source.replace(/^account:/, "");
        const name = hostName.get(edge.target)!;
        const q = { account, host: name, type: edge.logonType, outcome: edge.outcome, limit };
        const expected = fullReadEdgeEvents(batches, q);
        // The dashboard sends the host's display name; upper-case it too, to cross case folding.
        for (const host of limit === 1 ? [name] : [name, name.toUpperCase()]) {
          const res = await request(app)
            .get("/cases/c1/login-graph/edge-events")
            .query({ account, host, type: edge.logonType, outcome: edge.outcome, limit });
          expect(res.status).toBe(200);
          expect(res.body, `${account} ${host} ${edge.logonType} ${limit}`).toEqual(expected);
        }
      }
    }
  }, 60_000);

  it("keeps the batch edges: rows straddling them come back in the full read's order", async () => {
    const { superTimelineStore } = await harness();
    await superTimelineStore.append("c1", caseRows());
    const q = {
      account: "EXAMPLE\\alice",
      host: "srv-01",
      type: "Network",
      outcome: "success" as const,
      limit: 500,
    };
    const got = await loadLoginEdgeEvents(superTimelineStore, "c1", q);
    expect(got).toEqual(fullReadEdgeEvents(await storeBatches(superTimelineStore), q));
    const ids = got.events.map((e) => e.id);
    for (const id of ["edge-a", "edge-b", "edge-c", "edge-d", "undated-1", "undated-2"])
      expect(ids).toContain(id);
  });

  it("reads fewer rows than the whole store, and never drops a row of the host", async () => {
    const { superTimelineStore } = await harness();
    await superTimelineStore.append("c1", caseRows());
    const full = await allRows(superTimelineStore);
    const seen: ForensicEvent[] = [];
    for await (const batch of superTimelineStore.eventBatchesWithText("c1", "KIOSK-03")) seen.push(...batch);
    expect(seen.length).toBeLessThan(full.length / 2);
    const kept = new Set(seen.map((e) => e.id));
    // Every row that names the host anywhere (asset or canonical target, any case) is a candidate.
    const named = full.filter((e) => JSON.stringify(e).toLowerCase().includes("Kiosk-03".toLowerCase()));
    expect(named.length).toBeGreaterThan(50);
    for (const e of named) expect(kept.has(e.id), e.id).toBe(true);
  });

  it("filters legacy rows by their stored host too, with the full read's answer", async () => {
    const { app, superTimelineStore } = await harness();
    const rows = Array.from({ length: 2400 }, (_, i) =>
      legacy(`old${i}`, at(i), `EXAMPLE\\user${i % 4}`, i % 50 === 0 ? "Lab-Sparse" : "LAB-BUSY"),
    );
    await superTimelineStore.append("c1", rows);
    const read = async (term: string) => {
      const out: ForensicEvent[] = [];
      for await (const batch of superTimelineStore.eventBatchesWithText("c1", term)) out.push(...batch);
      return out;
    };
    expect(await read("ABSENT-HOST")).toEqual([]);
    expect((await read("lab-sparse")).map((e) => e.id)).toEqual(
      rows.filter((e) => e.asset === "Lab-Sparse").map((e) => e.id),
    );
    const batches = await storeBatches(superTimelineStore);
    for (const host of ["LAB-SPARSE", "lab-busy"]) {
      const q = { account: "EXAMPLE\\user0", host, type: "Network", outcome: "success" as const, limit: 7 };
      const res = await request(app).get("/cases/c1/login-graph/edge-events").query(q);
      expect(res.body.total).toBeGreaterThan(0);
      expect(res.body).toEqual(fullReadEdgeEvents(batches, q));
    }
  });

  it("an empty case and an unknown host answer an empty list", async () => {
    const { app, superTimelineStore } = await harness();
    const empty = await request(app).get("/cases/c1/login-graph/edge-events?account=a&host=h");
    expect(empty.body).toEqual({ events: [], total: 0 });
    await superTimelineStore.append("c1", caseRows());
    const none = await request(app).get(
      "/cases/c1/login-graph/edge-events?account=EXAMPLE%5Calice&host=NOPE",
    );
    expect(none.body).toEqual({ events: [], total: 0 });
  });
});

describe("login graph through the scan memo (#3507)", () => {
  it("reads the store once while the rows stay the same, and again after they change", async () => {
    const { app, superTimelineStore } = await harness();
    await superTimelineStore.append("c1", caseRows());
    const scans = vi.spyOn(superTimelineStore, "eventBatches");
    const first = await request(app).get("/cases/c1/login-graph");
    const capped = await request(app).get("/cases/c1/login-graph?maxEdges=3");
    const again = await request(app).get("/cases/c1/login-graph");
    expect(scans).toHaveBeenCalledTimes(1);
    scans.mockRestore();
    const strip = (b: Record<string, unknown>) => ({ ...b, generatedAt: undefined });
    expect(strip(again.body)).toEqual(strip(first.body));
    expect(strip(first.body)).toEqual(strip({ ...buildLoginGraph(await allRows(superTimelineStore)) }));
    expect(capped.body.edges).toEqual(first.body.edges.slice(0, 3));

    await superTimelineStore.append("c1", [
      logon("late-1", at(5000), { account: "EXAMPLE\\erin", target: "SRV-09" }),
    ]);
    const after = await request(app).get("/cases/c1/login-graph");
    expect(after.body.totalEdges).toBe(first.body.totalEdges + 1);
    expect(strip(after.body)).toEqual(strip({ ...buildLoginGraph(await allRows(superTimelineStore)) }));
  });
});
