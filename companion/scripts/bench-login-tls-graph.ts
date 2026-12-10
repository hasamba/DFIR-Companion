// Times the login graph, a login-graph edge drill-down, and the TLS graph on a synthetic large case
// (#3507). Every value below is made up. Run from companion/:
//   npx tsx scripts/bench-login-tls-graph.ts --rows=370000 --forensic=27000 --runs=3
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import request from "supertest";
import { CaseStore } from "../src/storage/caseStore.js";
import { StateStore } from "../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../src/analysis/superTimelineStore.js";
import { createApp } from "../src/server.js";
import { createCanonicalEvent } from "../src/analysis/canonicalEvent.js";
import { emptyState, type ForensicEvent } from "../src/analysis/stateTypes.js";
import type { TlsGraphBlock } from "../src/analysis/canonicalTls.js";
import { LoginGraphBuilder, loginEdgeEvents, type LoginEdgeEvent } from "../src/analysis/loginGraph.js";
import { buildTlsCaseGraph, tlsCaseGraphReads } from "../src/analysis/tlsCaseGraph.js";

const arg = (name: string, fallback: number): number => {
  const raw = process.argv.find((v) => v.startsWith(`--${name}=`))?.slice(name.length + 3);
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : fallback;
};
const ROWS = arg("rows", 370_000);
const FORENSIC = arg("forensic", 27_000);
const RUNS = arg("runs", 3);
const BEFORE_RUNS = arg("before-runs", 2);
const CHUNK = 10_000;
const HOSTS = arg("hosts", 40); // --hosts=1 puts every row on one host: the prefilter's worst case
const EXTRA = process.argv.includes("--extra"); // also time a reopen after one more row arrives
const ACCOUNTS = 60;

const base = (i: number, prefix: string): Omit<ForensicEvent, "description"> => ({
  id: `${prefix}-${i}`,
  timestamp: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(),
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: `WS-${String(i % HOSTS).padStart(3, "0")}`,
  sources: ["bench"],
});

type CanonicalInput = Parameters<typeof createCanonicalEvent>[0];
// Time, evidence and producer every synthetic envelope carries.
const canon = (
  e: { id: string; timestamp: string },
  fields: Omit<CanonicalInput, "time" | "evidence" | "producer">,
) =>
  createCanonicalEvent({
    time: { observed: e.timestamp, normalized: e.timestamp },
    evidence: { rawRecords: [{ source: "bench", locator: `bench.log:${e.id}` }] },
    producer: { importer: "bench", parserVersion: "1", mappingVersion: "bench-v1" },
    ...fields,
  });

function logonRow(i: number): ForensicEvent {
  const e = base(i, "logon");
  const account = `EXAMPLE\\user${i % ACCOUNTS}`;
  const failed = i % 9 === 0;
  const logonType = [2, 3, 10][i % 3];
  return {
    ...e,
    description: `Windows Security ${failed ? "Failed" : "Successful"} logon - ${account} @ ${e.asset}`,
    canonical: canon(e, {
      event: { category: "authentication", type: "logon", outcome: failed ? "failed" : "success" },
      actor: { kind: "account", name: account },
      target: { kind: "host", name: e.asset! },
      account: { name: account, domain: "EXAMPLE" },
      authentication: { logonType },
      network: { source: { address: `192.0.2.${(i % 250) + 1}` } },
    }),
  };
}

function tlsRow(i: number): ForensicEvent {
  const fp = (i % 500).toString(16).padStart(64, "0");
  const block: TlsGraphBlock = {
    node: { kind: "certificate", id: fp, alg: "sha256" },
    sensor: { name: `sensor-${i % 4}` },
    names: { count: 1, listed: [`host${i % 500}.example.test`] },
    servers: { count: 1, listed: ["203.0.113.9:443"] },
    clientAddresses: { count: 1, listed: ["198.51.100.5"] },
    first: "2026-01-01T00:00:00.000Z",
    last: "2026-01-01T01:00:00.000Z",
    sessions: 2,
    leads: [],
    coverage: { sessionsRead: 2, sessionsTotal: 2, certificatesRead: 0, certificatesTotal: 0 },
    basis: "records in this upload only; no contact with any observed infrastructure",
  };
  const e = base(i, "tls");
  return {
    ...e,
    description: `TLS-graph certificate ${fp.slice(0, 8)}`,
    importBatchId: `batch-${i % 3}`,
    canonical: canon(e, { event: { category: "network", type: "tls-graph" }, tlsGraph: block }),
  };
}

function processRow(i: number, prefix = "proc"): ForensicEvent {
  const e = base(i, prefix);
  const commandLine = `powershell.exe -NoProfile -File C:\\Scripts\\task${i % 300}.ps1`;
  return {
    ...e,
    description: `Process execution ${commandLine}`,
    processName: "powershell.exe",
    commandLine,
    canonical: canon(e, {
      event: { category: "process", type: "observation" },
      target: { kind: "host", name: e.asset! },
      process: { name: "powershell.exe", commandLine },
    }),
  };
}

// ~20% logons, ~1.5% TLS-graph rows, the rest process rows.
const rowAt = (i: number): ForensicEvent =>
  i % 5 === 0 ? logonRow(i) : i % 67 === 1 ? tlsRow(i) : processRow(i);

async function time(label: string, fn: () => Promise<{ status: number; body: unknown }>): Promise<unknown> {
  const runs: number[] = [];
  let body: unknown;
  for (let r = 0; r < RUNS; r++) {
    const t = performance.now();
    const res = await fn();
    runs.push(Math.round(performance.now() - t));
    if (res.status !== 200) throw new Error(`${label}: HTTP ${res.status} ${JSON.stringify(res.body)}`);
    body = res.body;
  }
  process.stdout.write(`${JSON.stringify({ label, ms: runs, heapMiB: heapMiB() })}\n`);
  return body;
}

/** Times a direct call: the pre-#3507 route bodies, run in the same process on the same case. */
async function timeDirect<T>(label: string, fn: () => Promise<T>): Promise<T> {
  const runs: number[] = [];
  let out: T | undefined;
  for (let r = 0; r < BEFORE_RUNS; r++) {
    const t = performance.now();
    out = await fn();
    JSON.stringify(out); // the route serializes its answer
    runs.push(Math.round(performance.now() - t));
  }
  process.stdout.write(`${JSON.stringify({ label, ms: runs, heapMiB: heapMiB() })}\n`);
  return out as T;
}

const heapMiB = (): number => Math.round(process.memoryUsage().heapUsed / 1024 / 1024);

const root = await mkdtemp(join(tmpdir(), "dfir-bench-3507-"));
try {
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases, ROWS + 1);
  const caseId = "bench-3507";
  await cases.createCase({ caseId, name: caseId, investigator: "benchmark", aiProvider: null });
  await stateStore.save(emptyState(caseId));
  for (let start = 0; start < FORENSIC; start += CHUNK) {
    const n = Math.min(CHUNK, FORENSIC - start);
    await stateStore.appendForensicEvents(
      caseId,
      Array.from({ length: n }, (_, k) => processRow(start + k, "forensic")),
    );
  }
  for (let start = 0; start < ROWS; start += CHUNK) {
    const n = Math.min(CHUNK, ROWS - start);
    await superTimelineStore.append(
      caseId,
      Array.from({ length: n }, (_, k) => rowAt(start + k)),
    );
  }
  const app = createApp(cases, { stateStore, superTimelineStore });
  process.stdout.write(
    `${JSON.stringify({ rows: ROWS, forensic: FORENSIC, runs: RUNS, heapMiB: heapMiB() })}\n`,
  );

  // BEFORE: the route bodies as they were on master before #3507, verbatim but for the response.
  const store = superTimelineStore;
  const beforeGraph = await timeDirect("before: login-graph (full scan)", async () => {
    const g = new LoginGraphBuilder();
    for await (const batch of store.eventBatches(caseId)) g.add(batch);
    return g.build(500);
  });
  const top = beforeGraph.edges[0];
  if (!top) throw new Error("no login edges");
  const edgeQuery = {
    account: top.source.replace(/^account:/, ""),
    host: beforeGraph.nodes.find((n) => n.id === top.target)?.name ?? "",
    type: top.logonType,
    outcome: top.outcome,
    limit: 50,
  };
  const beforeEdge = await timeDirect("before: login-graph/edge-events (full scan)", async () => {
    let total = 0;
    const events: LoginEdgeEvent[] = [];
    for await (const batch of store.eventBatches(caseId)) {
      const partial = loginEdgeEvents(batch, edgeQuery);
      total += partial.total;
      if (events.length < 50) events.push(...partial.events.slice(0, 50 - events.length));
    }
    return { events, total };
  });
  const forensic = (await stateStore.load(caseId)).forensicTimeline;
  const beforeTls = await timeDirect("before: tls-graph (super-timeline scan + build)", async () => {
    const rows = await store.collect(caseId, (e) => (tlsCaseGraphReads(e) ? e : undefined));
    return buildTlsCaseGraph([...forensic, ...rows]);
  });

  // AFTER: the routes as they are now. Run 1 is a cold memo; the rest are warm.
  const graph = (await time("login-graph", () => request(app).get(`/cases/${caseId}/login-graph`))) as {
    edges: { source: string; target: string; logonType: string; outcome: string; count: number }[];
  };
  const edge = top;
  const q = new URLSearchParams({ ...edgeQuery, limit: "50" });
  const edgeBody = (await time("login-graph/edge-events", () =>
    request(app).get(`/cases/${caseId}/login-graph/edge-events?${q}`),
  )) as { total: number; events: unknown[] };
  process.stdout.write(`${JSON.stringify({ edgeCount: edge.count, edgeTotal: edgeBody.total })}\n`);
  const tls = (await time("tls-graph", () => request(app).get(`/cases/${caseId}/tls-graph`))) as {
    nodes?: unknown[];
  };
  process.stdout.write(`${JSON.stringify({ tlsNodes: tls.nodes?.length ?? 0 })}\n`);
  // Same answers: the before bodies and the routes agree.
  const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
  const strip = <T extends object>(o: T) => ({ ...o, generated: undefined, generatedAt: undefined });
  process.stdout.write(
    `${JSON.stringify({
      parity: {
        loginGraph: same(strip(graph), strip(beforeGraph)),
        edgeEvents: same(edgeBody, beforeEdge),
        tlsGraph: same(strip(tls), strip(JSON.parse(JSON.stringify(beforeTls)))),
      },
    })}\n`,
  );
  if (EXTRA) {
    await superTimelineStore.append(caseId, [logonRow(ROWS + 1)]);
    await time("login-graph after one appended row", () => request(app).get(`/cases/${caseId}/login-graph`));
    await time("tls-graph after one appended row", () => request(app).get(`/cases/${caseId}/tls-graph`));
  }
} finally {
  await rm(root, { recursive: true, force: true });
}
