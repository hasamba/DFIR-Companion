// #3505: time GET /cases/:id/trusted-activity on a synthetic large case. Every star or tag click
// broadcasts tags_changed and the dashboard re-asks this route, so its cost is paid per click.
// All data is made up: documentation addresses (RFC 5737), a placeholder account and fake ids.
//
//   npx tsx scripts/bench-trusted-activity.ts [--events=27000] [--iocs=44000] [--tags=200000]
//     [--trusted=2000] [--runs=10]
//
// Two cases are timed: one with no attribution marks (the common case) and one where a
// responder address is marked `ours`, so its routine rows carry trusted-activity tags.
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import request from "supertest";
import { parseCloudTrail } from "../src/analysis/awsImport.js";
import { percentile } from "../src/analysis/operationalDiagnostics.js";
import { StateStore } from "../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent, type IOC } from "../src/analysis/stateTypes.js";
import { TagsStore, type NewTag } from "../src/analysis/tags.js";
import { createApp } from "../src/server.js";
import { CaseStore } from "../src/storage/caseStore.js";

const arg = (name: string, fallback: number): number => {
  const raw = process.argv.find((v) => v.startsWith(`--${name}=`))?.split("=")[1];
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : fallback;
};
const EVENTS = arg("events", 27_000);
const IOCS = arg("iocs", 44_000);
const TAGS = arg("tags", 200_000);
const TRUSTED = Math.min(arg("trusted", 2_000), EVENTS);
const RUNS = arg("runs", 10);
const OURS_IP = "203.0.113.10";
const ACCOUNT = "123456789012";

function record(i: number): Record<string, unknown> {
  const ours = i < TRUSTED;
  return {
    eventVersion: "1.08",
    userIdentity: {
      type: "Root",
      principalId: ACCOUNT,
      arn: `arn:aws:iam::${ACCOUNT}:root`,
      accountId: ACCOUNT,
    },
    eventTime: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(),
    eventSource: "s3.amazonaws.com",
    eventName: ours ? "ListBuckets" : "GetBucketVersioning",
    awsRegion: "us-west-1",
    sourceIPAddress: ours ? OURS_IP : `198.51.100.${(i % 250) + 1}`,
    userAgent: "aws-cli/2.0 synthetic",
    requestParameters: null,
    responseElements: null,
    eventID: `00000000-3505-4000-8000-${String(i).padStart(12, "0")}`,
    readOnly: true,
    eventType: "AwsApiCall",
    recipientAccountId: ACCOUNT,
  };
}

function iocAt(i: number): IOC {
  return {
    id: `i${i}`,
    type: "ip",
    value: `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`,
    firstSeen: "2026-01-01T00:00:00Z",
  };
}

async function seed(): Promise<{ app: ReturnType<typeof createApp>; root: string }> {
  const root = await mkdtemp(join(tmpdir(), "dfir-bench-trusted-"));
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const tagsStore = new TagsStore(cases);
  const app = createApp(cases, { stateStore, tagsStore });
  await request(app)
    .post("/cases")
    .send({ caseId: "c1", name: "bench", investigator: "bench", aiProvider: null });
  const records = Array.from({ length: EVENTS }, (_, i) => record(i));
  const rows = parseCloudTrail(JSON.stringify({ Records: records }), {
    aggregate: false,
    maxEvents: EVENTS,
  }).events.map((e, i) => ({ ...e, id: `ev${i}` })) as ForensicEvent[];
  await stateStore.save({
    ...emptyState("c1"),
    forensicTimeline: rows,
    iocs: Array.from({ length: IOCS }, (_, i) => iocAt(i)),
  });
  if (rows.length !== EVENTS) throw new Error(`parsed ${rows.length} rows, wanted ${EVENTS}`);
  const perRow = Math.ceil(TAGS / rows.length);
  const tags: NewTag[] = [];
  for (const row of rows)
    for (let k = 0; k < perRow && tags.length < TAGS; k++)
      tags.push({
        targetType: "event",
        targetId: row.id,
        author: `tagger:bench-rule-${k}`,
        label: `bench-${k}`,
      });
  if (tags.length !== TAGS) throw new Error(`seeded ${tags.length} tags, wanted ${TAGS}`);
  for (let start = 0; start < tags.length; start += 20_000)
    await tagsStore.addMany("c1", tags.slice(start, start + 20_000));
  return { app, root };
}

async function time(app: ReturnType<typeof createApp>): Promise<{ p50: number; p95: number; count: number }> {
  const runs: number[] = [];
  let count = 0;
  for (let i = 0; i < RUNS; i++) {
    const t0 = performance.now();
    const res = await request(app).get("/cases/c1/trusted-activity");
    runs.push(performance.now() - t0);
    if (res.status !== 200) throw new Error(`route answered ${res.status}: ${JSON.stringify(res.body)}`);
    count = res.body.count;
  }
  return { p50: percentile(runs, 0.5), p95: percentile(runs, 0.95), count };
}

const { app, root } = await seed();
try {
  const none = await time(app);
  const put = await request(app)
    .put("/cases/c1/ioc-attribution")
    .send({ value: OURS_IP, label: "ours", actor: "bench" });
  if (put.status !== 200) throw new Error(`mark failed: ${put.status}`);
  const marked = await time(app);
  if (none.count !== 0 || marked.count !== TRUSTED)
    throw new Error(`trusted counts ${none.count}/${marked.count}, wanted 0/${TRUSTED}`);
  const fmt = (r: { p50: number; p95: number; count: number }) =>
    `p50 ${r.p50.toFixed(1)} ms, p95 ${r.p95.toFixed(1)} ms, ${r.count} trusted row(s)`;
  process.stdout.write(
    `events=${EVENTS} iocs=${IOCS} tags=${TAGS} runs=${RUNS}\n` +
      `no marks:     ${fmt(none)}\n` +
      `ours marked:  ${fmt(marked)}\n`,
  );
} finally {
  await rm(root, { recursive: true, force: true });
}
