// #3548: time opening the report-projection analysis panels one after another on a large synthetic
// case, and print a hash of every answer so two checkouts can be compared byte for byte.
// All data is made up: documentation addresses (RFC 5737), placeholder hosts, account and ids.
//
//   npx tsx scripts/bench-panel-loads.ts [--events=20000] [--iocs=4000] [--rounds=2]
//   COLD=1 skips the case-open panels first (an analysis panel is then the first read).
//   SIDE=0 leaves out the scope window, false-positive marks and clock-skew alignment.
//   OUT=<file> writes every answer (generatedAt stripped) as JSON.
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { createHash } from "node:crypto";
import request from "supertest";
import { parseCloudTrail } from "../src/analysis/awsImport.js";
import { StateStore } from "../src/analysis/stateStore.js";
import { emptyState, type Finding, type ForensicEvent, type IOC } from "../src/analysis/stateTypes.js";
import { createApp } from "../src/server.js";
import { CaseStore } from "../src/storage/caseStore.js";
import { ReportWriter } from "../src/reports/reportWriter.js";
import { ScopeStore } from "../src/analysis/scope.js";
import { FalsePositiveStore } from "../src/analysis/falsePositive.js";
import { ClockSkewStore } from "../src/analysis/clockSkewStore.js";
import { caseOpenState } from "../src/routes/caseOpenState.js";

const arg = (name: string, fallback: number): number => {
  const n = Number(process.argv.find((v) => v.startsWith(`--${name}=`))?.split("=")[1]);
  return Number.isSafeInteger(n) && n > 0 ? n : fallback;
};
const EVENTS = arg("events", 20_000);
const IOCS = arg("iocs", 4_000);
const ROUNDS = arg("rounds", 2);
const OUT = process.env.OUT;

const ACCOUNT = "123456789012";
const HOSTS = Array.from({ length: 40 }, (_, i) => `WS-${String(i).padStart(3, "0")}`);
function record(i: number): Record<string, unknown> {
  return {
    eventVersion: "1.08",
    userIdentity: {
      type: "IAMUser",
      principalId: ACCOUNT,
      arn: `arn:aws:iam::${ACCOUNT}:user/u${i % 50}`,
      accountId: ACCOUNT,
      userName: `u${i % 50}`,
    },
    eventTime: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(),
    eventSource: i % 3 ? "s3.amazonaws.com" : "iam.amazonaws.com",
    eventName: ["GetBucketVersioning", "CreateAccessKey", "ConsoleLogin", "AttachUserPolicy"][i % 4],
    awsRegion: "us-west-1",
    sourceIPAddress: `198.51.100.${(i % 250) + 1}`,
    userAgent: "aws-cli/2.0 synthetic",
    requestParameters: { userName: `u${(i + 7) % 50}` },
    responseElements: null,
    eventID: `00000000-3546-4000-8000-${String(i).padStart(12, "0")}`,
    readOnly: false,
    eventType: "AwsApiCall",
    recipientAccountId: ACCOUNT,
  };
}

const SEVS = ["Info", "Low", "Medium", "High", "Critical"];
async function seed() {
  const root = await mkdtemp(join(tmpdir(), "dfir-bench-panels-"));
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const reportWriter = new ReportWriter(cases, stateStore, {
    scope: new ScopeStore(cases),
    falsePositives: new FalsePositiveStore(cases),
    sharedState: caseOpenState(cases, stateStore),
  }); // as runtimeStores wires it
  const app = createApp(cases, { stateStore, reportWriter });
  await request(app)
    .post("/cases")
    .send({ caseId: "c1", name: "bench", investigator: "bench", aiProvider: null });
  const records = Array.from({ length: EVENTS }, (_, i) => record(i));
  const rows = parseCloudTrail(JSON.stringify({ Records: records }), {
    aggregate: false,
    maxEvents: EVENTS,
  }).events.map((e1, i: number) => {
    const e0 = e1 as unknown as Record<string, unknown>;
    const e =
      i % 10 >= 1 && i % 10 <= 3
        ? { timestamp: e0.timestamp, sourceScreenshots: [], mitreTechniques: [] }
        : e0;
    return {
      ...e,
      id: `ev${i}`,
      host: HOSTS[i % HOSTS.length],
      severity: SEVS[(i % 7) % 5],
      mitreTechniques: i % 5 === 0 ? ["T1078", "T1098"] : ((e.mitreTechniques as string[]) ?? []),
      relatedFindingIds: i % 97 === 0 ? [`f${i % 30}`] : [],
      ...(i % 10 === 1
        ? {
            asset: HOSTS[i % HOSTS.length],
            description: `Windows Security Successful logon (EID 4624) - CORP\\u${i % 50} - LogonType=3 - IpAddress=10.0.0.${((i + 10) % HOSTS.length) + 1} - WorkstationName=${HOSTS[(i + 10) % HOSTS.length]} @ ${HOSTS[i % HOSTS.length]} [Network]`,
          }
        : {}),
      ...(i % 10 === 2
        ? {
            asset: HOSTS[i % 5],
            srcIp: `10.0.0.${(i % 5) + 1}`,
            dstIp: `198.51.100.${(i % 7) + 1}`,
            port: 443,
            description: `outbound connection to 198.51.100.${(i % 7) + 1}:443`,
          }
        : {}),
      ...(i % 10 === 3
        ? {
            asset: HOSTS[i % HOSTS.length],
            description: `Process started C:\\Windows\\Temp\\tool${i % 9}.exe sha256=${String(i % 9).repeat(64)} on ${HOSTS[i % HOSTS.length]}`,
            processName: `tool${i % 9}.exe`,
            sha256: String(i % 9).repeat(64),
          }
        : {}),
    };
  });
  const iocs = Array.from({ length: IOCS }, (_, i) => ({
    id: `i${i}`,
    type: i % 2 ? "ip" : "domain",
    value:
      i % 2
        ? i < 500
          ? `198.51.100.${(i % 250) + 1}`
          : `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`
        : `bad${i}.example`,
    firstSeen: "2026-01-01T00:00:00Z",
    ...(i % 2 && i < 500
      ? {
          enrichments: [
            {
              source: "GeoIP",
              verdict: "unknown",
              fetchedAt: "2026-01-01T00:00:00Z",
              lat: 10 + (i % 50),
              lon: 20 + (i % 70),
              country: "Exampleland",
            },
          ],
        }
      : {}),
  }));
  const findings = Array.from({ length: 30 }, (_, i) => ({
    id: `f${i}`,
    title: `Synthetic finding ${i}`,
    description: `Account u${i} created access keys on ${HOSTS[i % HOSTS.length]}`,
    severity: SEVS[1 + (i % 4)],
    confidence: 70,
    mitreTechniques: ["T1078", "T1098"],
    relatedEventIds: [`ev${i * 97}`],
    relatedIocs: [`i${i}`],
    sourceScreenshots: [],
    firstSeen: "2026-01-01T00:00:00Z",
    lastUpdated: "2026-01-01T00:00:00Z",
    status: "open",
  }));
  // Synthetic shapes built loosely on purpose (the bench seeds what the panels read).
  await stateStore.save({
    ...emptyState("c1"),
    forensicTimeline: rows as unknown as ForensicEvent[],
    iocs: iocs as unknown as IOC[],
    findings: findings as unknown as Finding[],
  });
  if (process.env.SIDE !== "0") {
    await new ScopeStore(cases).save("c1", { start: "2026-01-01T00:10:00Z", end: null });
    const now = "2026-01-02T00:00:00Z";
    await new FalsePositiveStore(cases).save("c1", [
      {
        id: "ioc:198.51.100.3",
        kind: "ioc",
        ref: "198.51.100.3",
        reason: "other",
        note: "bench",
        markedAt: now,
        markedBy: "bench",
      },
      {
        id: "event:ev1001",
        kind: "event",
        ref: "ev1001",
        reason: "other",
        note: "bench",
        markedAt: now,
        markedBy: "bench",
      },
      {
        id: "finding:Synthetic finding 4",
        kind: "finding",
        ref: "Synthetic finding 4",
        reason: "other",
        note: "bench",
        markedAt: now,
        markedBy: "bench",
      },
    ]);
    const cs = new ClockSkewStore(cases);
    await cs.save("c1", { ...(await cs.load("c1")), alignEnabled: true, overrides: { "ws-001": 120000 } });
  }
  return { app, root };
}

const PANELS = [
  "asset-graph",
  "evidence-graph",
  "lateral-paths",
  "phases",
  "beacon-candidates",
  "anomalies",
  "ioc-sources",
  "adversary-hints",
  "host-ranking",
  "d3fend-countermeasures",
  "attack-mitigations",
  "geo-map",
];
const CASE_OPEN = ["ioc-risk", "cockpit"]; // full-state case-open panels (caseOpenState)

const { app, root } = await seed();
const bodies: Record<string, string> = {};
try {
  const rss0 = process.memoryUsage().rss;
  for (let r = 0; r < ROUNDS; r++) {
    let total = 0;
    const line: string[] = [];
    for (const p of process.env.COLD ? PANELS : [...CASE_OPEN, ...PANELS]) {
      const t0 = performance.now();
      const res = await request(app).get(`/cases/c1/${p}`);
      const ms = performance.now() - t0;
      if (res.status !== 200) throw new Error(`${p} answered ${res.status}: ${res.text.slice(0, 200)}`);
      total += ms;
      line.push(`${p}=${ms.toFixed(0)}`);
      const txt = res.text.replace(/"generatedAt":"[^"]*"/g, "");
      const h = createHash("sha256").update(txt).digest("hex").slice(0, 12);
      if (r === 0) bodies[p] = txt;
      else if (bodies[p] !== txt) line.push(`(${p} BODY CHANGED)`);
      if (r === 0) line[line.length - 1] += `#${h}/${txt.length}`;
    }
    process.stdout.write(`round ${r}: total ${total.toFixed(0)} ms | ${line.join(" ")}\n`);
  }
  global.gc?.();
  process.stdout.write(
    `rss now ${(process.memoryUsage().rss / 1e6).toFixed(0)} MB (start ${(rss0 / 1e6).toFixed(0)} MB) heapUsed ${(process.memoryUsage().heapUsed / 1e6).toFixed(0)} MB\n`,
  );
  if (OUT) await writeFile(OUT, JSON.stringify(bodies));
} finally {
  await rm(root, { recursive: true, force: true });
}
process.exit(0);
