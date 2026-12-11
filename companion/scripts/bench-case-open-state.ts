// Time GET /cases/:id/state (the case-open read) on a large synthetic case, sample peak RSS while
// each request runs, and print a hash of every answer so two checkouts can be compared byte for byte.
// All data is made up: documentation addresses (RFC 5737), placeholder hosts, accounts and ids.
//
//   npx tsx --expose-gc scripts/bench-case-open-state.ts [--events=27000] [--iocs=5000] [--rounds=3]
//   ROOT=<dir> seeds the case there once and reuses it on the next run (compare checkouts on one file).
//   OUT=<file> writes every answer as JSON.
//   TEXT=wide seeds multiline event text and a non-Latin-1 host name (JSON escapes, two-byte strings).
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";
import { createHash } from "node:crypto";
import request from "supertest";
import { StateStore } from "../src/analysis/stateStore.js";
import { emptyState, type Finding, type ForensicEvent, type IOC } from "../src/analysis/stateTypes.js";
import { createApp } from "../src/server.js";
import { CaseStore } from "../src/storage/caseStore.js";

const arg = (name: string, fallback: number): number => {
  const n = Number(process.argv.find((v) => v.startsWith(`--${name}=`))?.split("=")[1]);
  return Number.isSafeInteger(n) && n > 0 ? n : fallback;
};
const EVENTS = arg("events", 27_000);
const IOCS = arg("iocs", 5_000);
const ROUNDS = arg("rounds", 3);
const OUT = process.env.OUT;
const WIDE = process.env.TEXT === "wide";
const HOSTS = Array.from({ length: 40 }, (_, i) => `${WIDE ? "端末" : "WS"}-${String(i).padStart(3, "0")}`);
const SEVS = ["Low", "Medium", "High", "Critical"];

function event(i: number): Record<string, unknown> {
  const host = HOSTS[i % HOSTS.length];
  return {
    id: `ev${i}`,
    timestamp: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(),
    host,
    source: i % 3 ? "Sysmon" : "Security",
    severity: SEVS[i % 4],
    description:
      (WIDE
        ? "An account was successfully logged on.\r\n\r\nSubject:\r\n\tSecurity ID:\t\tS-1-5-18\r\n\t"
        : "") +
      `Process started C:\\Windows\\Temp\\tool${i % 9}.exe -enc ${"QQBCAEMA".repeat(12)} ` +
      `by CORP\\u${i % 50} on ${host} parent=C:\\Windows\\System32\\cmd.exe`,
    mitreTechniques: i % 5 === 0 ? ["T1059.001", "T1078"] : ["T1059.001"],
    relatedFindingIds: i % 97 === 0 ? [`f${i % 30}`] : [],
    sourceScreenshots: [],
    path: `C:\\collect\\${host}\\Sysmon.evtx`,
    processName: `tool${i % 9}.exe`,
    sha256: String(i % 9).repeat(64),
    commandLine: `powershell.exe -nop -w hidden -enc ${"SQBFAFgA".repeat(40)}`,
    user: `CORP\\u${i % 50}`,
    srcIp: `10.0.0.${(i % 200) + 1}`,
    dstIp: `198.51.100.${(i % 250) + 1}`,
    port: 443,
    raw: {
      EventID: 1,
      RecordNumber: i,
      Channel: "Microsoft-Windows-Sysmon/Operational",
      note: "x".repeat(300),
    },
  };
}

async function seed(root: string): Promise<void> {
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const app = createApp(cases, { stateStore });
  await request(app)
    .post("/cases")
    .send({ caseId: "c1", name: "bench", investigator: "bench", aiProvider: null });
  const iocs = Array.from({ length: IOCS }, (_, i) => ({
    id: `i${i}`,
    type: i % 2 ? "ip" : "domain",
    value: i % 2 ? `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}` : `bad${i}.example`,
    firstSeen: "2026-01-01T00:00:00Z",
  }));
  const findings = Array.from({ length: 30 }, (_, i) => ({
    id: `f${i}`,
    title: `Synthetic finding ${i}`,
    description: `Encoded PowerShell on ${HOSTS[i % HOSTS.length]}`,
    severity: SEVS[i % 4],
    confidence: 70,
    mitreTechniques: ["T1059.001"],
    relatedEventIds: [`ev${i * 97}`],
    relatedIocs: [`i${i}`],
    sourceScreenshots: [],
    firstSeen: "2026-01-01T00:00:00Z",
    lastUpdated: "2026-01-01T00:00:00Z",
    status: "open",
  }));
  await stateStore.save({
    ...emptyState("c1"),
    forensicTimeline: Array.from({ length: EVENTS }, (_, i) => event(i)) as unknown as ForensicEvent[],
    iocs: iocs as unknown as IOC[],
    findings: findings as unknown as Finding[],
  });
}

// Peak RSS from the kernel (VmHWM, reset through clear_refs), so a synchronous parse on the main
// thread cannot hide its peak from an event-loop sampler. Linux only; elsewhere it reads 0.
function resetPeak(): void {
  try {
    writeFileSync("/proc/self/clear_refs", "5");
  } catch {
    // not Linux: the peak then reads as the process's lifetime peak
  }
}
function peakRss(): number {
  try {
    const m = /VmHWM:\s+(\d+) kB/.exec(readFileSync("/proc/self/status", "utf8"));
    return m ? Number(m[1]) * 1024 : 0;
  } catch {
    return 0;
  }
}

async function timed(app: ReturnType<typeof createApp>, urls: string[]) {
  global.gc?.();
  const before = process.memoryUsage().rss;
  resetPeak();
  const loop = monitorEventLoopDelay({ resolution: 5 });
  loop.enable();
  const t0 = performance.now();
  const responses = await Promise.all(urls.map((url) => request(app).get(url)));
  const ms = performance.now() - t0;
  loop.disable();
  for (const [i, res] of responses.entries())
    if (res.status !== 200) throw new Error(`${urls[i]} answered ${res.status}: ${res.text.slice(0, 200)}`);
  const peak = peakRss();
  return { ms, peak, grew: peak - before, loopMax: loop.max / 1e6, texts: responses.map((r) => r.text) };
}

const temporary = !process.env.ROOT;
const root = process.env.ROOT ?? (await mkdtemp(join(tmpdir(), "dfir-bench-state-")));
if (!existsSync(join(root, "c1"))) {
  await mkdir(root, { recursive: true });
  const t0 = performance.now();
  await seed(root);
  process.stdout.write(
    `seeded ${EVENTS} events, ${IOCS} IOCs in ${((performance.now() - t0) / 1000).toFixed(1)} s\n`,
  );
}
const cases = new CaseStore(root);
const stateStore = new StateStore(cases);
const app = createApp(cases, { stateStore });
const URLS = [
  "/cases/c1/state",
  "/cases/c1/state?timelineCursor=10000&timelineLimit=10000",
  "/cases/c1/state?timelineLimit=500",
  "/cases/c1/state?q=tool3.exe",
  "/cases/c1/state?timelineLimit=0",
];
// Concurrent distinct pages: two dashboards opening different pages at once.
const SCENARIOS: Array<{ name: string; urls: string[] }> = [
  { name: "first", urls: [URLS[0]] },
  { name: "second", urls: [URLS[1]] },
  { name: "500", urls: [URLS[2]] },
  { name: "search", urls: [URLS[3]] },
  { name: "zero", urls: [URLS[4]] },
  { name: "both-pages", urls: [URLS[0], URLS[1]] },
];
const bodies: Record<string, string> = {};
try {
  await request(app).get(URLS[2]); // warm the worker and the module graph
  for (let r = 0; r < ROUNDS; r++) {
    const line: string[] = [];
    for (const { name, urls } of SCENARIOS) {
      const { ms, peak, grew, loopMax, texts } = await timed(app, urls);
      texts.forEach((text, i) => {
        const key = `${name}:${urls[i]}`;
        if (r === 0) bodies[key] = text;
        else if (bodies[key] !== text) line.push(`(${key} BODY CHANGED)`);
      });
      const h = createHash("sha256").update(texts.join("\n")).digest("hex").slice(0, 12);
      line.push(
        `${name}=${ms.toFixed(0)}ms loop ${loopMax.toFixed(0)}ms peak ${(peak / 1e6).toFixed(0)}MB` +
          ` (+${(grew / 1e6).toFixed(0)})` +
          (r === 0 ? ` #${h}` : ""),
      );
    }
    process.stdout.write(`round ${r}: ${line.join(" | ")}\n`);
  }
  if (OUT) await writeFile(OUT, JSON.stringify(bodies));
} finally {
  if (temporary) await rm(root, { recursive: true, force: true });
}
process.exit(0);
