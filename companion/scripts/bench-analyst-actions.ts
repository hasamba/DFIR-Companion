// #3547: time the analyst actions that used to wait on a whole-case load — Mark-as-FP "find
// similar", Cockpit card actions, finding attack outcome, simulation override and the analyst text
// edits — on a synthetic large case, and print a hash of every reply and of the saved state so two
// trees can be compared. All data is made up: documentation addresses (RFC 5737), placeholder
// hosts and accounts, fake ids.
//
//   npx tsx scripts/bench-analyst-actions.ts [--events=30000] [--iocs=5000] [--findings=300]
//     [--runs=8] [--dir=<parent for the seed case>] [--out=results.json]
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import request from "supertest";
import { ActivityLogStore } from "../src/analysis/activityLog.js";
import { FindingOutcomeStore } from "../src/analysis/findingOutcome.js";
import { FindingWorkflowStore } from "../src/analysis/findingWorkflow.js";
import { HypothesisStore } from "../src/analysis/hypothesisStore.js";
import { PinnedFindingsStore } from "../src/analysis/pinnedFindings.js";
import { StateStore } from "../src/analysis/stateStore.js";
import {
  emptyState,
  type Finding,
  type ForensicEvent,
  type IOC,
  type InvestigationQuestion,
} from "../src/analysis/stateTypes.js";
import { SynthMetaStore } from "../src/analysis/synthMeta.js";
import { createApp } from "../src/server.js";
import { CaseStore } from "../src/storage/caseStore.js";

const argv = (name: string, fallback: string): string =>
  process.argv.find((v) => v.startsWith(`--${name}=`))?.split("=")[1] ?? fallback;
const EVENTS = Number(argv("events", "30000"));
const IOCS = Number(argv("iocs", "5000"));
const FINDINGS = Number(argv("findings", "300"));
const RUNS = Number(argv("runs", "8"));
const DIR = argv("dir", tmpdir());
const OUT = argv("out", "");

const TECH = ["T1569.002", "T1059.001", "T1021.002", "T1003.001", "T1547.001", "T1053.005"];
const PROCS = ["PsExec.exe", "powershell.exe", "cmd.exe", "rundll32.exe", "wmic.exe", "svchost.exe"];

function ev(i: number): ForensicEvent {
  const k = i % PROCS.length;
  return {
    id: `ev${i}`,
    timestamp: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(),
    description: `Process ${PROCS[k]} started by CORP\\user${i % 40} on WS-${i % 60} command line -enc ${"A".repeat(40)} ${i}`,
    severity: i % 10 === 0 ? "High" : "Medium",
    mitreTechniques: [TECH[k]],
    relatedFindingIds: i % 100 === 0 ? [`f${(i / 100) % FINDINGS}`] : [],
    sourceScreenshots: [],
    asset: `WS-${i % 60}`,
    processName: PROCS[k],
    commandLine: `${PROCS[k]} -x ${i}`,
    sha256: (i % 500).toString(16).padStart(64, "0"),
    path: `/evidence/Security_${i % 8}.evtx`,
  };
}
const ioc = (i: number): IOC => ({
  id: `i${i}`,
  type: "ip",
  value: `198.51.${(i >> 8) & 255}.${i & 255}`,
  firstSeen: "2026-01-01T00:00:00Z",
});
const finding = (i: number): Finding => ({
  id: `f${i}`,
  severity: i % 7 === 0 ? "High" : "Medium",
  title: `Suspicious ${PROCS[i % PROCS.length]} activity on WS-${i % 60}`,
  description: `Analyst-facing synthetic finding ${i} with lateral movement indicators`,
  relatedIocs: [`i${i % IOCS}`, `i${(i * 7) % IOCS}`],
  sourceScreenshots: [],
  mitreTechniques: [TECH[i % TECH.length]],
  relatedEventIds: [`ev${i * 100}`],
  firstSeen: "2026-01-01T00:00:00Z",
  lastUpdated: "2026-01-01T00:00:00Z",
  status: "open",
});
const question = (i: number): InvestigationQuestion => ({
  id: `q${i}`,
  question: `Synthetic question ${i}?`,
  status: "partial",
  answer: `Synthetic answer ${i}`,
  pointer: "",
});

const root = await mkdtemp(join(DIR, "dfir-bench-3547-"));
const cases = new CaseStore(root);
const stateStore = new StateStore(cases);
const app = createApp(cases, {
  stateStore,
  pinnedFindingsStore: new PinnedFindingsStore(cases),
  findingWorkflowStore: new FindingWorkflowStore(cases),
  hypothesisStore: new HypothesisStore(cases),
  findingOutcomeStore: new FindingOutcomeStore(cases),
  synthMetaStore: new SynthMetaStore(cases),
  activityLogStore: new ActivityLogStore(cases),
});
await request(app)
  .post("/cases")
  .send({ caseId: "c1", name: "bench", investigator: "bench", aiProvider: null });
await stateStore.save({
  ...emptyState("c1"),
  forensicTimeline: Array.from({ length: EVENTS }, (_, i) => ev(i)),
  iocs: Array.from({ length: IOCS }, (_, i) => ioc(i)),
  findings: Array.from({ length: FINDINGS }, (_, i) => finding(i)),
  keyQuestions: Array.from({ length: 20 }, (_, i) => question(i)),
  narrativeTimeline: "Synthetic narrative.",
  attackerPath: "Synthetic attack path.",
  lastSummary: "Synthetic summary.",
});

const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const results: Record<string, { median: number; runs: number[] }> = {};
const bodies: Record<string, unknown> = {};

async function time(
  name: string,
  fn: (i: number) => Promise<{ status: number; body: unknown }>,
  prep?: () => Promise<unknown>,
) {
  const runs: number[] = [];
  for (let i = 0; i < RUNS; i++) {
    if (prep) await prep();
    const t0 = performance.now();
    const res = await fn(i);
    runs.push(performance.now() - t0);
    if (res.status >= 300) throw new Error(`${name}: ${res.status} ${JSON.stringify(res.body)}`);
    if (i === 0) bodies[name] = res.body;
  }
  results[name] = { median: median(runs), runs: runs.map((r) => Math.round(r)) };
  process.stdout.write(`${name.padEnd(36)} median ${results[name].median.toFixed(1)} ms\n`);
}

const warm = () => request(app).get("/cases/c1/cockpit");
let t0 = performance.now();
await warm(); // first open
process.stdout.write(`GET cockpit first open ${(performance.now() - t0).toFixed(0)} ms\n`);
t0 = performance.now();
const cockpit = await warm();
process.stdout.write(`GET cockpit second ${(performance.now() - t0).toFixed(0)} ms\n`);
const b = cockpit.body as { sections: Record<string, { id: string }[]>; parked: { id: string }[] };
const cards = [...Object.values(b.sections).flat(), ...b.parked];
const cardId = cards.find((c) => c && typeof c.id === "string")?.id;
if (!cardId) throw new Error("no cockpit card");

await time("GET cockpit (warm)", () => warm());
await time(
  "FP suggest event (warm cache)",
  () => request(app).post("/cases/c1/false-positive/suggest").send({ kind: "event", ref: "ev1234" }),
  warm,
);
await time(
  "FP suggest finding (warm cache)",
  () => request(app).post("/cases/c1/false-positive/suggest").send({ kind: "finding", ref: "f12" }),
  warm,
);
await time(
  "cockpit PATCH dismiss/restore",
  (i) =>
    request(app)
      .patch(`/cases/c1/cockpit/cards/${encodeURIComponent(cardId)}`)
      .send({ action: i % 2 ? "restore" : "dismiss", actor: "bench" }),
  warm,
);
await time("  + follow-up GET cockpit", () => warm());
await time("finding outcome PATCH", (i) =>
  request(app)
    .patch("/cases/c1/findings/f12/outcome")
    .send({ execution: i % 2 ? "observed" : null, updatedBy: "bench" }),
);
await time("simulation-override", (i) =>
  request(app)
    .post("/cases/c1/simulation-override")
    .send({ treatAsReal: i % 2 === 0, updatedBy: "bench" }),
);
await time("PUT narrative", (i) =>
  request(app)
    .put("/cases/c1/narrative")
    .send({ narrativeTimeline: `Edited narrative ${i % 2}` }),
);
await time("PUT attack-path", (i) =>
  request(app)
    .put("/cases/c1/attack-path")
    .send({ attackerPath: `Edited path ${i % 2}` }),
);
await time("PUT question answer", (i) =>
  request(app)
    .put("/cases/c1/questions/q3/answer")
    .send({ answer: `Edited answer ${i % 2}`, status: "answered" }),
);
// cold FP suggest: an edit just moved the revision
await time(
  "FP suggest event (after an edit)",
  () => request(app).post("/cases/c1/false-positive/suggest").send({ kind: "event", ref: "ev1234" }),
  () =>
    request(app).patch("/cases/c1/findings/f13/outcome").send({ execution: "observed", updatedBy: "bench" }),
);

// Final saved state, for equivalence (timestamps stripped)
const final = await stateStore.load("c1");
const strip = (v: unknown): unknown =>
  JSON.parse(
    JSON.stringify(v, (k, x) =>
      [
        "updatedAt",
        "editedAt",
        "lastUpdated",
        "createdAt",
        "decidedAt",
        "at",
        "generatedAt",
        "lastReviewedAt",
        "importedAt",
      ].includes(k)
        ? "<t>"
        : x,
    ),
  );
const h = (v: unknown) =>
  createHash("sha256")
    .update(JSON.stringify(strip(v)))
    .digest("hex")
    .slice(0, 16);
bodies.finalStateHash = h(final);
bodies.finalForensicHash = h(final.forensicTimeline);
bodies.finalIocHash = h(final.iocs);
bodies.finalFindingsHash = h(final.findings);
bodies.final_ft_len = final.forensicTimeline.length;
const hashes = Object.fromEntries(
  Object.entries(bodies).map(([k, v]) => [k, typeof v === "string" ? v : h(v)]),
);
console.log(JSON.stringify(hashes));
if (OUT) await writeFile(OUT, JSON.stringify({ results, hashes }, null, 1));
await rm(root, { recursive: true, force: true });
process.exit(0);
