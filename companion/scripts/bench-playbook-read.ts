// #3509: how long opening the Playbook panel and the coach card take on a large case, and how many
// whole-case loads they cost. Synthetic data only (made-up hosts, 192.0.2.0/24 TEST-NET addresses).
//
//   npx tsx scripts/bench-playbook-read.ts [--events=27000] [--super=370000] [--iocs=44000] [--runs=3]
//
// Scenarios, each timed `runs` times (median reported). Every run starts on a fresh case revision
// (a small state write), so nothing from the previous run is kept.
//   cold        — GET /playbook on its own, nothing loaded yet.
//   open        — case open: GET /playbook beside one case-open panel (GET /hypotheses), fired
//                 together as the dashboard does.
//   reread      — the case is open (a panel read first, untimed); then PATCH a task status and
//                 GET /playbook, as the dashboard re-reads after a status change.
//   coach       — the case is open; GET /coach/next-actions (API-only, no dashboard caller).

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import request from "supertest";
import { CaseStore } from "../src/storage/caseStore.js";
import { StateStore } from "../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../src/analysis/superTimelineStore.js";
import { PlaybookStore } from "../src/analysis/playbookStore.js";
import { HypothesisStore } from "../src/analysis/hypothesisStore.js";
import { PlaybookControlStore } from "../src/analysis/playbookControl.js";
import { PlaybookHuntStore } from "../src/analysis/playbookHuntStore.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../src/analysis/stateTypes.js";
import type { AIProvider } from "../src/providers/provider.js";
import { buildRuntimePipeline, createApp } from "../src/server.js";

const arg = (name: string, fallback: number): number => {
  const hit = process.argv.find((v) => v.startsWith(`--${name}=`));
  const n = hit ? Number(hit.slice(name.length + 3)) : fallback;
  return Number.isSafeInteger(n) && n >= 0 ? n : fallback;
};
const EVENTS = arg("events", 27_000);
const SUPER = arg("super", 370_000);
const IOCS = arg("iocs", 44_000);
const RUNS = Math.max(1, arg("runs", 3));
const CHUNK = 10_000;

const host = (i: number) => `BENCH-WS-${String(i % 200).padStart(3, "0")}`;

function event(prefix: string, i: number, sources: string[]): ForensicEvent {
  return {
    id: `${prefix}-${i}`,
    timestamp: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(),
    description: `Synthetic process execution ${i}`,
    severity: i % 50 === 0 ? "High" : "Medium",
    mitreTechniques: i % 10 === 0 ? ["T1059.001"] : [],
    relatedFindingIds: i < 40 ? [`f${i}`] : [],
    sourceScreenshots: [],
    asset: host(i),
    sources,
    artifactName: "Synthetic.Processes",
    processName: "powershell.exe",
    dstIp: `192.0.2.${(i % 250) + 1}`,
    importBatchId: `batch-${i % 7}`,
  };
}

function seedState(caseId: string): InvestigationState {
  const s = emptyState(caseId);
  for (let i = 0; i < 40; i++)
    s.findings.push({
      id: `f${i}`,
      title: `Synthetic finding ${i}`,
      description: "made up",
      severity: i % 2 ? "High" : "Critical",
      mitreTechniques: [],
      relatedEventIds: [`fx-${i}`],
      relatedIocs: [],
      sourceScreenshots: [],
      firstSeen: "2026-01-01T00:00:00Z",
      lastUpdated: "2026-01-01T00:00:00Z",
      status: "open",
    });
  for (let i = 0; i < 12; i++)
    s.nextSteps.push({
      id: `ns${i}`,
      priority: "high",
      action: `Collect step ${i}`,
      rationale: "r",
      pointer: host(i),
    });
  for (let i = 0; i < IOCS; i++)
    s.iocs.push({
      id: `ioc-${i}`,
      type: i % 2 ? "ip" : "sha256",
      value: i % 2 ? `198.51.100.${i % 250}` : i.toString(16).padStart(64, "0"),
      firstSeen: "2026-01-01T00:00:00Z",
      sourceEventIds: [],
    } as unknown as InvestigationState["iocs"][number]);
  return s;
}

const provider: AIProvider = {
  name: "bench",
  async analyze() {
    throw new Error("no AI call expected in this bench");
  },
} as unknown as AIProvider;

const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];

async function main(): Promise<void> {
  const root = await mkdtemp(join(tmpdir(), "dfir-bench-pb-"));
  try {
    const store = new CaseStore(root);
    const stateStore = new StateStore(store);
    const superStore = new SuperTimelineStore(store, Math.max(SUPER * 2, 1_000_000));
    const pipeline = buildRuntimePipeline({
      provider,
      synthesisProvider: provider,
      stateStore,
      store,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const app = createApp(store, {
      pipeline,
      stateStore,
      superTimelineStore: superStore,
      playbookStore: new PlaybookStore(store),
      playbookHuntStore: new PlaybookHuntStore(store),
      playbookControlStore: new PlaybookControlStore(store),
      hypothesisStore: new HypothesisStore(store),
    });
    const caseId = "bench-pb";
    await request(app).post("/cases").send({ caseId, name: caseId, investigator: "bench", aiProvider: null });

    const t0 = performance.now();
    await stateStore.save(seedState(caseId));
    for (let s = 0; s < EVENTS; s += CHUNK) {
      const n = Math.min(CHUNK, EVENTS - s);
      await stateStore.appendForensicEvents(
        caseId,
        Array.from({ length: n }, (_, k) => event(s + k < 40 ? "fx" : "ev", s + k, ["Velociraptor"])),
      );
    }
    for (let s = 0; s < SUPER; s += CHUNK) {
      const n = Math.min(CHUNK, SUPER - s);
      await superStore.append(
        caseId,
        Array.from({ length: n }, (_, k) => ({ ...event("sup", s + k, ["Velociraptor"]), severity: "Info" })),
      );
    }
    const synced = await request(app).post(`/cases/${caseId}/playbook/sync`);
    if (synced.status !== 200) throw new Error(`sync -> ${synced.status} ${synced.text}`);
    const taskId: string = synced.body.tasks[0].id;
    console.log(
      `seeded ${EVENTS} forensic, ${SUPER} super, ${IOCS} IOCs, ${synced.body.tasks.length} tasks in ` +
        `${((performance.now() - t0) / 1000).toFixed(1)}s`,
    );

    let loads = 0;
    const realLoad = stateStore.load.bind(stateStore);
    stateStore.load = (...a: Parameters<StateStore["load"]>) => {
      loads++;
      return realLoad(...a);
    };

    const time = async (label: string, fn: () => Promise<void>, setup?: () => Promise<void>) => {
      const ms: number[] = [];
      const counts: number[] = [];
      for (let r = 0; r < RUNS; r++) {
        // A write between runs moves the case revision, so every run starts with nothing kept.
        await stateStore.patchStateMeta(caseId, { benchRun: `${label}-${r}` });
        await setup?.();
        loads = 0;
        const start = performance.now();
        await fn();
        ms.push(performance.now() - start);
        counts.push(loads);
      }
      console.log(
        `${label.padEnd(8)} median ${median(ms).toFixed(0)} ms  whole-case loads ${counts.join(",")}`,
      );
    };
    const ok = (r: request.Response) => {
      if (r.status !== 200) throw new Error(`request failed: ${r.status} ${JSON.stringify(r.body)}`);
    };

    const warm = async () => ok(await request(app).get(`/cases/${caseId}/hypotheses`)); // the case is open
    await time("cold", async () => ok(await request(app).get(`/cases/${caseId}/playbook`)));
    await time("open", async () => {
      const rs = await Promise.all([
        request(app).get(`/cases/${caseId}/playbook`),
        request(app).get(`/cases/${caseId}/hypotheses`),
      ]);
      rs.forEach(ok);
    });
    let flip = false;
    await time(
      "reread",
      async () => {
        flip = !flip;
        ok(
          await request(app)
            .patch(`/cases/${caseId}/playbook/${encodeURIComponent(taskId)}`)
            .send({ status: flip ? "in_progress" : "todo" }),
        );
        ok(await request(app).get(`/cases/${caseId}/playbook`));
      },
      warm,
    );
    await time("coach", async () => ok(await request(app).get(`/cases/${caseId}/coach/next-actions`)), warm);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

main().then(
  () => process.exit(0),
  (err) => {
    console.error(err);
    process.exit(1);
  },
);
