/**
 * #3549: the analyst tag/star write path on a large synthetic case. Made-up data only.
 *
 *   Seed once (a few minutes):
 *     KEEP=<dir> npx tsx scripts/bench-tag-write.ts --seed [--events=30000] [--super=370000] [--tagger=200000]
 *   Measure a copy of the seed (copy it again for every arm and round — the run writes to it):
 *     KEEP=<copy> npx tsx scripts/bench-tag-write.ts [--max=1000000] [--runs=5] [--bulk=50] [--append=10000]
 *
 * Prints per-scenario medians (one star, the super-timeline read the dashboard makes after it, one
 * unstar, a non-star tag, N stars in a row, one super-timeline append), the per-worker-op medians, and
 * a digest of the final case (protected rows, analyst tags minus ids/times, super row count, activity
 * log lines) that must match between two checkouts.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import request from "supertest";
import { CaseStore } from "../src/storage/caseStore.js";
import { StateStore } from "../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../src/analysis/superTimelineStore.js";
import { TagsStore } from "../src/analysis/tags.js";
import { ActivityLogStore } from "../src/analysis/activityLog.js";
import { caseSqliteWorker } from "../src/analysis/caseSqliteWorker.js";
import { loadDatabaseSync } from "../src/analysis/sqliteRuntime.js";
import { emptyState, type ForensicEvent } from "../src/analysis/stateTypes.js";
import type { AIProvider } from "../src/providers/provider.js";
import { buildRuntimePipeline, createApp } from "../src/server.js";

const arg = (name: string, fallback: number): number => {
  const hit = process.argv.find((v) => v.startsWith(`--${name}=`));
  const n = hit ? Number(hit.slice(name.length + 3)) : fallback;
  return Number.isSafeInteger(n) && n >= 0 ? n : fallback;
};
const SEED = process.argv.includes("--seed");
const EVENTS = arg("events", 30_000);
const SUPER = arg("super", 370_000);
const IOCS = arg("iocs", 3_000);
const TAGGER = arg("tagger", 200_000);
const MAX = arg("max", 1_000_000);
const RUNS = Math.max(1, arg("runs", 5));
const BULK = arg("bulk", 50);
const APPEND = arg("append", 10_000);
const CHUNK = 10_000;
const CASE = "bench-tagw";
const root = process.env.KEEP;
if (!root) throw new Error("set KEEP to the seed directory");

const event = (prefix: string, i: number): ForensicEvent => ({
  id: `${prefix}-${i}`,
  timestamp: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(),
  description: `Synthetic process execution ${i}`,
  severity: i % 50 === 0 ? "High" : "Medium",
  mitreTechniques: i % 10 === 0 ? ["T1059.001"] : [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: `BENCH-WS-${String(i % 200).padStart(3, "0")}`,
  sources: ["Velociraptor"],
  artifactName: "Synthetic.Processes",
  processName: "powershell.exe",
  dstIp: `192.0.2.${(i % 250) + 1}`,
});
const provider = {
  name: "bench",
  async analyze() {
    throw new Error("no AI call expected in this bench");
  },
} as unknown as AIProvider;
const median = (xs: number[]): number => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)] ?? 0;

const store = new CaseStore(root);
const stateStore = new StateStore(store);
const superStore = new SuperTimelineStore(store, SEED ? 1_000_000 : MAX);
const tagsStore = new TagsStore(store, superStore);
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
  tagsStore,
  activityLogStore: new ActivityLogStore(store),
});
const ok = (r: request.Response, code = 200): request.Response => {
  if (r.status !== code) throw new Error(`${r.status} ${r.text.slice(0, 200)}`);
  return r;
};

async function seed(): Promise<void> {
  const t0 = performance.now();
  ok(
    await request(app)
      .post("/cases")
      .send({ caseId: CASE, name: CASE, investigator: "bench", aiProvider: null }),
    201,
  );
  const s = emptyState(CASE);
  for (let i = 0; i < IOCS; i++)
    s.iocs.push({
      id: `ioc-${i}`,
      type: "ip",
      value: `198.51.100.${i % 250}`,
      firstSeen: "2026-01-01T00:00:00Z",
      sourceEventIds: [],
    } as unknown as (typeof s.iocs)[number]);
  await stateStore.save(s);
  for (let st = 0; st < EVENTS; st += CHUNK)
    await stateStore.appendForensicEvents(
      CASE,
      Array.from({ length: Math.min(CHUNK, EVENTS - st) }, (_, k) => event("ev", st + k)),
    );
  for (let st = 0; st < SUPER; st += CHUNK)
    await superStore.append(
      CASE,
      Array.from({ length: Math.min(CHUNK, SUPER - st) }, (_, k) => ({
        ...event("sup", st + k),
        severity: "Info" as const,
      })),
    );
  for (let st = 0; st < TAGGER; st += 20_000)
    await tagsStore.addMany(
      CASE,
      Array.from({ length: Math.min(20_000, TAGGER - st) }, (_, k) => ({
        targetType: "event",
        targetId: `sup-${(st + k) % SUPER}`,
        label: `rule-${(st + k) % 40}`,
        author: "tagger:rules",
      })),
    );
  // A few hundred analyst stars on raw rows: the protected set the reconcile re-derives.
  await tagsStore.addMany(
    CASE,
    Array.from({ length: 300 }, (_, i) => ({
      targetType: "event",
      targetId: `sup-${i * 997}`,
      label: "starred",
      author: "bench",
    })),
  );
  writeFileSync(join(root!, "seeded"), "1");
  console.log(`seeded in ${((performance.now() - t0) / 1000).toFixed(0)} s`);
}

function digest(): string {
  const db = new (loadDatabaseSync())(stateStore.databasePath(CASE), { readOnly: true });
  try {
    const all = (sql: string) => JSON.stringify(db.prepare(sql).all());
    const parts = [
      all("SELECT event_id FROM super_protected ORDER BY event_id"),
      all(
        "SELECT target_type, target_id, label, author FROM tags WHERE substr(author,1,7) <> 'tagger:' ORDER BY target_type, target_id, label",
      ),
      all("SELECT row_id FROM entities WHERE kind='superTimeline' ORDER BY row_id"), // every surviving row
      all("SELECT key, value FROM storage_meta WHERE key IN ('super_protected_sync')"),
      all("SELECT n FROM tags_protect_gen"),
    ];
    const log = join(store.metadataDir(CASE), "activity.jsonl");
    const lines = existsSync(log)
      ? readFileSync(log, "utf8")
          .split("\n")
          .filter(Boolean)
          .map((l) => {
            const { action, detail, targetType, targetId } = JSON.parse(l);
            return [action, String(detail).replace(/[0-9a-f-]{36}/g, "<id>"), targetType, targetId];
          })
      : [];
    parts.push(JSON.stringify(lines));
    return createHash("sha256").update(parts.join("\n")).digest("hex").slice(0, 16);
  } finally {
    db.close();
  }
}

async function measure(): Promise<void> {
  const ops = new Map<string, number[]>();
  const real = caseSqliteWorker.request.bind(caseSqliteWorker);
  caseSqliteWorker.request = <T>(msg: Record<string, unknown>): Promise<T> => {
    const t = performance.now();
    const p = real<T>(msg);
    const note = () => ops.set(String(msg.op), [...(ops.get(String(msg.op)) ?? []), performance.now() - t]);
    p.then(note, note);
    return p;
  };
  const timed = async (fn: () => Promise<unknown>): Promise<number> => {
    const t = performance.now();
    await fn();
    return performance.now() - t;
  };
  const post = (targetId: string, label: string) =>
    request(app).post(`/cases/${CASE}/tags`).send({ targetType: "event", targetId, label, author: "bench" });
  const superRead = async () => ok(await request(app).get(`/cases/${CASE}/super-timeline?limit=200`));
  await superRead(); // the case is open
  const rows: Record<string, number[]> = {
    star: [],
    superAfterStar: [],
    unstar: [],
    superAfterUnstar: [],
    superAgain: [],
    tag: [],
  };
  for (let r = 0; r < RUNS; r++) {
    let id = "";
    rows.star.push(await timed(async () => (id = ok(await post(`sup-${5000 + r}`, "starred"), 201).body.id)));
    rows.superAfterStar.push(await timed(superRead));
    rows.unstar.push(
      await timed(async () => ok(await request(app).delete(`/cases/${CASE}/tags/${id}`), 204)),
    );
    rows.superAfterUnstar.push(await timed(superRead));
    rows.superAgain.push(await timed(superRead)); // nothing written since the last read
    rows.tag.push(await timed(async () => ok(await post(`ev-${100 + r}`, "suspicious"), 201)));
  }
  for (const [name, xs] of Object.entries(rows))
    console.log(`${name.padEnd(18)} median ${median(xs).toFixed(0)} ms`);
  const bulk = await timed(async () => {
    for (let i = 0; i < BULK; i++) ok(await post(`sup-${20_000 + i}`, "starred"), 201);
  });
  console.log(`${`${BULK} stars in a row`.padEnd(18)} ${bulk.toFixed(0)} ms`);
  const append = await timed(() =>
    superStore.append(
      CASE,
      Array.from({ length: APPEND }, (_, k) => ({ ...event("new", k), severity: "Info" as const })),
    ),
  );
  console.log(`${`append ${APPEND}`.padEnd(18)} ${append.toFixed(0)} ms`);
  for (const [op, xs] of [...ops].sort())
    console.log(
      `  op ${op.padEnd(20)} n=${String(xs.length).padStart(3)} median ${median(xs).toFixed(1)} ms`,
    );
  console.log(`digest ${digest()}`);
}

(SEED && !existsSync(join(root, "seeded")) ? seed() : measure()).then(
  () => process.exit(0),
  (err) => {
    console.error(err);
    process.exit(1);
  },
);
