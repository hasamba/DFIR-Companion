// Times the two IOC-provenance reads on a synthetic large case (#3503). Made-up data only:
// documentation IP ranges, `.example` domains, random hashes, `HOST-NNN` assets.
//
//   npx tsx scripts/bench-ioc-provenance.ts --root=<folder> [--mode=all|open|bulk|one|concurrent|click-during-open]
//     [--forensic=27000] [--super=370000] [--iocs=44000] [--tags=200000] [--desc-pad=0] [--runs=2]
//     [--compare]   (with one: also time the whole-candidate hot chain and check both answers match)
//
// The case is generated once under --root (a marker file says the generation finished) and reused by
// later runs, so a before/after comparison times the same database. The routes are timed through the
// real Express app over a socket, so a 500 from the route shows as one.
import { existsSync } from "node:fs";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { Express } from "express";
import type { AddressInfo } from "node:net";
import { createApp, buildRuntimePipeline } from "../src/server.js";
import { createHash } from "node:crypto";
import { performance } from "node:perf_hooks";
import { isDeepStrictEqual } from "node:util";
import { createIocProvenanceReads } from "../src/analysis/iocProvenanceRead.js";
import { CaseStore } from "../src/storage/caseStore.js";
import { StateStore } from "../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../src/analysis/superTimelineStore.js";
import { TagsStore } from "../src/analysis/tags.js";
import { emptyState, type Finding, type ForensicEvent, type IOC } from "../src/analysis/stateTypes.js";

const arg = (name: string, fallback: number): number => {
  const raw = process.argv.find((v) => v.startsWith(`--${name}=`))?.slice(name.length + 3);
  const n = Number(raw);
  return Number.isSafeInteger(n) && n >= 0 ? n : fallback;
};
const root = process.argv.find((v) => v.startsWith("--root="))?.slice(7);
if (!root) throw new Error("--root=<folder> is required");
const FORENSIC = arg("forensic", 27_000);
const SUPER = arg("super", 370_000);
const IOCS = arg("iocs", 44_000);
const TAGS = arg("tags", 200_000);
// Extra characters of synthetic command line per row: real descriptions run to hundreds of
// characters (importers cap them at 600-1400), the default rows are ~110.
const DESC_PAD = arg("desc-pad", 0);
const PAD = DESC_PAD
  ? ` cmd: powershell.exe -NoProfile -EncodedCommand ${"QQBCAEMA".repeat(Math.ceil(DESC_PAD / 8)).slice(0, DESC_PAD)}`
  : "";
const RUNS = Math.max(1, arg("runs", 2));
const CHUNK = 10_000;
const CASE = "bench-ioc-provenance";

const sha = (i: number): string => createHash("sha256").update(`bench-${i}`).digest("hex");
// The IOC set: a mix of the four types an importer extracts, each value appearing in many rows.
function iocValue(i: number): { type: IOC["type"]; value: string } {
  switch (i % 4) {
    case 0:
      return { type: "hash", value: sha(i) };
    case 1:
      return { type: "ip", value: `198.51.${(i >> 8) % 256}.${i % 256}` };
    case 2:
      return { type: "domain", value: `host${i}.bench.example` };
    default:
      return { type: "file", value: `c:\\users\\public\\drop${i}.exe` };
  }
}

function eventAt(prefix: string, index: number): ForensicEvent {
  const a = iocValue((index * 7) % IOCS);
  const b = iocValue((index * 13 + 1) % IOCS);
  const hashIoc = iocValue(((index * 4) % IOCS) - (((index * 4) % IOCS) % 4));
  return {
    id: `${prefix}-${index}`,
    timestamp: new Date(Date.UTC(2026, 0, 1) + index * 1000).toISOString(),
    description: `Process powershell.exe on HOST-${String(index % 300).padStart(3, "0")} touched ${a.value} and ${b.value} (row ${index})${PAD}`,
    severity: prefix === "f" ? (index % 20 === 0 ? "High" : "Low") : "Info",
    mitreTechniques: index % 10 === 0 ? ["T1059.001"] : [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: `HOST-${String(index % 300).padStart(3, "0")}`,
    sources: ["benchmark"],
    artifactName: "Synthetic.Processes",
    processName: "powershell.exe",
    sha256: hashIoc.value,
    dstIp: `198.51.${(index >> 8) % 256}.${index % 256}`,
  };
}

async function generate(cases: CaseStore, state: StateStore, supers: SuperTimelineStore): Promise<void> {
  const t0 = performance.now();
  await cases.createCase({ caseId: CASE, name: CASE, investigator: "benchmark", aiProvider: null });
  const iocs: IOC[] = Array.from({ length: IOCS }, (_, i) => ({
    id: `ioc-${i}`,
    ...iocValue(i),
    firstSeen: "2026-01-01T00:00:00Z",
    ...(i % 3 === 0 ? { extractedFrom: [`f-${i % FORENSIC}`] } : {}),
  }));
  const findings: Finding[] = Array.from({ length: 200 }, (_, i) => ({
    id: `finding-${i}`,
    severity: "High",
    title: `Synthetic finding ${i}`,
    description: "benchmark",
    status: "confirmed",
    firstSeen: "2026-01-01T00:00:00Z",
    relatedEventIds: [],
    relatedIocs: Array.from({ length: 20 }, (_, k) => `ioc-${(i * 20 + k) % IOCS}`),
    mitreTechniques: [],
  })) as unknown as Finding[];
  await state.save({ ...emptyState(CASE), iocs, findings });
  for (let s = 0; s < FORENSIC; s += CHUNK) {
    const n = Math.min(CHUNK, FORENSIC - s);
    await state.appendForensicEvents(
      CASE,
      Array.from({ length: n }, (_, k) => eventAt("f", s + k)),
    );
  }
  for (let s = 0; s < SUPER; s += CHUNK) {
    const n = Math.min(CHUNK, SUPER - s);
    await supers.append(
      CASE,
      Array.from({ length: n }, (_, k) => eventAt("s", s + k)),
    );
  }
  const tags = new TagsStore(cases);
  for (let s = 0; s < TAGS; s += CHUNK) {
    const n = Math.min(CHUNK, TAGS - s);
    await tags.addMany(
      CASE,
      Array.from({ length: n }, (_, k) => ({
        targetType: "event" as const,
        targetId: `s-${(s + k) % Math.max(1, SUPER)}`,
        author: "tagger:bench",
        label: `rule-${(s + k) % 50}`,
      })),
    );
  }
  process.stdout.write(`generated in ${((performance.now() - t0) / 1000).toFixed(1)} s\n`);
}

interface Timed {
  status: number;
  ms: number;
  bytes: number;
  error?: string;
}

// Over a real socket, counting the body as it streams: an in-memory client refuses a body past 200 MB.
async function get(origin: string, url: string): Promise<Timed> {
  const start = performance.now();
  const res = await fetch(`${origin}${url}`);
  let bytes = 0;
  let head = "";
  const reader = res.body!.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.length;
    if (head.length < 4096) head += Buffer.from(value).toString("utf8", 0, 4096);
  }
  const ms = performance.now() - start;
  let error: string | undefined;
  if (res.status >= 400) {
    try {
      error = String((JSON.parse(head) as { error?: string }).error ?? head);
    } catch {
      error = head.slice(0, 300);
    }
  }
  return { status: res.status, ms, bytes, error };
}

function report(label: string, t: Timed): void {
  const rss = process.memoryUsage().rss / 1024 / 1024;
  process.stdout.write(
    `${label}: HTTP ${t.status} in ${(t.ms / 1000).toFixed(2)} s, ${(t.bytes / 1024 / 1024).toFixed(2)} MiB` +
      `${t.error ? ` — error: ${t.error}` : ""} — rss ${rss.toFixed(0)} MiB\n`,
  );
}

await mkdir(root, { recursive: true });
const cases = new CaseStore(root);
const stateStore = new StateStore(cases);
const superTimelineStore = new SuperTimelineStore(cases, 1_000_000);
// A finished generation leaves this marker; a folder without it is a half-built case: rebuild it.
const marker = join(root, `${CASE}.generated`);
if (!existsSync(marker)) {
  if (existsSync(cases.stateDir(CASE))) await rm(join(root, CASE), { recursive: true });
  await generate(cases, stateStore, superTimelineStore);
  await writeFile(marker, new Date().toISOString());
}
const meta = await superTimelineStore.meta(CASE);
const overview = await stateStore.loadOverview(CASE);
process.stdout.write(`case: ${FORENSIC} forensic, ${meta.rows} super, ${overview.iocs.length} iocs\n`);

const pipeline = buildRuntimePipeline({
  provider: undefined,
  synthesisProvider: undefined,
  stateStore,
  store: cases,
  imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
});
const app: Express = createApp(cases, { pipeline, stateStore, superTimelineStore });
const server = app.listen(0, "127.0.0.1");
await new Promise<void>((resolve) => server.once("listening", () => resolve()));
const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
const base = `/cases/${CASE}`;
const mode = process.argv.find((v) => v.startsWith("--mode="))?.slice(7) ?? "all";

// A case open as the dashboard sent it before #3503: both reads at once, cold.
if (mode === "concurrent") {
  const [prov, chains] = await Promise.all([
    get(origin, `${base}/ioc-provenance`),
    get(origin, `${base}/ioc-provenance-chain`),
  ]);
  report("concurrent GET /ioc-provenance", prov);
  report("concurrent GET /ioc-provenance-chain (every IOC)", chains);
}
// The analyst clicks a chain while the case-open provenance read is still running (#3503).
if (mode === "click-during-open") {
  const prov = get(origin, `${base}/ioc-provenance`);
  await new Promise((r) => setTimeout(r, 2000));
  report(
    "GET /ioc-provenance-chain?iocId=ioc-4 (during the open)",
    await get(origin, `${base}/ioc-provenance-chain?iocId=ioc-4`),
  );
  report("GET /ioc-provenance (the open)", await prov);
}
// Each read on its own.
if (mode === "all" || mode === "open") {
  report("GET /ioc-provenance (cold)", await get(origin, `${base}/ioc-provenance`));
  for (let i = 0; i < RUNS; i++)
    report(`GET /ioc-provenance (again ${i + 1})`, await get(origin, `${base}/ioc-provenance`));
}
if (mode === "all" || mode === "bulk") {
  report("GET /ioc-provenance-chain (every IOC)", await get(origin, `${base}/ioc-provenance-chain`));
}
if (mode === "all" || mode === "one") {
  for (let i = 0; i < RUNS; i++) {
    const id = `ioc-${(i * 4 + 4) % IOCS}`;
    report(
      `GET /ioc-provenance-chain?iocId=${id}`,
      await get(origin, `${base}/ioc-provenance-chain?iocId=${id}`),
    );
  }
  // The worst single IOC: a value named by every row. Times the candidate lookup and build the
  // one-chain read runs for it, without adding the IOC to the stored case.
  const start = performance.now();
  const hot = await stateStore.iocProvenanceCandidates(CASE, ["powershell.exe"], []);
  process.stdout.write(
    `hot-IOC probe (value in every row): ${hot.candidates} candidate rows in ${((performance.now() - start) / 1000).toFixed(2)} s\n`,
  );
  // #3528: the one-IOC chain read for that value, through the reads, beside the whole-candidate
  // path it replaced (a store without databasePath). The two chains must be identical.
  const hotIoc: IOC = {
    id: "ioc-hot",
    type: "file",
    value: "powershell.exe",
    firstSeen: "2026-01-01T00:00:00Z",
  };
  const withHot = async (id: string) => {
    const state = await stateStore.loadOverview(id);
    return { ...state, iocs: [...state.iocs, hotIoc] };
  };
  const candidatesOf = stateStore.iocProvenanceCandidates.bind(stateStore);
  const timeChain = async (label: string, stores: Parameters<typeof createIocProvenanceReads>[0]) => {
    const t0 = performance.now();
    const chain = await createIocProvenanceReads(stores).chain(CASE, hotIoc.id);
    process.stdout.write(
      `${label}: ${((performance.now() - t0) / 1000).toFixed(2)} s, ${chain?.extraction.length} shown + ${chain?.extractionTruncated} more\n`,
    );
    return chain;
  };
  const sliced = await timeChain("hot one-chain (worker slice)", {
    stateStore: {
      load: (id) => stateStore.load(id),
      loadOverview: withHot,
      databasePath: (id) => stateStore.databasePath(id),
      iocProvenanceCandidates: candidatesOf,
    },
    superTimelineStore,
  });
  if (process.argv.includes("--compare")) {
    const whole = await timeChain("hot one-chain (every candidate)", {
      stateStore: {
        load: (id) => stateStore.load(id),
        loadOverview: withHot,
        iocProvenanceCandidates: candidatesOf,
      },
      superTimelineStore,
    });
    const same = isDeepStrictEqual(sliced, whole);
    process.stdout.write(`hot one-chain answers identical: ${same}\n`);
    if (!same) process.exitCode = 1;
  }
}
process.exit(process.exitCode ?? 0);
