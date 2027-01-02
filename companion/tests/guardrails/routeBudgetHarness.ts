// Two real servers with one case each, the same but for the number of unrelated evidence rows, and
// what one request to each made the server do (workCounter.mjs counts it).
import { EXTRA } from "./routeBudgetExtra.js";
import { mkdtempSync, openSync, readSync, closeSync, fstatSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { WebSocket } from "ws";
import { pollBudget, pollFor } from "../helpers/poll.js";
import { IMPORT_SAMPLES } from "./importSamples.js";
import { requestFieldNames } from "./routeInputHarness.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";
import {
  call,
  handlerSources,
  idle,
  isRead,
  succeeded,
  type Call,
  type Route,
} from "./routeContractHarness.js";
import { candidates, request, seedCase, type Ids } from "./routeContractSeed.js";

export const CASE = "c1";
/** Filler rows in the small and the large case. */
export const FILLER = { small: 10, large: 410 } as const;
export const METRICS = ["loads", "rows", "statements", "disk", "reply", "push"] as const;
export type Metric = (typeof METRICS)[number];
export type Work = Record<Metric, number>;

/** How much more the large case may cost. Anything over it grew with the case. */
export const SLACK: Readonly<Work> = {
  loads: 0,
  rows: 150,
  statements: 150,
  disk: 30_000,
  reply: 16_000,
  push: 4_000,
};
export const grown = (small: Work, large: Work): Metric[] =>
  METRICS.filter((m) => large[m] - small[m] > SLACK[m]);

const nothing = (): Work => ({ loads: 0, rows: 0, statements: 0, disk: 0, reply: 0, push: 0 });

const FILLER_RULE = `budget_filler:
  description: Every filler row
  any:
    - { field: description, contains: ['4625', 'ogon'] }
  tags: [budget-filler]
`;

const fillerRows = (count: number) =>
  Array.from({ length: count }, (_, i) => ({
    host: "ZULU-VICTOR-DC08",
    // The three documentation networks, so every row is its own event and indicator.
    addr: `${["192.0.2", "198.51.100", "203.0.113"][Math.floor(i / 250) % 3]}.${(i % 250) + 1}`,
    minute: 10 + i,
  }));

export interface Sides {
  small: Side;
  large: Side;
}

export interface Side {
  server: ContractServer;
  ids: Ids;
  /** Do `c` and answer what the server did for it. `null` when it was not a 2xx. */
  measure(c: Call): Promise<{ work: Work; status: number; body: string }>;
  /** Bytes pushed to the socket since the server started. */
  pushed(): number;
  /** `c` sent `times` at once, and what all of them together made the server do. */
  burst(c: Call, times: number): Promise<{ work: Work }>;
  /** The request routeBudgetExtra.ts builds for `route`, its setup done, or null. */
  prepare(route: Route): Promise<Call | null>;
  setAi(enabled: boolean): Promise<void>;
  /** Change one row, so that the next read cannot be answered from memory. */
  touch(): Promise<void>;
  rows(): Promise<{ forensic: number; super: number }>;
  stop(): Promise<void>;
}

/** `tagged` gives every filler row a tagger tag, for the reads. */
export async function startSide(filler: number, tagged = false): Promise<Side> {
  const dir = mkdtempSync(join(tmpdir(), "dfir-budget-"));
  const counts = join(dir, "work.jsonl");
  writeFileSync(counts, "");
  const preload = pathToFileURL(join(import.meta.dirname, "workCounter.mjs"));
  preload.searchParams.set("out", counts);
  const server = await startContractServer({
    execArgv: ["--import", preload.href],
    noAiLimit: true, // or which routes are judged hangs on how fast the ones before them were
    env: {
      DFIR_CROSS_CASE: "on", // so that the cross-case reads answer
      // No deferred synthesis: its work would be counted against whatever request it lands beside.
      DFIR_AI_AUTO_SYNTHESIZE_MS: "3600000",
    },
  });
  const ids = await seedCase(server, CASE);
  const winlog = IMPORT_SAMPLES.find((s) => s.kind === "siem")!;
  const imported = await call(server.base, {
    method: "POST",
    path: `/cases/${CASE}/import`,
    body: { filename: winlog.file, text: winlog.render(fillerRows(filler)) },
  });
  if (!succeeded(imported)) throw new Error(`filler: ${imported.status} ${imported.body.slice(0, 200)}`);
  await idle(server, CASE);
  // A rule that matches every filler row: its tags grow with the case, and a GET that lists them all shows.
  for (const [path, body] of [
    ["/tagger/rules/add", { ruleYaml: FILLER_RULE }],
    [`/cases/${CASE}/tagger/run`, {}],
  ] as const) {
    if (!tagged) break;
    const res = await call(server.base, { method: "POST", path, body });
    if (!succeeded(res)) throw new Error(`${path}: ${res.status} ${res.body.slice(0, 200)}`);
    if (path.endsWith("run") && !/"matched":[1-9]/.test(res.body)) throw new Error(res.body.slice(0, 200));
  }
  await idle(server, CASE);

  let frames = 0;
  let pushed = 0;
  const socket = new WebSocket(`${server.base.replace("http", "ws")}/ws?caseId=${CASE}`);
  socket.on("message", (data: Buffer) => {
    // The job list is the server's jobs, not the case: it grows with the jobs run before.
    if (data.includes('"job_changed"')) return;
    frames += data.length;
    pushed += data.length;
  });
  await new Promise((done, fail) => socket.once("open", done).once("error", fail));

  let offset = 0;
  const drain = (): Work => {
    const fd = openSync(counts, "r");
    const text = Buffer.alloc(fstatSync(fd).size - offset);
    readSync(fd, text, 0, text.length, offset);
    closeSync(fd);
    const end = text.lastIndexOf(10) + 1;
    offset += end;
    const work = nothing();
    for (const line of text.subarray(0, end).toString().split("\n")) {
      if (!line) continue;
      for (const [k, v] of Object.entries(JSON.parse(line) as Partial<Work>)) work[k as Metric] += v;
    }
    return work;
  };
  /** Until the counters say nothing new for a moment. A write also waits for the jobs it started. */
  async function settle(into: Work, writes: boolean): Promise<void> {
    if (writes) await idle(server, CASE);
    let empty = 0;
    await pollFor(
      "the server's work to stop",
      async () => {
        await new Promise((done) => setTimeout(done, writes ? 25 : 8));
        const more = drain();
        for (const m of METRICS) into[m] += more[m];
        empty = more.rows || more.statements || more.disk ? 0 : empty + 1;
        return empty >= 2 ? true : null;
      },
      { intervalMs: 1, timeoutMs: pollBudget(20_000) },
    );
  }

  const measure: Side["measure"] = async (c) => {
    // Nothing still arriving from before is counted as this request's.
    await settle(nothing(), false);
    frames = 0;
    const res = await call(server.base, { ...c, timeoutMs: 60_000 });
    const work = nothing();
    await settle(work, c.method !== "GET");
    work.reply = Buffer.byteLength(res.body);
    work.push = frames;
    return { work, status: res.status, body: res.body };
  };
  const burst: Side["burst"] = async (c, times) => {
    drain();
    const sent = Array.from({ length: times }, () => call(server.base, { ...c, timeoutMs: 60_000 }));
    await Promise.all(sent);
    const work = nothing();
    await settle(work, false);
    return { work };
  };
  return {
    server,
    ids,
    measure,
    burst,
    pushed: () => pushed,
    async prepare(route) {
      const extra = EXTRA[route.key];
      if (!extra) return null;
      const here = (path: string): string => path.replace("/cases/:id", `/cases/${CASE}`);
      const made = await extra(ids, async (method, path, body) => {
        const res = await call(server.base, { method, path: here(path), body });
        return JSON.parse(res.body.startsWith("{") || res.body.startsWith("[") ? res.body : "{}");
      });
      await idle(server, CASE);
      return { ...made, path: here(made.path) };
    },
    async setAi(enabled) {
      await call(server.base, { method: "POST", path: `/cases/${CASE}/ai-control`, body: { enabled } });
      await settle(nothing(), true);
    },
    async touch() {
      // A tag added and taken away again: the database's write revision moves, and the case does not grow.
      const tags = `/cases/${CASE}/tags`;
      const body = { targetType: "event", targetId: ids.eventId, label: "alpha" };
      const res = await call(server.base, { method: "POST", path: tags, body });
      if (!succeeded(res)) throw new Error(`touch: ${res.status} ${res.body.slice(0, 200)}`);
      const { id } = JSON.parse(res.body) as { id: string };
      await call(server.base, { method: "DELETE", path: `${tags}/${id}` });
      // Waits as after any write: what the tag sets off must not be counted against the next read.
      await settle(nothing(), true);
    },
    async rows() {
      const read = async (path: string) =>
        JSON.parse((await call(server.base, { method: "GET", path: `/cases/${CASE}${path}` })).body) as {
          total?: number;
          forensicTimeline?: unknown[];
          forensicTotal?: number;
          forensicTimelineTotal?: number;
        };
      const state = await read("/state");
      const superRows = await read("/super-timeline?limit=1");
      return {
        forensic: state.forensicTimelineTotal ?? state.forensicTotal ?? state.forensicTimeline!.length,
        super: superRows.total!,
      };
    },
    async stop() {
      socket.terminate();
      await server.stop();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

export async function startSides(tagged = false): Promise<Sides> {
  const [small, large] = await Promise.all([
    startSide(FILLER.small, tagged),
    startSide(FILLER.large, tagged),
  ]);
  return { small, large };
}

const sources = handlerSources();
const fields = requestFieldNames(join(import.meta.dirname, "..", "..", "src", "routes"));

/** The requests to try for one route, the likeliest first. */
export const asking = (side: Side, route: Route): Call[] =>
  candidates(route, sources, fields, side.ids).map((b) => request(route, CASE, side.ids, b));

/** Program files the server hands out as they are: nothing of a case is read to answer them. */
export const isStatic = (r: Route): boolean => /^\/(js|css|vendor)\//.test(r.path);

export const ok = (status: number): boolean => status >= 200 && status < 300;

export interface Judged {
  /** Route key to the metrics that grew with the case. */
  grew: Map<string, Metric[]>;
  /** The second look at a route that grew. */
  again: Map<string, Metric[]>;
  /** Route key to the whole-case loads one request made on the large case. */
  loads: Map<string, number>;
  /** The request each judged route was judged by, as the large case is asked it. */
  asked: Map<string, Call>;
  unjudged: string[];
}

/** Each route once on both cases with the same request; a route is judged only when both answer 2xx. */
export async function walk(sides: Sides, routes: readonly Route[]): Promise<Judged> {
  const out: Judged = { grew: new Map(), again: new Map(), loads: new Map(), asked: new Map(), unjudged: [] };
  const { small, large } = sides;
  for (const route of routes) {
    // Only a read of the case can be answered from what an earlier one left in memory.
    if (isRead(route) && route.path.startsWith("/cases/:id"))
      await Promise.all([small.touch(), large.touch()]);
    const [a, b] = [asking(small, route), asking(large, route)];
    const [pa, pb] = await Promise.all([small.prepare(route), large.prepare(route)]);
    if (pa && pb) {
      a.unshift(pa);
      b.unshift(pb);
    }
    let judged = false;
    let ai = false;
    for (let i = 0; i < a.length && !judged; i++) {
      const [x, y] = await Promise.all([small.measure(a[i]), large.measure(b[i])]);
      // An AI button on a case with AI off: asked again with it on, and it goes off after the route.
      if (!ai && x.status === 409 && /AI is off|aiOff/.test(x.body)) {
        ai = true;
        await Promise.all([small.setAi(true), large.setAi(true)]);
        i--;
        continue;
      }
      // The stand-in model's answer does not fit this route: another body gets the same one, slowly.
      if (x.body.includes("AI reply could not be read")) break;
      if (!ok(x.status)) continue;
      if (!ok(y.status)) break;
      judged = true;
      const metrics = grown(x.work, y.work);
      if (metrics.length) out.grew.set(route.key, metrics);
      // A read, and a route outside a case, can be asked again: what does not show twice was work an
      // earlier request left behind. A read of a case is made to read it afresh.
      if (metrics.length && (isRead(route) || !route.path.startsWith("/cases/:id"))) {
        if (route.path.startsWith("/cases/:id")) await Promise.all([small.touch(), large.touch()]);
        const [x2, y2] = await Promise.all([small.measure(a[i]), large.measure(b[i])]);
        out.again.set(route.key, grown(x2.work, y2.work));
      }
      out.loads.set(route.key, y.work.loads);
      out.asked.set(route.key, b[i]);
    }
    if (ai) await Promise.all([small.setAi(false), large.setAi(false)]);
    if (!judged) out.unjudged.push(route.key);
  }
  return out;
}

/** The routes of one of `of` test files, kept in the order of the table. */
export const part = <T>(all: readonly T[], index: number, of: number): T[] =>
  all.slice(Math.floor((all.length * index) / of), Math.floor((all.length * (index + 1)) / of));

export interface Ledger {
  /** Routes no guessed request gets a 2xx from on both cases, so that nothing is measured. */
  unjudged: string[];
  /** Reason name to the reason. */
  why: Record<string, string>;
  /** `sometimes`: work of a job the request starts, which lands inside its window on some runs only. */
  routes: Record<string, { grows: Metric[]; sometimes?: Metric[]; why: string }>;
}

/**
 * Both ways: growth that is not listed, and a listed growth that no longer happens. With a second
 * look, new growth has to show in both and listed growth in either.
 */
export function against(
  ledger: Ledger["routes"],
  grew: Judged["grew"],
  again: Judged["again"] = new Map(),
): { unlisted: string[]; noLongerGrows: string[] } {
  const show = (key: string, metrics: readonly Metric[]) => metrics.map((m) => `${key}: ${m}`);
  return {
    unlisted: [...grew].flatMap(([k, ms]) =>
      show(
        k,
        ms.filter(
          (m) =>
            (again.get(k)?.includes(m) ?? true) &&
            !ledger[k]?.grows.includes(m) &&
            !ledger[k]?.sometimes?.includes(m),
        ),
      ),
    ),
    noLongerGrows: Object.entries(ledger).flatMap(([k, e]) =>
      show(
        k,
        e.grows.filter((m) => !grew.get(k)?.includes(m) && !again.get(k)?.includes(m)),
      ),
    ),
  };
}
