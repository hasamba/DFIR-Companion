// The ways a file gets into a case, driven on the real server, and what the analyst can see afterwards.
// importDoorways.test.ts compares them; importDoorwaySites.test.ts proves none is missing from this list.
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { SIEM_FALLBACK_WARNING } from "../../src/routes/importNotes.js";
import { pollBudget, pollFor } from "../helpers/poll.js";
import { startGuardServer, type GuardServer } from "./guardServer.js";
import { sayings, type Event } from "./snapshot.js";
import { readImportRows, withRecordedRows } from "../../src/storage/importRowsLog.js";
import type { ImportMetadata } from "../../src/types.js";

export interface Fixture {
  name: string;
  /** The importer kind, for the dedicated route and the tool; "" where none reads it. */
  kind: string;
  file: string;
  text: string;
  /** The file's bytes, where they are not the text (a gzip): read by `upload` and `path`. */
  bytes?: Buffer;
}

/** What an import left, as the analyst reads it. One key per observable. */
export interface Seen {
  refused: boolean;
  forensic: string[];
  super: string[];
  iocs: string[];
  tags: string[];
  importMeta: unknown;
  custody: string[];
  received: number;
  activity: string[];
  notified: string[];
  runs: string[];
  undo: number;
  jobs: string[];
  /** "Conclusions out of date": the cases run with AI off, so an import must leave this mark. */
  stale: boolean;
  guessWarning: boolean;
  /** The row count Case Statistics reads for each entry of the case's import index. */
  indexed: number[];
  /** The hosts the case ranks. */
  hosts: string[];
  /** What import-meta says was cut, dropped or left unread. */
  notices: unknown;
}

export const OBSERVABLES: readonly (keyof Seen)[] = [
  "refused",
  "forensic",
  "super",
  "iocs",
  "tags",
  "importMeta",
  "custody",
  "received",
  "activity",
  "notified",
  "runs",
  "undo",
  "jobs",
  "stale",
  "guessWarning",
  "indexed",
  "hosts",
];

export const DOORWAYS = [
  "upload",
  "text",
  "path",
  "dedicated",
  "drop",
  "push",
  "toolRun",
  "toolUpload",
  "paste",
  "replay",
] as const;
export type Doorway = (typeof DOORWAYS)[number];

/** The words of SIEM_FALLBACK_WARNING (routes/importNotes.ts). */
const GUESS = SIEM_FALLBACK_WARNING.slice(0, SIEM_FALLBACK_WARNING.indexOf(" ("));

export interface Rig {
  server: GuardServer;
  /** Model requests the server made that carried this text. */
  modelCalls(carrying: string): number;
  open(doorway: string, fixture: Fixture, ai?: boolean): Promise<string>;
  /** Bring the fixture in through one doorway; answers what the doorway itself said. */
  send(doorway: Doorway, caseId: string, fixture: Fixture): Promise<Answer>;
  drop(caseId: string, files: readonly Fixture[]): Promise<void>;
  /** As `send`, at a case that is already closed: nothing is expected to be taken in. */
  /** What a doorway needs while the case is still open (a push token). */
  prepare(doorway: Doorway, caseId: string): Promise<void>;
  sendClosed(doorway: Doorway, caseId: string, fixture: Fixture): Promise<Answer>;
  see(caseId: string, answer: Answer): Promise<Seen>;
  stop(): Promise<void>;
}

export interface Answer {
  status: number;
  body: string;
  /** What the case already held before the doorway under test ran (replay): left out of what it left. */
  before?: Seen;
}

/** A notification without the source's name and its reasons: finished or failed, and the counts. */
const headline = (text: string): string =>
  text
    .split("\n")
    .filter((line) => !/^• (Case|Reason|Failed)\b/.test(line))
    .join("\n")
    .replace(/(Import \w+): .*/, "$1")
    .replace(/^\S+ /, "");

async function startStub(): Promise<{ server: Server; origin: string; prompts: string[]; hooks: string[] }> {
  const prompts: string[] = [];
  const hooks: string[] = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (d: Buffer) => (body += d.toString("utf8")));
    req.on("end", () => {
      if (req.url?.startsWith("/hook")) {
        hooks.push(body);
        res.writeHead(200).end("ok");
        return;
      }
      prompts.push(body);
      // A log the truncation check sends is answered, so that its import succeeds.
      if (body.includes("cutpattern")) {
        const content = JSON.stringify({
          ...{ forensicEvents: [], iocs: [], findings: [], mitreTechniques: [] },
          ...{ threadsOpened: [], threadsClosed: [], timelineNote: "", summary: "" },
        });
        res
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify({ choices: [{ message: { content }, finish_reason: "stop" }] }));
        return;
      }
      res.writeHead(400, { "content-type": "application/json" }).end('{"error":{"message":"stub"}}');
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return { server, origin, prompts, hooks };
}

async function readAuditLines<T>(path: string): Promise<T[]> {
  const text = await readFile(path, "utf8").catch(() => "");
  return text
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as T);
}

export async function startRig(env: Record<string, string> = {}): Promise<Rig> {
  const stub = await startStub();
  const server = await startGuardServer({ allowOrigin: stub.origin, env });
  const files = await mkdtemp(join(tmpdir(), "dfir-guard-doors-"));
  const get = async <T>(path: string): Promise<T> => (await (await fetch(server.base + path)).json()) as T;
  const answer = async (res: Response): Promise<Answer> => ({ status: res.status, body: await res.text() });
  const must = async (res: Response): Promise<Response> => {
    if (!res.ok) throw new Error(`setup failed: ${res.status} ${await res.text()}`);
    return res;
  };
  await must(
    await server.post("/notifications", {
      type: "slack",
      name: "guard",
      enabled: true,
      minSeverity: "Info",
      webhookUrl: `${stub.origin}/hook`,
    }),
  );
  const script = join(files, "cat.mjs");
  await writeFile(
    script,
    'import { readFileSync } from "node:fs";\nprocess.stdout.write(readFileSync(process.argv[2]));\n',
  );
  const tool = (await (
    await must(
      await server.post("/tools/custom", {
        name: "echo",
        binary: process.execPath,
        runArgs: `"${script}" <target>`,
        extensions: [],
      }),
    )
  ).json()) as { tool: { id: string } };

  let n = 0;
  // AI off, so an import leaves its "out of date" mark and starts no model. Watson's paste needs it on.
  async function open(doorway: string, fixture: Fixture, ai = doorway === "paste"): Promise<string> {
    const caseId = `d${++n}-${doorway}-${fixture.name}`.slice(0, 64);
    await server.createCase(caseId);
    await must(await server.post(`/cases/${caseId}/ai-control`, { enabled: ai }));
    return caseId;
  }

  const tokens = new Map<string, string>();
  async function pushToken(caseId: string): Promise<string> {
    const made =
      tokens.get(caseId) ??
      (
        (await (await must(await server.post(`/cases/${caseId}/push-token/generate`, {}))).json()) as {
          token: string;
        }
      ).token;
    tokens.set(caseId, made);
    return made;
  }

  async function stored(caseId: string, fixture: Fixture): Promise<string> {
    const path = join(server.casesRoot, caseId, "input", fixture.file);
    await mkdir(join(server.casesRoot, caseId, "input"), { recursive: true });
    await writeFile(path, fixture.text);
    return path;
  }

  async function drop(caseId: string, dropped: readonly Fixture[]): Promise<void> {
    const dir = join(server.casesRoot, caseId, "drop");
    await mkdir(dir, { recursive: true });
    for (const f of dropped) await writeFile(join(dir, f.file), f.bytes ?? f.text);
    // A file is moved first and recorded after, so wait for the record. One the drop folder will not
    // import stays where it is and is listed as pending.
    await pollFor(
      `the drop folder of ${caseId} to handle its files`,
      async () => {
        const status = JSON.stringify(await get(`/cases/${caseId}/drop-status`));
        const log = await dropLog(caseId);
        const handled = (f: Fixture): boolean => status.includes(f.file) || log.includes(f.file);
        return dropped.every(handled) ? true : null;
      },
      { timeoutMs: pollBudget(120_000) },
    );
  }

  const ways: Record<Doorway, (caseId: string, f: Fixture) => Promise<Answer>> = {
    upload: async (caseId, f) =>
      answer(
        await fetch(`${server.base}/cases/${caseId}/import-upload?filename=${encodeURIComponent(f.file)}`, {
          method: "POST",
          headers: { "content-type": "application/octet-stream" },
          body: f.bytes ? new Uint8Array(f.bytes) : f.text,
        }),
      ),
    text: async (caseId, f) =>
      answer(await server.post(`/cases/${caseId}/import`, { filename: f.file, text: f.text })),
    path: async (caseId, f) => {
      const dir = join(files, caseId);
      await mkdir(dir, { recursive: true });
      await writeFile(join(dir, f.file), f.bytes ?? f.text);
      return answer(await server.post(`/cases/${caseId}/import-file`, { path: join(dir, f.file) }));
    },
    dedicated: async (caseId, f) => {
      const t = f.text;
      const body = { filename: f.file, text: t, json: t, csv: t, log: t };
      return answer(await server.post(`/cases/${caseId}/import-${f.kind}`, body));
    },
    drop: async (caseId, f) => {
      await drop(caseId, [f]);
      const log = await dropLog(caseId);
      const { status } = await get<{ status: { failedCount: number } }>(`/cases/${caseId}/drop-status`);
      return {
        status: status.failedCount || /\bFAILED\b/.test(log) ? 400 : 200,
        body: log + JSON.stringify(status),
      };
    },
    push: async (caseId, f) =>
      answer(
        await fetch(`${server.base}/cases/${caseId}/push`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-dfir-key": await pushToken(caseId) },
          body: JSON.stringify({ text: f.text, filename: f.file, source: "guard" }),
        }),
      ),
    toolRun: async (caseId, f) =>
      answer(
        await server.post(`/cases/${caseId}/tools/${tool.tool.id}/run`, { path: await stored(caseId, f) }),
      ),
    toolUpload: async (caseId, f) =>
      answer(
        await server.post(`/cases/${caseId}/tools/${tool.tool.id}/run-upload`, {
          filename: f.file,
          dataBase64: Buffer.from(f.text).toString("base64"),
        }),
      ),
    paste: async (caseId, f) =>
      answer(await server.post(`/cases/${caseId}/watson/paste`, { filename: f.file, text: f.text })),
    // Upload, take it back with Undo, then replay the recorded run: the replay alone fills the case.
    replay: async (caseId, f) => {
      await ways.upload(caseId, f);
      await idle(caseId);
      const stack = await get<{ canUndo: boolean }>(`/cases/${caseId}/import/undo-stack`);
      const runs = await get<{ id: string; kind: string }[]>(`/cases/${caseId}/analysis-runs`);
      const first = runs.find((r) => r.kind === "import");
      if (!first) return { status: 409, body: "no import run to replay" };
      // An import that changed nothing has nothing to undo; the replay then repeats it.
      if (stack.canUndo) await must(await server.post(`/cases/${caseId}/import/undo`, {}));
      // The first import's message is sent after its job ends; it must not count as the replay's.
      const before = await settled(caseId, { status: 200, body: "" });
      const said = await answer(await server.post(`/cases/${caseId}/analysis-runs/${first.id}/replay`, {}));
      return { ...said, before };
    },
  };

  async function dropLog(caseId: string): Promise<string> {
    return readFile(join(server.casesRoot, caseId, "drop", "drop-log.txt"), "utf8").catch(() => "");
  }

  async function jobsOf(caseId: string): Promise<{ kind: string; status: string; detail?: string }[]> {
    return (
      await get<{ jobs: { kind: string; status: string; detail?: string }[] }>(`/api/jobs?caseId=${caseId}`)
    ).jobs;
  }

  // Import jobs only: the synthesis an import starts queues behind every other case of the run.
  async function idle(caseId: string): Promise<void> {
    await pollFor(
      `${caseId} to have no running import`,
      async () =>
        (await jobsOf(caseId)).some((j) => j.kind === "import" && /queued|running|waiting/.test(j.status))
          ? null
          : true,
      { timeoutMs: pollBudget(90_000) },
    );
  }

  async function read(caseId: string, said: Answer): Promise<Seen> {
    const state = await get<{ forensicTimeline: Event[]; iocs: Event[] }>(`/cases/${caseId}/state`);
    const all = await get<{ events: Event[] }>(`/cases/${caseId}/super-timeline?limit=500`);
    const tags = await get<{ tags: { label: string }[] }>(`/cases/${caseId}/tags?scope=tagger`);
    const meta = await get<Record<string, unknown>>(`/cases/${caseId}/import-meta`);
    const custody = await get<{ records: { event: string; sha256: string }[] }>(`/cases/${caseId}/custody`);
    const log = await get<Record<string, unknown>[]>(`/cases/${caseId}/activity-log`);
    const runs = await get<{ kind: string }[]>(`/cases/${caseId}/analysis-runs`);
    const undo = await get<{ undo: unknown[] }>(`/cases/${caseId}/import/undo-stack`);
    const ai = await get<Record<string, unknown>>(`/cases/${caseId}/ai-state`);
    const jobs = await jobsOf(caseId);
    const told = [said.body, JSON.stringify(meta), JSON.stringify(log), JSON.stringify(jobs)];
    const metadata = join(server.casesRoot, caseId, "metadata");
    const index = await readAuditLines<ImportMetadata>(join(metadata, "imports.jsonl"));
    // As Case Statistics reads it: a count recorded after the audit line is laid over its `rows: 0`.
    const counted = await readImportRows(
      { metadataDir: () => metadata, withCaseWrite: (_p, fn) => fn() },
      caseId,
    );
    const ranked = await get<{ ranks: Record<string, unknown>[] }>(`/cases/${caseId}/host-ranking`);
    return {
      indexed: withRecordedRows(index, counted).map((entry) => entry.rows),
      hosts: ranked.ranks.map((r) => String(r.host ?? r.asset ?? r.name)).sort(),
      notices: [meta.cutAtLimit ?? null, meta.truncation ?? null, meta.superTimelineEvicted ?? null],
      refused: said.status >= 400,
      forensic: sayings(state.forensicTimeline),
      super: sayings(all.events),
      iocs: state.iocs.map((i) => `${String(i.type)}:${String(i.value)}`).sort(),
      tags: tags.tags.map((t) => t.label).sort(),
      importMeta: meta.lastImportKind
        ? [meta.lastImportKind, meta.addedCount, meta.superTimelineAddedCount, meta.iocsAddedCount]
        : null,
      custody: custody.records.filter((r) => r.event === "collected").map((r) => r.sha256),
      received: custody.records.filter((r) => r.event === "received").length,
      activity: log
        .filter((e) => e.category === "import")
        // Each doorway names the source its own way; what was imported must be the same.
        .map((e) => `${String(e.action)}: ${String(e.detail).replace(/^.*? — /, "")}`)
        .sort(),
      // "Import finished" messages: the text, without the link's host.
      notified: stub.hooks
        .filter((h) => h.includes(caseId) && h.includes("Import "))
        .map((h) => headline(String((JSON.parse(h) as { text: string }).text)))
        .sort(),
      runs: runs.map((r) => r.kind).sort(),
      undo: undo.undo.length,
      jobs: jobs.filter((j) => j.kind === "import").map((j) => j.status),
      stale: ai.outOfDate !== null && ai.outOfDate !== undefined && ai.outOfDate !== false,
      guessWarning: told.some((t) => t.includes(GUESS)),
    };
  }

  // Everything after the answer is fire-and-forget somewhere, so wait until two reads agree.
  async function settled(caseId: string, said: Answer): Promise<Seen> {
    await idle(caseId);
    let last = "";
    return pollFor(
      `${caseId} to stop changing`,
      async () => {
        await sleep(600);
        await idle(caseId);
        const now = await read(caseId, said);
        const key = JSON.stringify(now);
        const same = key === last;
        last = key;
        return same ? now : null;
      },
      { timeoutMs: pollBudget(90_000) },
    );
  }

  /** Take out what the case held before, for the observables that only ever grow. */
  function since(now: Seen, before: Seen | undefined): Seen {
    if (!before) return now;
    const added = (all: string[], old: string[]): string[] => {
      const left = [...old];
      return all.filter((x) => {
        const at = left.indexOf(x);
        if (at < 0) return true;
        left.splice(at, 1);
        return false;
      });
    };
    return {
      ...now,
      custody: added(now.custody, before.custody),
      received: now.received - before.received,
      activity: added(now.activity, before.activity),
      notified: added(now.notified, before.notified),
      runs: added(now.runs, before.runs),
      jobs: added(now.jobs, before.jobs),
      indexed: now.indexed.slice(before.indexed.length),
    };
  }

  return {
    server,
    modelCalls: (carrying) => stub.prompts.filter((p) => p.includes(carrying)).length,
    open,
    drop,
    send: (doorway, caseId, f) => ways[doorway](caseId, f),
    async prepare(doorway, caseId) {
      if (doorway === "push") await pushToken(caseId);
    },
    async sendClosed(doorway, caseId, f) {
      if (doorway === "drop") {
        const dir = join(server.casesRoot, caseId, "drop");
        await mkdir(dir, { recursive: true });
        await writeFile(join(dir, f.file), f.text);
        // A file dropped afterwards into an open case is imported by the same poll, two sweeps or more
        // later: by then the closed case's file has had its chance.
        await drop(await open("sentinel", f), [f]);
        const body = JSON.stringify(await get(`/cases/${caseId}/drop-status`));
        return { status: 200, body };
      }
      if (doorway === "replay") {
        const runs = await get<{ id: string; kind: string }[]>(`/cases/${caseId}/analysis-runs`);
        const run = runs.find((r) => r.kind === "import");
        return answer(await server.post(`/cases/${caseId}/analysis-runs/${run!.id}/replay`, {}));
      }
      return ways[doorway](caseId, f);
    },
    see: async (caseId, said) => since(await settled(caseId, said), said.before),
    async stop() {
      await server.stop();
      stub.server.closeAllConnections();
      stub.server.close();
      await rm(files, { recursive: true, force: true });
    },
  };
}
