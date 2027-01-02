// Runs the real server against a local stub that stands for every service it can call, and asks every
// route of the route inventory. Used by anonExits.test.ts and secretExits.test.ts.
import { type ChildProcess, spawn } from "node:child_process";
import { once } from "node:events";
import {
  createWriteStream,
  existsSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { inflateRawSync } from "node:zlib";
import { pollBudget, pollFor } from "../helpers/poll.js";
import { bundleEntry } from "./bundle.js";
import { tempCasesRoot, type Method } from "./routeInputHarness.js";

export interface Sent {
  readonly url: string;
  readonly headers: IncomingHttpHeaders | Record<string, string>;
  readonly body: string;
}
export type Reply = (sent: Sent) => { status: number; body: string; type?: string };

export interface Stub {
  readonly origin: string;
  readonly sent: Sent[];
  close(): Promise<void>;
}

const listen = (server: Server) =>
  new Promise<number>((done) =>
    server.listen(0, "127.0.0.1", () => done((server.address() as AddressInfo).port)),
  );

export async function startStub(reply: Reply): Promise<Stub> {
  const sent: Sent[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const got = { url: req.url ?? "", headers: req.headers, body: Buffer.concat(chunks).toString("utf8") };
      sent.push(got);
      const { status, body, type = "application/json" } = reply(got);
      res.writeHead(status, { "content-type": type }).end(body);
    });
  });
  const port = await listen(server);
  return {
    origin: `http://127.0.0.1:${port}`,
    sent,
    close: () =>
      new Promise<void>((done) => {
        server.closeAllConnections();
        server.close(() => done());
      }),
  };
}

/** A port nothing listens on: what a refused connection looks like. */
export async function closedOrigin(): Promise<string> {
  const server = createServer();
  const port = await listen(server);
  await new Promise((done) => server.close(done));
  return `http://127.0.0.1:${port}`;
}

export interface Answer {
  readonly method: string;
  readonly path: string;
  readonly status: number;
  readonly text: string;
}

export interface ExitServer {
  readonly casesRoot: string;
  /** The server's origin, for a caller that needs an answer's headers or bytes. */
  readonly base: string;
  /** Every answer the server gave to `ask`, zip members inflated. */
  readonly answers: Answer[];
  ask(method: Method, path: string, body?: unknown): Promise<Answer>;
  /** Wait until no job of the case is queued or running. */
  idle(caseId: string): Promise<void>;
  /** Every request the server tried to send outside the stub. */
  elsewhere(): Sent[];
  /** Console output and every file the server wrote beside and under the cases root, as text. */
  written(skip?: RegExp): { file: string; text: string }[];
  stop(): Promise<void>;
}

/** The text of every member of a zip (the redacted package, the support bundle), so nothing hides in it. */
export function unzipped(zip: Buffer): string {
  const end = zip.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (end < 0) return "";
  const out: string[] = [];
  let at = zip.readUInt32LE(end + 16);
  for (let i = 0; i < zip.readUInt16LE(end + 10); i++) {
    const method = zip.readUInt16LE(at + 10);
    const size = zip.readUInt32LE(at + 20);
    const nameLength = zip.readUInt16LE(at + 28);
    const name = zip.toString("utf8", at + 46, at + 46 + nameLength);
    const local = zip.readUInt32LE(at + 42);
    const data = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
    const raw = zip.subarray(data, data + size);
    out.push(name, (method === 8 ? inflateRawSync(raw) : raw).toString("utf8"));
    at += 46 + nameLength + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
  }
  return out.join("\n");
}

function filesUnder(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? filesUnder(path) : [path];
  });
}

export async function startExitServer(
  env: Readonly<Record<string, string>>,
  stubOrigin: string,
): Promise<ExitServer> {
  const { file, dir } = await bundleEntry(join(import.meta.dirname, "exitServerEntry.ts"));
  const casesRoot = await tempCasesRoot();
  const root = dirname(casesRoot);
  const outbound = join(root, "outbound.ndjson");
  const consoleFile = join(root, "console.log");
  const config = join(root, "config.json");
  writeFileSync(config, JSON.stringify({ env, stubOrigin, outbound }));
  const probe = createServer();
  const port = await listen(probe);
  await new Promise((done) => probe.close(done));
  const base = `http://127.0.0.1:${port}`;
  const child: ChildProcess = spawn(process.execPath, [file, casesRoot, String(port), config], {
    stdio: ["pipe", "pipe", "pipe"],
  });
  const log = createWriteStream(consoleFile);
  child.stdout!.pipe(log, { end: false });
  child.stderr!.pipe(log, { end: false });
  await pollFor(
    () => `the exit server to listen: ${readFileSync(consoleFile, "utf8").slice(-1500)}`,
    () =>
      fetch(`${base}/health`).then(
        (r) => (r.ok ? true : null),
        () => null,
      ),
    { timeoutMs: pollBudget(30_000) },
  );
  const answers: Answer[] = [];

  return {
    casesRoot,
    base,
    answers,
    async ask(method, path, body) {
      let answer: Answer;
      try {
        const res = await fetch(base + path, {
          method: method.toUpperCase(),
          headers: body === undefined ? {} : { "content-type": "application/json" },
          body: body === undefined ? undefined : JSON.stringify(body),
          signal: AbortSignal.timeout(pollBudget(20_000)),
        });
        // A live stream never ends; everything else gets the time a busy machine needs.
        if (res.headers.get("content-type")?.startsWith("text/event-stream")) {
          await res.body?.cancel();
          throw new Error("a stream that stays open");
        }
        const raw = Buffer.from(await res.arrayBuffer());
        const text = raw.subarray(0, 2).toString() === "PK" ? unzipped(raw) : raw.toString("utf8");
        answer = { method, path, status: res.status, text };
      } catch (err) {
        answer = { method, path, status: 0, text: String(err) };
      }
      answers.push(answer);
      return answer;
    },
    async idle(caseId) {
      // Imports queue syntheses, and a failing one backs off for seconds before it gives up.
      let busy: unknown[] = [];
      await pollFor(
        () => `the jobs of ${caseId} to end: ${JSON.stringify(busy).slice(0, 600)}`,
        async () => {
          const { jobs } = (await (await fetch(`${base}/api/jobs?caseId=${caseId}`)).json()) as {
            jobs: { status: string }[];
          };
          busy = jobs.filter((j) => /queued|running/.test(j.status));
          return busy.length ? null : true;
        },
        { timeoutMs: pollBudget(120_000), intervalMs: 100 },
      );
    },
    elsewhere: () =>
      existsSync(outbound)
        ? readFileSync(outbound, "utf8")
            .split("\n")
            .filter(Boolean)
            .map((line) => JSON.parse(line) as Sent)
        : [],
    written: (skip) =>
      filesUnder(root)
        .filter((f) => f !== config && f !== outbound && !skip?.test(f))
        .flatMap((f) => {
          try {
            return [{ file: f.slice(root.length + 1), text: readFileSync(f, "latin1") }];
          } catch (e) {
            // SQLite removes its side files when a case store closes, which can be after the listing.
            if ((e as NodeJS.ErrnoException).code === "ENOENT" && /-(shm|wal|journal)$/.test(f)) return [];
            throw e;
          }
        }),
    async stop() {
      if (child.exitCode === null) {
        const gone = once(child, "exit");
        child.kill("SIGKILL");
        await gone;
      }
      log.end();
      for (const d of [dir, root])
        rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    },
  };
}
