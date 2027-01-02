// Starts the real server (serverEntry.ts) in a child process for one test file, and stops it.
import { type ChildProcess, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { createServer, type AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { pollBudget, pollFor } from "../helpers/poll.js";
import { bundleEntry } from "./bundle.js";
import type { ImportSample } from "./importSamples.js";
import type { EntryOptions } from "./serverEntry.js";
import type { HoldNews } from "./stateLockHold.js";
import { tempCasesRoot } from "./routeInputHarness.js";

export interface GuardServer {
  base: string;
  casesRoot: string;
  createCase(caseId: string): Promise<void>;
  post(path: string, body: unknown): Promise<Response>;
  /** Wait until the case's first `atLeast` imports ended; throws when one failed. */
  settled(caseId: string, atLeast: number): Promise<void>;
  /** Import a sample's text through POST /import, as the nth import of the case. */
  importText(caseId: string, sample: ImportSample, text: string, nth?: number): Promise<void>;
  stop(): Promise<void>;
  /** With `holdLock`: park the case state lock, and hear each caller that queues for it. */
  lock: {
    hold(caseId: string): Promise<void>;
    release(): void;
    /** Calls `heard` for each queued caller, until the returned function is called. */
    onQueued(heard: () => void): () => void;
  };
  /** Kill the process and start it again on the same files: what was stored must still load. */
  restart(): Promise<void>;
}

interface Job {
  kind: string;
  status: string;
  error?: string;
}

const freePort = () =>
  new Promise<number>((done) => {
    const s = createServer().listen(0, "127.0.0.1", () => {
      const { port } = s.address() as AddressInfo;
      s.close(() => done(port));
    });
  });

async function stop(child: ChildProcess, dirs: readonly string[]): Promise<void> {
  if (child.exitCode === null) {
    const gone = once(child, "exit");
    child.kill("SIGKILL");
    await gone; // Windows keeps the files locked until the process is gone
  }
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}

export interface GuardOptions extends EntryOptions {
  /** Folders between the temp folder and the cases root, so a path that climbs out lands in view. */
  nest?: number;
  /** No programs on PATH and a throwaway home: for a test that presses every button. */
  sealed?: boolean;
  /** Node flags of the server process, such as a preload that counts its work. */
  execArgv?: readonly string[];
}

export async function startGuardServer(options: GuardOptions = {}): Promise<GuardServer> {
  const { file, dir } = await bundleEntry(join(import.meta.dirname, "serverEntry.ts"));
  const { nest = 0, sealed = false, execArgv = [], ...entry } = options;
  const top = await tempCasesRoot();
  const casesRoot = join(dirname(top), ...Array<string>(nest).fill("n"), "cases");
  mkdirSync(casesRoot, { recursive: true });
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const home = join(dirname(top), "home");
  const launch = () =>
    spawn(process.execPath, [...execArgv, file, casesRoot, String(port), JSON.stringify(entry)], {
      stdio: ["pipe", "ignore", "ignore", ...(entry.holdLock ? (["ipc"] as const) : [])],
      ...(sealed ? { env: { PATH: home, HOME: home, USERPROFILE: home, TMPDIR: tmpdir() } } : {}),
    });
  let child = launch();
  const listening = () =>
    pollFor(
      "the guardrail server to listen",
      () =>
        fetch(`${base}/health`).then(
          (r) => (r.ok ? true : null),
          () => null, // refused until it listens
        ),
      { timeoutMs: pollBudget(30_000) },
    );
  const post = (path: string, body: unknown): Promise<Response> =>
    fetch(base + path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  await listening();
  async function settled(caseId: string, atLeast: number): Promise<void> {
    await pollFor(`import ${atLeast} of ${caseId} to finish`, async () => {
      const { jobs } = (await (await fetch(`${base}/api/jobs?caseId=${caseId}`)).json()) as { jobs: Job[] };
      const imports = jobs.filter((j) => j.kind === "import");
      const failed = imports.find((j) => j.status === "failed");
      if (failed) throw new Error(`${caseId}: the import failed: ${failed.error}`);
      const busy = jobs.some((j) => /queued|running|waiting/.test(j.status));
      return imports.length >= atLeast && !busy ? true : null;
    });
  }

  const lock: GuardServer["lock"] = {
    async hold(caseId) {
      const held = once(child, "message");
      child.send({ hold: caseId });
      await held;
    },
    release: () => void child.send({ release: true }),
    onQueued(heard) {
      const listen = (news: HoldNews) => "queued" in news && heard();
      child.on("message", listen);
      return () => void child.off("message", listen);
    },
  };

  return {
    base,
    lock,
    casesRoot,
    post,
    settled,
    async importText(caseId, sample, text, nth = 1) {
      const res = await post(`/cases/${caseId}/import`, { filename: sample.file, text });
      const { kind, error } = (await res.json()) as { kind?: string; error?: string };
      if (kind !== sample.kind) throw new Error(`${sample.kind}: read as ${kind ?? error}`);
      await settled(caseId, nth);
    },
    stop: () => stop(child, [dir, dirname(top)]),
    async restart() {
      await stop(child, []);
      child = launch();
      await listening();
    },
    async createCase(caseId) {
      const res = await post("/cases", { caseId, name: "n", investigator: "alice", aiProvider: null });
      if (!res.ok) throw new Error(`case ${caseId} was not created: ${res.status} ${await res.text()}`);
    },
  };
}
