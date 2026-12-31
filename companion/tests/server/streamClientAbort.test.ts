// #4410: the two streamed super-timeline downloads waited for "drain" only. A client that stopped
// reading and then left never produced one, so the handler never unwound.
import { mkdtemp, rm } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { POLL_TIMEOUT_MS, pollFor } from "../helpers/poll.js";

const MAX_ROWS = 100_000; // a ceiling only: backpressure stops the handler far below it
const PARK_AT = 200; // rows: past the CSV route's first chunk, so the download is already flowing
const STABLE_PROBES = 25; // this many polls with no new row and a full buffer = the handler is waiting

const row = (n: number, timestamp: string): ForensicEvent => ({
  id: `e${n}`,
  timestamp,
  description: "x".repeat(1000),
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

/** A store that yields rows until told to stop, and records that its generator was unwound. */
function endlessStore() {
  const seen = { rows: 0, stop: false, finished: false, parked: false };
  const hold: { gate?: Promise<void>; undatedTail?: boolean } = {};
  async function* rows(): AsyncGenerator<ForensicEvent> {
    try {
      while (!seen.stop && seen.rows < MAX_ROWS) {
        if (hold.gate && seen.rows === PARK_AT) {
          seen.parked = true;
          await hold.gate;
        }
        const undated = hold.undatedTail && seen.rows >= PARK_AT;
        yield row(seen.rows++, undated ? "" : "2026-01-05T10:00:00Z");
      }
    } finally {
      seen.finished = true;
    }
  }
  async function* batches(): AsyncGenerator<ForensicEvent[]> {
    for await (const event of rows()) yield [event];
  }
  const store = { matching: rows, eventBatches: batches } as unknown as SuperTimelineStore;
  return { seen, hold, store };
}

const ROUTES = [
  { name: "super-timeline.csv", path: "super-timeline.csv?columns=time,description", headerLines: 1 },
  { name: "super-timeline.jsonl", path: "super-timeline.jsonl", headerLines: 0 },
];

describe("streamed super-timeline downloads and the client's socket (#4410)", () => {
  let dir: string;
  let fake: ReturnType<typeof endlessStore>;
  let server: http.Server;
  let serverRes: http.ServerResponse | undefined;
  let client: http.ClientRequest | undefined;

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "dfir-streamabort-"));
    fake = endlessStore();
    const app = createApp(new CaseStore(dir), { superTimelineStore: fake.store });
    await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    serverRes = undefined;
    server = http.createServer(app);
    server.on("request", (_req, res) => (serverRes = res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  });

  afterEach(async () => {
    fake.seen.stop = true;
    client?.destroy();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });

  async function startDownload(path: string): Promise<http.IncomingMessage> {
    const { port } = server.address() as { port: number };
    const response = await new Promise<http.IncomingMessage>((resolve, reject) => {
      client = http.get({ host: "127.0.0.1", port, path: `/cases/c1/${path}`, agent: false }, resolve);
      client.on("error", reject);
    });
    expect(response.statusCode).toBe(200);
    response.on("error", () => {}); // a cut answer is the point of most of these tests
    return response;
  }

  /** Starts a download, reads none of it, and returns once the handler is waiting on a full buffer. */
  async function stalledDownload(path: string): Promise<http.IncomingMessage> {
    const response = await startDownload(path);
    let last = -1;
    let stable = 0;
    await pollFor("the handler waiting on a full buffer", async () => {
      stable = serverRes?.writableNeedDrain && fake.seen.rows === last ? stable + 1 : 0;
      last = fake.seen.rows;
      return stable >= STABLE_PROBES ? true : undefined;
    });
    expect(fake.seen.finished).toBe(false);
    return response;
  }

  for (const route of ROUTES) {
    it(
      `${route.name}: a stalled client that leaves ends the handler`,
      async () => {
        await stalledDownload(route.path);
        client?.destroy();
        await pollFor("the store generator's finally", async () => fake.seen.finished || undefined);
      },
      POLL_TIMEOUT_MS * 3,
    );

    // "close" has fired before the handler writes again, so the wait must not listen for it.
    it(
      `${route.name}: a client that leaves between two writes ends the handler`,
      async () => {
        let release = (): void => {};
        fake.hold.gate = new Promise<void>((resolve) => (release = resolve));
        (await startDownload(route.path)).resume();
        await pollFor("the store generator parked", async () => fake.seen.parked || undefined);
        client?.destroy();
        await pollFor("the server seeing the client gone", async () => serverRes?.destroyed || undefined);
        release();
        await pollFor("the store generator's finally", async () => fake.seen.finished || undefined);
      },
      POLL_TIMEOUT_MS * 4,
    );

    it(
      `${route.name}: a client that reads late still gets the whole export`,
      async () => {
        const response = await stalledDownload(route.path);
        fake.seen.stop = true;
        let lines = 0;
        response.setEncoding("utf8");
        response.on("data", (chunk: string) => (lines += chunk.split("\n").length - 1));
        await new Promise((resolve, reject) => response.on("end", resolve).on("error", reject));
        expect(response.complete).toBe(true);
        expect(lines).toBe(fake.seen.rows + route.headerLines);
        expect(fake.seen.finished).toBe(true);
      },
      POLL_TIMEOUT_MS * 3,
    );
  }

  // Rows with no time come last and are never written, so no write notices that the client left.
  it(
    "super-timeline.jsonl: a client that leaves before the undated rows stops the read",
    async () => {
      let release = (): void => {};
      fake.hold.gate = new Promise<void>((resolve) => (release = resolve));
      fake.hold.undatedTail = true;
      (await startDownload("super-timeline.jsonl")).resume();
      await pollFor("the store generator parked", async () => fake.seen.parked || undefined);
      client?.destroy();
      await pollFor("the server seeing the client gone", async () => serverRes?.destroyed || undefined);
      release();
      await pollFor("the store generator's finally", async () => fake.seen.finished || undefined);
      expect(fake.seen.rows).toBe(PARK_AT + 1);
    },
    POLL_TIMEOUT_MS * 4,
  );
});
