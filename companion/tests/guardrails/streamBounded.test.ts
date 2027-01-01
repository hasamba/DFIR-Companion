// GUARDRAIL: a reader that claims to stream a file holds no more of it when the file is larger.
//
// Every module of companion/src that opens a read stream is listed below, with a way to drive its
// reader or the reason there is none; a new one fails until it is added. A driven reader reads a file
// of 4 MB and one of 16 MB. The bytes taken from disk and not yet handed on as records are counted at
// each record, so a reader that collects the file before it answers fails, whatever the machine.
import { readdirSync, readFileSync } from "node:fs";
import { mkdtemp, open, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative, sep } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { openCloudRecordStream } from "../../src/analysis/cloudStreamReader.js";
import { readDecodedText, textLines } from "../../src/analysis/streamedTextFile.js";
import { openVelociraptorFileRowStream } from "../../src/analysis/velociraptorFileRowStream.js";
import { timeBudget } from "../helpers/poll.js";

const disk = vi.hoisted(() => ({ bytes: 0 }));
vi.mock("node:fs", async (original) => {
  const fs = await original<typeof import("node:fs")>();
  const createReadStream: typeof fs.createReadStream = (...args) => {
    const stream = fs.createReadStream(...args);
    const push = stream.push.bind(stream);
    stream.push = (chunk: Buffer | string | null) => {
      if (chunk) disk.bytes += chunk.length;
      return push(chunk);
    };
    return stream;
  };
  return { ...fs, createReadStream, default: { ...fs, createReadStream } };
});

const MB = 1024 * 1024;
/** What a streaming reader may hold: a read chunk or two, a partial record, a parsed batch. */
const HELD_LIMIT = 6 * MB;
const record = (i: number): string =>
  JSON.stringify({
    Computer: "ZULU-VICTOR-DC07",
    EventID: 4625,
    RecordId: 1_000_000 + i,
    Pad: "a".repeat(420),
  });
const RECORD_BYTES = record(0).length + 1;

type Reader = (path: string) => AsyncIterable<unknown>;

const DRIVEN: Readonly<Record<string, Reader>> = {
  "analysis/cloudStreamReader.ts": async function* (path) {
    yield* (await openCloudRecordStream(path)).records;
  },
  "analysis/velociraptorFileRowStream.ts": (path) => openVelociraptorFileRowStream(path).rows,
  "analysis/streamedTextFile.ts": (path) => textLines(readDecodedText(path).chunks),
};

const NOT_DRIVEN: Readonly<Record<string, string>> = {
  "analysis/activityLog.ts": "A line reader over the case's own log; the reader is private to the store.",
  "analysis/custody.ts": "Hashes the stream; no part of the file is kept.",
  "analysis/ingest/timelineImports.ts":
    "OPEN: the Plaso line reader. Driving it needs a pipeline and a case, and its memory is not measured here.",
  "composition/dropGunzip.ts": "Pipes the file through gunzip into another file.",
  "composition/offlineCollectionRows.ts": "Checks line by line, each line under the record cap.",
  "integrations/cloudCollect/collectFs.ts": "Hashes the stream.",
  "integrations/tools/toolProvenance.ts": "Hashes the stream.",
  "routes/storedImportText.ts": "Collects the decoded text on purpose, refused past its byte limit.",
  "routes/veloCollectorDownload.ts": "Pipes the file to the response.",
  "storage/caseFileRead.ts": "Hands the stream to the response.",
  "storage/handleCopy.ts": "Copies and hashes chunk by chunk.",
};

const SRC = join(import.meta.dirname, "..", "..", "src");
const streaming = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = join(dir, e.name);
    if (e.isDirectory()) return streaming(full);
    const opens = e.name.endsWith(".ts") && /createReadStream\(/.test(readFileSync(full, "utf8"));
    return opens ? [relative(SRC, full).split(sep).join("/")] : [];
  });

describe("streamed file readers", () => {
  let dir: string;
  const made: Record<number, string> = {};
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "dfir-stream-"));
    for (const size of [4, 16]) {
      const file = await open(join(dir, `${size}.jsonl`), "w");
      const rows = Math.floor((size * MB) / RECORD_BYTES);
      for (let i = 0; i < rows; i += 1000) {
        const count = Math.min(1000, rows - i);
        await file.write(Array.from({ length: count }, (_, j) => `${record(i + j)}\n`).join(""));
      }
      await file.close();
      made[size] = join(dir, `${size}.jsonl`);
    }
  });
  afterAll(() => rm(dir, { recursive: true, force: true }));

  it("are each driven, or say why not", () => {
    expect(streaming(SRC).sort()).toEqual([...Object.keys(DRIVEN), ...Object.keys(NOT_DRIVEN)].sort());
  });

  it.each(Object.keys(DRIVEN))(
    "%s holds a bounded part of the file",
    async (module) => {
      const held: Record<number, number> = {};
      for (const size of [4, 16]) {
        disk.bytes = 0;
        let records = 0;
        held[size] = 0;
        for await (const row of DRIVEN[module](made[size])) {
          if (!row) continue;
          records++;
          held[size] = Math.max(held[size], disk.bytes - records * RECORD_BYTES);
        }
        // Every record came through, and the count of bytes read is not asleep.
        expect(records).toBe(Math.floor((size * MB) / RECORD_BYTES));
        expect(disk.bytes).toBeGreaterThanOrEqual(records * RECORD_BYTES);
      }
      expect(held[16]).toBeLessThan(HELD_LIMIT);
      expect(held[16]).toBeLessThan(held[4] + 2 * MB);
    },
    timeBudget(30_000),
  );
});
