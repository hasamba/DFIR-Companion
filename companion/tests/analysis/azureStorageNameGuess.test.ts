import { describe, expect, it } from "vitest";
import { writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import { parseAzureStorageLog } from "../../src/analysis/azureStorageLogImport.js";
import { normalizeStorageRecord } from "../../src/analysis/azureStorageLogRecord.js";
import { createStorageNameGuess } from "../../src/analysis/azureStorageNameGuess.js";
import { readCloudRecord } from "../../src/analysis/cloudBulkRead.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { tempCase } from "../helpers/cloudCollectFakes.js";
import { ACCOUNT, ATTACKER_IP, SAS_SIG, blobLogRow, jsonl } from "../helpers/storageBlobLogFixtures.js";

// #4160 — one caller with one credential asks a storage account for many container names that do not
// exist. Each request is Info; the import adds one Medium row that counts the different names.

type Row = Record<string, unknown>;
const T0 = Date.parse("2026-11-02T10:00:00Z");
const HASH = "SYNTHCREDHASH01";
const iso = (time: number): string => new Date(time).toISOString();
const range = (n: number): number[] => Array.from({ length: n }, (_, i) => i);
const nameOf = (i: number): string => `guess-syn-${String(i).padStart(2, "0")}`;
const uriOf = (path: string, host = `${ACCOUNT}.blob.core.windows.net`): string =>
  `https://${host}:443/${path}?restype=container&comp=list&sig=${SAS_SIG}`;

let seq = 0;
/** One listing refused because the container does not exist. */
const miss = (seconds: number, name: string, over: Row = {}): Row =>
  blobLogRow({
    TimeGenerated: iso(T0 + seconds * 1000),
    OperationName: "ListBlobs",
    AuthenticationHash: HASH,
    StatusCode: "404",
    StatusText: "ContainerNotFound",
    Uri: uriOf(name),
    CorrelationId: `guess-${++seq}`,
    ResponseBodySize: 0,
    ...over,
  });
/** `n` different names, `step` seconds apart. */
const guesses = (n: number, step = 2.5, over: Row = {}): Row[] =>
  range(n).map((i) => miss(i * step, nameOf(i), over));

const guessRows = <T extends { description: string }>(events: T[]): T[] =>
  events.filter((e) => /container name guessing/i.test(e.description));
const parsed = (rows: Row[]) => guessRows(parseAzureStorageLog(jsonl(rows)).events);

describe("container name guessing row (#4160)", () => {
  it("12 different missing names in 30 s from one caller give one Medium row", () => {
    const rows = parsed(guesses(12));
    expect(rows).toHaveLength(1);
    const [row] = rows;
    expect(row.severity).toBe("Medium");
    expect(row.mitreTechniques).toEqual(["T1619"]);
    expect(row.count).toBe(12);
    expect(row.srcIp).toBe(ATTACKER_IP);
    expect(row.timestamp).toBe(iso(T0));
    expect(row.endTimestamp).toBe(iso(T0 + 27_500));
    expect(row.description).toContain(
      `Possible storage container name guessing: 12 different container name(s) that do not exist or are ` +
        `not valid, in 12 request(s), by sas from ${ATTACKER_IP} on ${ACCOUNT}`,
    );
    expect(row.description).toContain("12 within 60 s");
    expect(row.description).toContain("guess-syn-00, guess-syn-01");
    expect(row.description).toContain("(+2 more)");
    expect(JSON.stringify(row)).not.toContain(SAS_SIG);
    expect(JSON.stringify(row)).not.toContain(HASH);
  });

  it("is not read as one more storage request by the bulk-read pass", () => {
    const [row] = parsed(guesses(12));
    const event: ForensicEvent = { ...row, relatedFindingIds: [], sourceScreenshots: [] };
    expect(readCloudRecord(event)).toBeNull();
  });

  it("grades a private caller Medium too, and needs ten names", () => {
    expect(parsed(guesses(10, 1, { CallerIpAddress: "10.0.0.4:4433" }))[0].severity).toBe("Medium");
    expect(parsed(guesses(9, 1))).toHaveLength(0);
  });

  it("names the signed-in requester of an OAuth caller", () => {
    const [row] = parsed(guesses(12, 1, { AuthenticationType: "OAuth", RequesterUpn: "kim@example.com" }));
    expect(row.description).toContain(`by oauth (kim@example.com) from ${ATTACKER_IP}`);
  });

  it.each([
    ["an anonymous caller", { AuthenticationType: "Anonymous" }],
    ["the platform's own calls", { AuthenticationType: "TrustedAccess" }],
    ["the platform's own calls with a SAS", { AuthenticationType: "TrustedAccessSas" }],
    ["a generic 404", { StatusText: "ResourceNotFound" }],
    ["refused requests", { StatusCode: "403", StatusText: "AuthorizationFailure" }],
    ["conflicts", { StatusCode: "409", StatusText: "ContainerBeingDeleted" }],
    ["another bad input on a valid name", { StatusCode: "400", StatusText: "OutOfRangeInput" }],
  ])("gives no row for %s", (_name, over) => {
    expect(parsed(guesses(12, 1, over))).toHaveLength(0);
  });

  it("gives no row for 12 retries of one name, nor for names spread over a longer time", () => {
    expect(parsed(range(12).map((i) => miss(i, "guess-syn-one")))).toHaveLength(0);
    expect(parsed(guesses(12, 7))).toHaveLength(0);
  });

  it("gives no row for missing blobs, in a container or in the root container", () => {
    const blob = { OperationName: "GetBlob", StatusText: "BlobNotFound" };
    expect(parsed(range(12).map((i) => miss(i, `backups-syn/file-${i}.bak`, blob)))).toHaveLength(0);
    const root = { OperationName: "GetBlob" };
    expect(parsed(range(12).map((i) => miss(i, `file-${i}.bak`, root)))).toHaveLength(0);
  });

  it("gives no row for a missing share or queue of another storage service", () => {
    const over = (i: number, service: string): Row => ({
      StatusCode: "400",
      StatusText: "InvalidResourceName",
      OperationName: "GetFile",
      Uri: uriOf(`Bad_Name_${i}/x`, `${ACCOUNT}.${service}.core.windows.net`),
    });
    expect(parsed(range(12).map((i) => miss(i, "", over(i, "file"))))).toHaveLength(0);
    expect(parsed(range(12).map((i) => miss(i, "", over(i, "blob"))))).toHaveLength(1);
  });

  it("does not count a name the log shows to exist, before or after", () => {
    const create = (i: number, status: string, text: string): Row =>
      miss(i + 0.5, nameOf(i), {
        OperationName: "CreateContainer",
        Category: "StorageWrite",
        StatusCode: status,
        StatusText: text,
      });
    const rows = guesses(12, 1);
    expect(parsed([...rows, ...range(12).map((i) => create(i, "201", "Success"))])).toHaveLength(0);
    expect(
      parsed([...range(3).map((i) => create(i, "409", "ContainerAlreadyExists")), ...rows]),
    ).toHaveLength(0);
  });

  it("does not add up two callers or two credentials", () => {
    const split = (over: Row) => range(12).map((i) => miss(i, nameOf(i), i % 2 ? over : {}));
    expect(parsed(split({ CallerIpAddress: "198.51.100.9:4433" }))).toHaveLength(0);
    expect(parsed(split({ AuthenticationHash: "SYNTHCREDHASH02" }))).toHaveLength(0);
  });

  it("counts a two-letter name Azure refuses as out of range", () => {
    const short = miss(10, "hr", { StatusCode: "400", StatusText: "OutOfRangeInput" });
    const [row] = parsed([...guesses(9, 1), short]);
    expect(row.description).toContain("10 different container name(s)");
    expect(row.description).toMatch(/names: .*\bhr\b/);
  });

  it("covers only the requests of the fast part", () => {
    const [row] = parsed([miss(-7200, "slow-syn-a"), ...guesses(12, 1), miss(7200, "slow-syn-b")]);
    expect(row.count).toBe(12);
    expect(row.timestamp).toBe(iso(T0));
    expect(row.description).not.toContain("slow-syn");
  });

  it("keeps attacker text in a name short, on one line and without a signature", () => {
    const bad = "x".repeat(250);
    const over = { StatusCode: "400", StatusText: "InvalidResourceName" };
    const rows = [
      miss(0, `${bad}1`, over),
      miss(0, `${bad}2`, over),
      miss(0, "[note: a]", over),
      ...guesses(7, 1),
    ];
    const [row] = parsed(rows);
    expect(row.description).toContain("10 different container name(s)");
    expect(row.description).not.toMatch(/x{64}/);
    expect(row.description).not.toMatch(/[[\]\n]/);
  });

  it("reads the diagnostic-settings shape", () => {
    const records = range(12).map((i) => ({
      time: iso(T0 + i * 1000),
      resourceId: `/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/${ACCOUNT}/blobServices/default`,
      category: "StorageRead",
      operationName: "GetContainerProperties",
      statusCode: 404,
      statusText: "ContainerNotFound",
      callerIpAddress: `${ATTACKER_IP}:5123`,
      correlationId: `diag-${i}`,
      uri: `https://${ACCOUNT}.blob.core.windows.net/${nameOf(i)}?restype=container`,
      identity: { type: "Account Key", tokenHash: HASH },
      properties: { accountName: ACCOUNT },
    }));
    const rows = guessRows(parseAzureStorageLog(JSON.stringify({ records })).events);
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain(`by account-key from ${ATTACKER_IP} on ${ACCOUNT}`);
  });
});

describe("container name guessing limits (#4160)", () => {
  const counted = (rows: Row[]) => {
    const guess = createStorageNameGuess({ groups: 3, requests: 30, known: 5 });
    for (const row of rows.map(normalizeStorageRecord)) {
      guess.observe(row);
      guess.add(row);
    }
    return guess.rows();
  };

  it("says how many requests were past the caller limit", () => {
    const callers = range(4).map((i) =>
      miss(0, "guess-syn-one", { CallerIpAddress: `10.1.0.${i + 1}:4433` }),
    );
    const [row] = counted(callers);
    expect(row.severity).toBe("Low");
    expect(row.description).toContain("1 request(s) past the limits");
  });

  it("says how many requests were past the limit of one caller", () => {
    const retries = range(30).map((i) => miss(100 + i, "guess-syn-one"));
    const out = counted([...guesses(12, 1), ...retries]);
    expect(out.map((e) => e.severity)).toEqual(["Medium", "Low"]);
    expect(out[1].description).toContain("12 request(s) past the limits");
  });

  it("says when more containers exist than it remembers", () => {
    const live = range(6).map((i) => miss(0, `live-syn-${i}`, { StatusCode: "200", StatusText: "Success" }));
    const [row] = counted([...live, ...guesses(12, 1)]);
    expect(row.severity).toBe("Medium");
    expect(row.description).toContain("only the first 5 existing containers were remembered");
  });
});

describe("container name guessing through the pipeline (#4160)", () => {
  const base = (n: number) => ({
    label: `g-${n}.json`,
    idPrefix: `g${n}`,
    importedAt: "2026-11-03T00:00:00Z",
  });
  const found = miss(-600, nameOf(0), { StatusCode: "200", StatusText: "Success" });

  it("reaches the forensic timeline as Medium; the same file again adds nothing", async () => {
    const t = await tempCase();
    const text = jsonl(guesses(12));
    const state = await t.pipeline.importAzureStorageLog("c1", text, base(1));
    expect(guessRows(state.forensicTimeline).map((e) => e.severity)).toEqual(["Medium"]);
    const again = await t.pipeline.importAzureStorageLog("c1", text, base(2));
    expect(guessRows(again.forensicTimeline)).toHaveLength(1);
    expect(JSON.stringify(again)).not.toContain(SAS_SIG);
  });

  it("keeps two credentials of one caller as two rows", async () => {
    const t = await tempCase();
    const second = range(12).map((i) =>
      miss(3 + i * 2.5, nameOf(i), { AuthenticationHash: "SYNTHCREDHASH02" }),
    );
    const state = await t.pipeline.importAzureStorageLog("c1", jsonl([...guesses(12), ...second]), base(1));
    expect(guessRows(state.forensicTimeline)).toHaveLength(2);
  });

  it("streamed in small batches gives one row", async () => {
    const t = await tempCase();
    const path = join(t.root, "StorageBlobLogs.json.gz");
    await writeFile(path, gzipSync(Buffer.from(jsonl(guesses(12)))));
    const { state } = await t.pipeline.importCloudFile("c1", "azurestoragelog", path, {
      ...base(1),
      batchRecords: 2,
    });
    const rows = guessRows(state.forensicTimeline);
    expect(rows.map((e) => e.severity)).toEqual(["Medium"]);
    expect(rows[0].description).toContain("12 different container name(s)");
  });

  it.each(["whole file", "streamed"])(
    "a record the case already holds still shows that a name exists (%s)",
    async (mode) => {
      const t = await tempCase();
      await t.pipeline.importAzureStorageLog("c1", jsonl([found]), base(1));
      const text = jsonl([found, ...guesses(10, 1)]); // nine names are left without the known one
      if (mode === "whole file") await t.pipeline.importAzureStorageLog("c1", text, base(2));
      else {
        const path = join(t.root, "second.json.gz");
        await writeFile(path, gzipSync(Buffer.from(text)));
        await t.pipeline.importCloudFile("c1", "azurestoragelog", path, { ...base(2), batchRecords: 3 });
      }
      expect(guessRows((await t.stateStore.load("c1")).forensicTimeline)).toHaveLength(0);
    },
  );
});
