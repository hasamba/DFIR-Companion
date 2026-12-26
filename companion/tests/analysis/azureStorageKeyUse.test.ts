import { describe, expect, it } from "vitest";
import { writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import { parseAzureStorageLog } from "../../src/analysis/azureStorageLogImport.js";
import {
  STORAGE_KEY_BUCKETS_MAX,
  STORAGE_KEY_LISTING_TIMES_MAX,
} from "../../src/analysis/canonicalStorageKeyUse.js";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { tempCase, type TempCase } from "../helpers/cloudCollectFakes.js";
import { ACCOUNT, CONTAINER, blobLogRow, jsonl } from "../helpers/storageBlobLogFixtures.js";

// #4155 — the "Storage key listed" row counts reads, writes and deletes apart, from every record.

const T0 = Date.parse("2026-11-02T09:00:00Z");
const SEC = 1000;
const HOUR = 3_600_000;
const iso = (time: number): string => new Date(time).toISOString();
const CATEGORY = {
  GetBlob: "StorageRead",
  ListBlobs: "StorageRead",
  GetContainerProperties: "StorageRead",
  PutBlob: "StorageWrite",
  DeleteBlob: "StorageDelete",
};
type Op = keyof typeof CATEGORY;

let seq = 0;
const op = (time: number, name: Op, over: Record<string, unknown> = {}) =>
  blobLogRow({
    TimeGenerated: iso(time),
    OperationName: name,
    Category: CATEGORY[name],
    AuthenticationType: "AccountKey",
    CorrelationId: `op-${++seq}`,
    CallerIpAddress: "10.0.0.4:4433",
    Uri: `https://${ACCOUNT}.blob.core.windows.net/${CONTAINER}/item-${seq}.bin`,
    ...over,
  });
const listing = (time: number, caller = `ops-${++seq}@example.test`) => ({
  operationName: "Microsoft.Storage/storageAccounts/listKeys/action",
  resourceId: `/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/${ACCOUNT}`,
  caller,
  callerIpAddress: "198.51.100.4",
  eventTimestamp: iso(time),
  status: "Succeeded",
  correlationId: `list-${++seq}`,
});
const mixed = () =>
  Array.from({ length: 100 }, (_, i) => op(T0 + 60 * SEC + i * SEC, i % 10 ? "PutBlob" : "GetBlob"));

const base = (n: number) => ({ label: `f-${n}.json`, idPrefix: `p${n}`, importedAt: "2026-11-03T00:00:00Z" });
const keys = (t: TempCase, n: number, ...times: number[]) =>
  activity(
    t,
    n,
    times.map((time) => listing(time)),
  );
const activity = (t: TempCase, n: number, rows: Record<string, unknown>[]) =>
  t.pipeline.importCloudActivity("c1", jsonl(rows), base(n));
const log = (t: TempCase, n: number, rows: Record<string, unknown>[], maxEvents?: number) =>
  t.pipeline.importAzureStorageLog("c1", jsonl(rows), {
    ...base(n),
    ...(maxEvents ? { azureStorageLog: { maxEvents } } : {}),
  });
const joins = (s: { forensicTimeline: ForensicEvent[] }) =>
  s.forensicTimeline.filter((e) => e.description.startsWith("Storage key listed"));
const TEN_NINETY = "10 account-key-authenticated read(s), 90 write(s) and 0 delete(s)";

describe("storage key listing: reads, writes and deletes apart (#4155)", () => {
  it.each([1000, 40, 5])("10 reads and 90 writes at a row limit of %i", async (max) => {
    const t = await tempCase();
    await keys(t, 1, T0);
    const [row] = joins(await log(t, 2, mixed(), max));
    expect(row.description).toContain(TEN_NINETY);
    expect(row.description).toContain("never proof the same actor used the listed key");
    expect(row.severity).toBe("Medium");
  });

  it.each([
    ["with super-timeline room", ""],
    ["with none", "5"],
  ])("streamed, %s, in both upload orders", async (_name, room) => {
    if (room) process.env.DFIR_SUPERTIMELINE_MAX = room;
    try {
      for (const listingFirst of [true, false]) {
        const t = await tempCase();
        const path = join(t.root, "s.json.gz");
        await writeFile(path, gzipSync(Buffer.from(jsonl(mixed()))));
        if (listingFirst) await keys(t, 1, T0);
        await t.pipeline.importCloudFile("c1", "azurestoragelog", path, { ...base(2), batchRecords: 30 });
        if (!listingFirst) await keys(t, 1, T0);
        expect(joins(await t.stateStore.load("c1"))[0].description).toContain(TEN_NINETY);
      }
    } finally {
      delete process.env.DFIR_SUPERTIMELINE_MAX;
    }
  });

  it("keeps the numbers after the Info rows are demoted and another file is imported", async () => {
    const t = await tempCase();
    await keys(t, 1, T0);
    const s = await log(t, 2, mixed());
    await t.stateStore.save({
      ...s,
      forensicTimeline: s.forensicTimeline.filter((e) => e.severity !== "Info"),
    });
    const other = { ...listing(T0 + HOUR), operationName: "Microsoft.Compute/virtualMachines/start/action" };
    const after = await t.pipeline.importCloudActivity("c1", jsonl([other]), base(3));
    expect(joins(after)[0].description).toContain(TEN_NINETY);
  });

  it("counts by time: nothing before the listing, nothing past 24 hours, repeats included", async () => {
    const t = await tempCase();
    await keys(t, 1, T0);
    const same = { Uri: `https://${ACCOUNT}.blob.core.windows.net/${CONTAINER}` };
    const s = await log(t, 2, [
      op(T0 - 5 * SEC, "PutBlob"),
      op(T0 + HOUR, "ListBlobs", same),
      op(T0 + 2 * HOUR, "GetContainerProperties", same),
      op(T0 + 30 * HOUR, "ListBlobs", same),
      op(T0 + 3 * HOUR, "DeleteBlob"),
    ]);
    expect(joins(s)[0].description).toContain(
      "2 account-key-authenticated read(s), 0 write(s) and 1 delete(s)",
    );
    expect(joins(s)[0].description).not.toContain("only from");
  });

  it("gives each listing its own operations and names the next listing", async () => {
    const t = await tempCase();
    await keys(t, 1, T0, T0 + HOUR);
    const s = await log(t, 2, [op(T0 + SEC, "GetBlob"), op(T0 + HOUR + SEC, "DeleteBlob")]);
    const rows = joins(s).map((e) => e.description);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toContain("1 account-key-authenticated read(s), 0 write(s) and 0 delete(s)");
    expect(rows[0]).toContain(`before the next key listing at ${iso(T0 + HOUR)}`);
    expect(rows[1]).toContain("0 account-key-authenticated read(s), 0 write(s) and 1 delete(s)");
  });

  it("adds two log files together, and a repeated export only once", async () => {
    const t = await tempCase();
    await keys(t, 1, T0);
    const one = [op(T0 + SEC, "GetBlob"), op(T0 + 2 * SEC, "PutBlob")];
    await log(t, 2, one);
    const s = await log(t, 3, [...one, op(T0 + 3 * SEC, "PutBlob")]);
    expect(joins(s)[0].description).toContain(
      "1 account-key-authenticated read(s), 2 write(s) and 0 delete(s)",
    );
  });

  it("adds the read, write and delete files of one hour that start at the same moment", async () => {
    const t = await tempCase();
    await keys(t, 1, T0);
    await log(t, 2, [op(T0 + SEC, "GetBlob")]);
    await log(t, 3, [op(T0 + SEC, "PutBlob"), op(T0 + SEC, "PutBlob")]);
    const s = await log(t, 4, [op(T0 + SEC, "DeleteBlob")]);
    expect(joins(s)[0].description).toContain(
      "1 account-key-authenticated read(s), 2 write(s) and 1 delete(s)",
    );
  });

  it("says when the log covers only a part of the window, and when a record has no time", async () => {
    const t = await tempCase();
    await keys(t, 1, T0);
    const s = await log(t, 2, [op(T0 + SEC, "GetBlob"), op(T0, "PutBlob", { TimeGenerated: "unknown" })]);
    expect(joins(s)[0].description).toContain(
      `the imports that hold these operations cover this account only from ${iso(T0 + SEC)}`,
    );
    expect(joins(s)[0].description).toContain("1 operation(s) with no readable time are not counted");
  });

  it("does not count refused, SAS or OAuth operations", () => {
    const r = parseAzureStorageLog(
      jsonl([
        op(T0, "PutBlob", { StatusCode: "403" }),
        op(T0, "GetBlob", { AuthenticationType: "SAS" }),
        op(T0, "GetBlob", { AuthenticationType: "OAuth" }),
      ]),
    );
    expect(r.events.some((e) => e.description.startsWith("Storage account-key use"))).toBe(false);
  });

  it("keeps a busy account's row bounded without losing an operation", () => {
    const rows = Array.from({ length: 6000 }, (_, i) => op(T0 + i * 7 * SEC, i % 3 ? "PutBlob" : "GetBlob"));
    const use = parseAzureStorageLog(jsonl(rows)).events.find((e) => e.canonical?.storageKeyUse)!;
    const block = use.canonical!.storageKeyUse!;
    expect(block.buckets.length).toBeLessThanOrEqual(STORAGE_KEY_BUCKETS_MAX);
    expect(block.buckets.reduce((n, b) => n + b[1], 0)).toBe(2000);
    expect(block.buckets.reduce((n, b) => n + b[2], 0)).toBe(4000);
    expect(use.severity).toBe("Low");
    expect(JSON.stringify(block).length).toBeLessThan(40_000);
  });

  it("gives a range when a busy account's wide time bucket crosses the edge of the window", async () => {
    const t = await tempCase();
    await keys(t, 1, T0);
    const rows = Array.from({ length: 6000 }, (_, i) => op(T0 - 3000 * SEC + i * SEC, "PutBlob"));
    const text = joins(await log(t, 2, rows))[0].description;
    const [, low, high] = /(\d+)–(\d+) write/.exec(text)!.map(Number);
    expect(low).toBeLessThanOrEqual(2999);
    expect(high).toBeGreaterThanOrEqual(2999);
    expect(high - low).toBeLessThanOrEqual(10);
  });
});

// #4175 — one caller's listings in one file share one row, and each of them opens its own window.
describe("storage key listed more than once by one caller (#4175)", () => {
  const OPS = "ops@example.test";
  const MIN = 60 * SEC;
  const sec = (time: number): string => iso(time).replace(".000Z", "Z");
  const by = (caller: string, ...times: number[]) => times.map((time) => listing(time, caller));
  const listed = (s: { forensicTimeline: ForensicEvent[] }) =>
    s.forensicTimeline.filter((e) => e.canonical?.event.type === "storage-key-list");
  /** The [low, high] of the row's reads, writes and deletes. */
  const counts = (e: ForensicEvent): [number, number][] =>
    [...e.description.matchAll(/(\d+)(?:–(\d+))? (?:account-key\S* read|write|delete)\(s\)/g)].map((m) => [
      Number(m[1]),
      Number(m[2] ?? m[1]),
    ]);
  const exact = (...n: number[]) => n.map((v) => [v, v]);

  it("counts use after the second listing only", async () => {
    const t = await tempCase();
    await activity(t, 1, by(OPS, T0, T0 + 72 * HOUR));
    const s = await log(t, 2, [op(T0 + 73 * HOUR, "GetBlob"), op(T0 + 74 * HOUR, "PutBlob")]);
    expect(listed(s)).toHaveLength(1);
    const rows = joins(s);
    expect(rows).toHaveLength(1);
    expect(counts(rows[0])).toEqual(exact(1, 1, 0));
    expect(rows[0].description).toContain(`more than once, ${sec(T0)} to ${sec(T0 + 72 * HOUR)}`);
    expect(rows[0].description).toContain("never proof the same actor used the listed key");
    expect(rows[0].severity).toBe("Medium");
  });

  it("counts only the operations inside a window of one of the listings", async () => {
    const t = await tempCase();
    await activity(t, 1, by(OPS, T0, T0 + 72 * HOUR));
    const at = [-1, 1, 30, 73, 74, 97].map((h) => op(T0 + h * HOUR, "GetBlob"));
    const [row] = joins(await log(t, 2, at));
    expect(counts(row)).toEqual(exact(3, 0, 0));
    expect(row.count).toBe(3);
  });

  it("counts use after the middle one of three listings", async () => {
    const t = await tempCase();
    await activity(t, 1, by(OPS, T0, T0 + 48 * HOUR, T0 + 96 * HOUR));
    const s = await log(t, 2, [op(T0 + 49 * HOUR, "DeleteBlob"), op(T0 + 80 * HOUR, "DeleteBlob")]);
    expect(joins(s).map(counts)).toEqual([exact(0, 0, 1)]);
  });

  it("keeps the words of one listing for the two records of one call", async () => {
    const t = await tempCase();
    const [started, succeeded] = by(OPS, T0, T0 + SEC);
    await activity(t, 1, [{ ...started, status: "Started" }, succeeded]);
    const rows = joins(await log(t, 2, [op(T0 + HOUR, "GetBlob")]));
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain(`Storage key listed for ${ACCOUNT} at ${iso(T0)}; 1 account-key`);
    expect(rows[0].description).toContain("within 24h after —");
  });

  it("gives each operation to the nearest earlier listing when two callers take turns", async () => {
    const t = await tempCase();
    const other = "backup@example.test";
    await activity(t, 1, [...by(OPS, T0, T0 + 4 * HOUR), ...by(other, T0 + 2 * HOUR, T0 + 6 * HOUR)]);
    const s = await log(t, 2, [
      op(T0 + HOUR, "GetBlob"),
      op(T0 + 3 * HOUR, "PutBlob"),
      op(T0 + 5 * HOUR, "GetBlob"),
      op(T0 + 7 * HOUR, "PutBlob"),
      op(T0 + 8 * HOUR, "DeleteBlob"),
    ]);
    const rows = joins(s);
    expect(rows.map(counts)).toEqual([exact(2, 0, 0), exact(0, 2, 1)]);
    expect(rows[0].description).toContain("or before the next listing on another row");
  });

  it("gives the same numbers in both upload orders, and after a later import", async () => {
    for (const listingFirst of [true, false]) {
      const t = await tempCase();
      const steps = [
        () => activity(t, 1, by(OPS, T0, T0 + 48 * HOUR, T0 + 96 * HOUR)),
        () => log(t, 2, [op(T0 + 49 * HOUR, "PutBlob"), op(T0 + 97 * HOUR, "GetBlob")]),
      ];
      for (const step of listingFirst ? steps : steps.reverse()) await step();
      const s = await t.stateStore.load("c1");
      expect(joins(s).map(counts)).toEqual([exact(1, 1, 0)]);
      await t.stateStore.save({
        ...s,
        forensicTimeline: s.forensicTimeline.filter((e) => e.severity !== "Info"),
      });
      const other = { ...listing(T0), operationName: "Microsoft.Compute/virtualMachines/start/action" };
      expect(joins(await activity(t, 3, [other])).map(counts)).toEqual([exact(1, 1, 0)]);
    }
  });

  it("keeps the listings of both exports when the same days were exported in two formats", async () => {
    const days = [0, 48, 96, 144].map((h) => T0 + h * HOUR);
    const workspace = (row: ReturnType<typeof listing>) => ({
      TimeGenerated: row.eventTimestamp,
      OperationNameValue: row.operationName,
      ResourceId: row.resourceId,
      Caller: row.caller,
      CallerIpAddress: row.callerIpAddress,
      ActivityStatusValue: "Success",
      CorrelationId: row.correlationId,
      Type: "AzureActivity",
    });
    const files = [by(OPS, ...days.slice(0, 2)), by(OPS, ...days).map(workspace)];
    for (const order of [files, [...files].reverse()]) {
      const t = await tempCase();
      await activity(t, 1, order[0]);
      const both = await activity(t, 2, order[1]);
      expect(listed(both).map((e) => e.canonical?.storageKeyListings?.times)).toEqual([days]);
      expect(joins(await log(t, 3, [op(T0 + 97 * HOUR, "GetBlob")])).map(counts)).toEqual([exact(1, 0, 0)]);
    }
  });

  it("keeps one bounded row and the exact number for a service that lists every 5 minutes", async () => {
    const t = await tempCase();
    const times = Array.from({ length: 2880 }, (_, i) => T0 + i * 5 * MIN);
    await activity(t, 1, by(OPS, ...times));
    const s = await log(
      t,
      2,
      Array.from({ length: 270 }, (_, i) => op(T0 + i * HOUR + 7 * SEC, "GetBlob")),
    );
    const [row] = listed(s);
    expect(listed(s)).toHaveLength(1);
    const kept = row.canonical!.storageKeyListings!.times;
    expect(kept.length).toBeLessThanOrEqual(STORAGE_KEY_LISTING_TIMES_MAX);
    expect([kept[0], kept.at(-1)]).toEqual([times[0], times.at(-1)]);
    // The last listing is at +239 h 55 min, so its window ends before the operation of hour 264.
    expect(joins(s).map(counts)).toEqual([exact(264, 0, 0)]);
  });

  it("loses and repeats no operation when a person lists once among a service's many listings", async () => {
    const t = await tempCase();
    const service = Array.from({ length: 1500 }, (_, i) => T0 + i * 10 * MIN);
    await activity(t, 1, [...by(OPS, ...service), ...by("person@example.test", T0 + 100 * HOUR + 3 * MIN)]);
    const s = await log(
      t,
      2,
      Array.from({ length: 500 }, (_, i) => op(T0 + i * 30 * MIN + SEC, "GetBlob")),
    );
    expect(joins(s).reduce((n, e) => n + (e.count ?? 0), 0)).toBe(500);
  });

  it("says that SAS operations are not in the numbers, with every note present and nothing cut", async () => {
    const t = await tempCase();
    await activity(t, 1, [...by(OPS, T0, T0 + 48 * HOUR), ...by("b@example.test", T0 + 10 * HOUR)]);
    const s = await log(t, 2, [op(T0 + HOUR, "GetBlob"), op(T0, "PutBlob", { TimeGenerated: "unknown" })]);
    const [row] = joins(s);
    expect(row.description).toContain(
      "Operations signed with a SAS are not counted here; SAS reads are in the read summaries, by caller address.",
    );
    expect(row.description).toMatch(/\[1 operation\(s\) with no readable time are not counted\]$/);
  });

  it("says it on the row of a single listing too", async () => {
    const t = await tempCase();
    await keys(t, 1, T0);
    const s = await log(t, 2, [
      op(T0 + HOUR, "GetBlob"),
      op(T0 + HOUR, "GetBlob", { AuthenticationType: "SAS" }),
    ]);
    expect(counts(joins(s)[0])).toEqual(exact(1, 0, 0));
    expect(joins(s)[0].description).toContain("Operations signed with a SAS are not counted here");
  });

  it("keeps the three counts in the shortened text the AI reads, for the longest account name", async () => {
    const t = await tempCase();
    const name = "stsynbackupsarchive00001";
    const resourceId = listing(T0).resourceId.replace(ACCOUNT, name);
    await activity(
      t,
      1,
      by(OPS, T0, T0 + 72 * HOUR).map((r) => ({ ...r, resourceId })),
    );
    const ops = Array.from({ length: 1500 }, (_, i) =>
      op(T0 + 73 * HOUR + i * 20 * SEC, i % 3 ? "PutBlob" : "GetBlob", { AccountName: name }),
    );
    const [row] = joins(await log(t, 2, ops));
    const text = promptDescription(row.description);
    expect(text.length).toBeLessThan(row.description.length);
    expect(counts({ ...row, description: text })).toEqual(counts(row));
    expect(counts(row)).toEqual(exact(500, 1000, 0));
  });
});

// #4224 — a refused listing opens no window, and an operation is counted on one row only.
describe("refused key listings, and operations that move to a nearer listing (#4224)", () => {
  type Listing = Record<string, unknown>;
  const OPS = "ops@example.test";
  /** The begin and end record of one call. */
  const call = (time: number, begin: string, end: string, caller = OPS): Listing[] => {
    const record = listing(time, caller);
    return [
      { ...record, status: begin },
      { ...record, status: end, eventTimestamp: iso(time + SEC) },
    ];
  };
  const refused = (time: number) => call(time, "Started", "Failed");
  const workspace = (row: Listing): Listing => ({
    TimeGenerated: row.eventTimestamp,
    OperationNameValue: row.operationName,
    ResourceId: row.resourceId,
    Caller: row.caller,
    CallerIpAddress: row.callerIpAddress,
    ActivityStatusValue: row.status,
    CorrelationId: row.correlationId,
    Type: "AzureActivity",
  });
  const listed = (s: { forensicTimeline: ForensicEvent[] }) =>
    s.forensicTimeline.filter((e) => e.canonical?.event.type === "storage-key-list");
  const loaded = async (t: TempCase, how: string, rows: Listing[]) => {
    if (how === "whole") return activity(t, 1, rows);
    const path = join(t.root, "activity.json");
    await writeFile(path, jsonl(rows));
    // One record per batch: the begin record is mapped before the batch of its end record.
    await t.pipeline.importCloudFile("c1", "cloud", path, { ...base(1), batchRecords: 1 });
    return t.stateStore.load("c1");
  };

  describe.each(["whole", "streamed"])("%s file", (how) => {
    it.each([
      ["REST words", refused(T0)],
      ["REST words, newest first", refused(T0).reverse()],
      ["Log Analytics words", call(T0, "Start", "Failure").map(workspace)],
    ])("gives no row for a refused listing: %s", async (_name, rows) => {
      const t = await tempCase();
      const before = listed(await loaded(t, how, rows));
      expect(before.map((e) => e.canonical?.event.outcome)).toEqual(["failure", "failure"]);
      expect(before.map((e) => e.severity)).toEqual(["High", "High"]);
      expect(before.filter((e) => e.description.endsWith("[this call failed]"))).toHaveLength(1);
      expect(joins(await log(t, 2, [op(T0 + HOUR, "GetBlob")]))).toEqual([]);
    });

    it("counts from the successful listing only when an earlier one was refused", async () => {
      const t = await tempCase();
      const worked = T0 + 30 * HOUR;
      await loaded(t, how, [...refused(T0), listing(worked, OPS)]);
      const s = await log(t, 2, [op(T0 + HOUR, "GetBlob"), op(worked + HOUR, "GetBlob")]);
      const rows = joins(s);
      expect(rows.map((e) => [Date.parse(e.timestamp), e.count])).toEqual([[worked, 1]]);
      expect(rows[0].description).not.toContain("more than once");
    });

    it("keeps the row of a call that worked, and of a call that failed and then worked", async () => {
      for (const rows of [
        call(T0, "Started", "Succeeded"),
        [...refused(T0), listing(T0 + 2 * SEC, OPS)].map((r) => ({ ...r, correlationId: "retry-1" })),
      ]) {
        const t = await tempCase();
        const all = listed(await loaded(t, how, rows));
        expect(all.some((e) => e.description.includes("[this call failed]"))).toBe(false);
        const found = joins(await log(t, 2, [op(T0 + HOUR, "GetBlob")]));
        expect(found).toHaveLength(1);
        expect(found[0].description).toContain("1 account-key-authenticated read(s)");
      }
    });
  });

  it("moves all operations to a nearer listing of a later import and removes the empty row", async () => {
    const t = await tempCase();
    await activity(t, 1, [listing(T0)]);
    const before = joins(await log(t, 2, [op(T0 + 2 * HOUR, "GetBlob"), op(T0 + 3 * HOUR, "PutBlob")]));
    expect(before.map((e) => e.count)).toEqual([2]);
    const after = joins(await activity(t, 3, [listing(T0 + HOUR)]));
    expect(after.map((e) => [Date.parse(e.timestamp), e.count])).toEqual([[T0 + HOUR, 2]]);
  });

  it("keeps both rows when a nearer listing takes some of the operations", async () => {
    const t = await tempCase();
    await activity(t, 1, [listing(T0)]);
    await log(t, 2, [op(T0 + HOUR, "GetBlob"), op(T0 + 3 * HOUR, "PutBlob")]);
    const after = joins(await activity(t, 3, [listing(T0 + 2 * HOUR)]));
    expect(after.map((e) => e.count)).toEqual([1, 1]);
  });

  // #4240 — the older row covers two days, and the nearer listing is on the second one.
  it.each([
    ["removes the older row when all operations move", [50, 51], [[49, 2]]],
    [
      "keeps both rows when one operation stays",
      [1, 50],
      [
        [0, 1],
        [49, 1],
      ],
    ],
  ])("counts an operation once after listings on two days: %s", async (_name, hours, expected) => {
    const t = await tempCase();
    await activity(t, 1, [listing(T0, OPS), listing(T0 + 48 * HOUR, OPS)]);
    const before = joins(
      await log(
        t,
        2,
        hours.map((h) => op(T0 + h * HOUR + SEC, "GetBlob")),
      ),
    );
    expect(before.map((e) => e.count)).toEqual([2]);
    const after = joins(await activity(t, 3, [listing(T0 + 49 * HOUR)]));
    expect(after.map((e) => [(Date.parse(e.timestamp) - T0) / HOUR, e.count])).toEqual(expected);
  });
});
