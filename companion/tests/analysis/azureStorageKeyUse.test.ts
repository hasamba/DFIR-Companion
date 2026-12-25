import { describe, expect, it } from "vitest";
import { writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import { parseAzureStorageLog } from "../../src/analysis/azureStorageLogImport.js";
import { STORAGE_KEY_BUCKETS_MAX } from "../../src/analysis/canonicalStorageKeyUse.js";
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
const listing = (time: number) => ({
  operationName: "Microsoft.Storage/storageAccounts/listKeys/action",
  resourceId: `/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/${ACCOUNT}`,
  caller: `ops-${++seq}@example.test`,
  callerIpAddress: "198.51.100.4",
  eventTimestamp: iso(time),
  status: "Succeeded",
  correlationId: `list-${seq}`,
});
const mixed = () =>
  Array.from({ length: 100 }, (_, i) => op(T0 + 60 * SEC + i * SEC, i % 10 ? "PutBlob" : "GetBlob"));

const base = (n: number) => ({ label: `f-${n}.json`, idPrefix: `p${n}`, importedAt: "2026-11-03T00:00:00Z" });
const keys = (t: TempCase, n: number, ...times: number[]) =>
  t.pipeline.importCloudActivity("c1", jsonl(times.map(listing)), base(n));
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
