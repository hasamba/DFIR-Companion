import { describe, expect, it } from "vitest";
import { writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import { detectImportKind } from "../../src/analysis/importDetect.js";
import { parseAzureStorageLog, isAzureStorageLog } from "../../src/analysis/azureStorageLogImport.js";
import { normalizeStorageRecord } from "../../src/analysis/azureStorageLogRecord.js";
import { azureStorageRecordId } from "../../src/analysis/providerRecordIdentity.js";
import { isStreamKind } from "../../src/analysis/ingest/cloudStreamProviders.js";
import { tempCase } from "../helpers/cloudCollectFakes.js";
import {
  ACCOUNT,
  ATTACKER_IP,
  CONTAINER,
  SAS_SIG,
  blobLogRow,
  jsonl,
  sasBurstRows,
} from "../helpers/storageBlobLogFixtures.js";

// #3709 — Log Analytics StorageBlobLogs rows (flat, PascalCase) are Azure Storage data-plane logs:
// they route to the storage importer, keep one row per operation, and a SAS / key read burst is
// graded up in a caller + container summary row.

const summaries = <T extends { description: string }>(events: T[]): T[] =>
  events.filter((e) => e.description.startsWith("Storage read summary"));

describe("detection (#3709)", () => {
  it("routes StorageBlobLogs JSON lines to the Azure Storage importer, not Azure Activity", () => {
    expect(detectImportKind("StorageBlobLogs.json", jsonl([blobLogRow(), blobLogRow()]))).toBe(
      "azurestoragelog",
    );
  });

  it("still routes a row without Category or Type by its storage fields", () => {
    const row = blobLogRow({ Category: undefined, Type: undefined });
    expect(isAzureStorageLog(JSON.parse(JSON.stringify(row)))).toBe(true);
  });

  it("does not claim an Azure Activity row", () => {
    const activity = {
      operationName: "Microsoft.Storage/storageAccounts/listKeys/action",
      resourceId: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/x",
      caller: "user@example.test",
      correlationId: "c",
    };
    expect(isAzureStorageLog(activity)).toBe(false);
  });

  it("is a stream kind, so a gzipped export is not refused", () => {
    expect(isStreamKind("azurestoragelog")).toBe(true);
  });
});

describe("one event per operation (#3709)", () => {
  it("keeps account, container/blob, operation, auth, caller IP, status and size on the row", () => {
    const r = parseAzureStorageLog(
      jsonl([
        blobLogRow(),
        blobLogRow({
          OperationName: "PutBlob",
          Category: "StorageWrite",
          CorrelationId: "w-1",
          Uri: `https://${ACCOUNT}.blob.core.windows.net/${CONTAINER}/upload.bin`,
          AuthenticationType: "AccountKey",
        }),
        blobLogRow({
          OperationName: "ListBlobs",
          CorrelationId: "l-1",
          Uri: `https://${ACCOUNT}.blob.core.windows.net/${CONTAINER}?restype=container&comp=list&sig=${SAS_SIG}`,
        }),
      ]),
    );
    expect(r.total).toBe(3);
    const ops = r.events.filter((e) => !/^Storage (?:read summary|account-key use)/.test(e.description));
    expect(ops).toHaveLength(3);
    const read = ops.find((e) => /GetBlob/.test(e.description))!;
    expect(read.description).toContain(`${ACCOUNT}/${CONTAINER}/payroll_2026-11.csv`);
    expect(read.description).toContain("via sas");
    expect(read.description).toContain(ATTACKER_IP);
    expect(read.description).toMatch(/1048576 bytes/);
    expect(read.description).toMatch(/AzCopy/);
    expect(read.canonical?.cloud?.resource).toBe(`${ACCOUNT}/${CONTAINER}/payroll_2026-11.csv`);
    expect(read.canonical?.event.action).toBe("get blob");
    expect(ops.find((e) => /PutBlob/.test(e.description))?.description).toContain("via account-key");
    expect(r.iocs).toContainEqual({ type: "ip", value: ATTACKER_IP });
  });

  it("derives the category from the operation when the row has none", () => {
    const r = parseAzureStorageLog(jsonl([blobLogRow({ Category: undefined })]));
    expect(r.events.some((e) => /GetBlob \(StorageRead\)/.test(e.description))).toBe(true);
  });

  it("never keeps a SAS signature anywhere in the result", () => {
    const rows = [
      ...sasBurstRows(),
      blobLogRow({ UserAgentHeader: `curl/8 ?sig=${SAS_SIG}`, CorrelationId: "ua-1" }),
      blobLogRow({
        UserAgentHeader: `tool sig=${SAS_SIG}`,
        CorrelationId: "ua-2",
        StatusCode: "403",
        StatusText: `bad sig=${SAS_SIG}`,
      }),
    ];
    const r = parseAzureStorageLog(jsonl(rows));
    expect(JSON.stringify(r)).not.toContain(SAS_SIG);
  });

  it("keeps the pre-#3709 ledger id of a diagnostic-settings record (Codex review)", () => {
    const diag = {
      time: "2026-11-02T10:00:00Z",
      category: "StorageRead",
      operationName: "GetBlob",
      correlationId: "c-9",
      identity: { type: "SAS" },
      properties: { accountName: ACCOUNT },
    };
    expect(azureStorageRecordId(normalizeStorageRecord(diag))).toBe("|c-9|GetBlob|2026-11-02T10:00:00Z");
  });

  it("gives a flat row a stable ledger id from account, request id, operation and time", () => {
    const id = azureStorageRecordId(normalizeStorageRecord(blobLogRow()));
    expect(id).toContain("00000000-0000-4000-a000-000000000001");
    expect(id).toContain("GetBlob");
    expect(id).toContain(ACCOUNT);
  });
});

describe("read summaries and grading (#3709)", () => {
  it("six SAS downloads in two seconds from one caller → one High summary with count and bytes", () => {
    const r = parseAzureStorageLog(jsonl(sasBurstRows()));
    const s = summaries(r.events);
    expect(s).toHaveLength(1);
    expect(s[0].severity).toBe("High");
    expect(s[0].mitreTechniques).toContain("T1530");
    expect(s[0].description).toContain("6 blob download(s)");
    expect(s[0].description).toContain(ATTACKER_IP);
    expect(s[0].description).toContain(`${ACCOUNT}/${CONTAINER}`);
    expect(s[0].description).toContain("hr_db.bak");
    expect(s[0].description).toMatch(/12000015 bytes/);
    expect(s[0].description).toMatch(/6 within 60 s/);
  });

  it("one SAS download from a public caller is a Medium summary", () => {
    const s = summaries(parseAzureStorageLog(jsonl([blobLogRow()])).events);
    expect(s).toHaveLength(1);
    expect(s[0].severity).toBe("Medium");
  });

  it("large total bytes from a public key caller is High", () => {
    const rows = [0, 1].map((i) =>
      blobLogRow({
        AuthenticationType: "AccountKey",
        CorrelationId: `big-${i}`,
        TimeGenerated: `2026-11-02T1${i}:00:00Z`,
        Uri: `https://${ACCOUNT}.blob.core.windows.net/${CONTAINER}/disk${i}.vhd`,
        ResponseBodySize: 400 * 1024 * 1024,
      }),
    );
    expect(summaries(parseAzureStorageLog(jsonl(rows)).events)[0].severity).toBe("High");
  });

  it("a private-network key reader (a backup job) stays Low, even in a burst", () => {
    const rows = sasBurstRows().map((r) => ({
      ...r,
      AuthenticationType: "AccountKey",
      CallerIpAddress: "10.0.0.4:4433",
    }));
    const s = summaries(parseAzureStorageLog(jsonl(rows)).events);
    expect(s).toHaveLength(1);
    expect(s[0].severity).toBe("Low");
  });

  it("OAuth reads are not summarized as credential reads", () => {
    const rows = sasBurstRows().map((r) => ({ ...r, AuthenticationType: "OAuth" }));
    expect(summaries(parseAzureStorageLog(jsonl(rows)).events)).toHaveLength(0);
  });

  it("list operations and failed reads do not count toward the download burst", () => {
    const rows = sasBurstRows().map((r, i) =>
      i < 3
        ? { ...r, OperationName: "ListBlobs" }
        : { ...r, StatusCode: "403", StatusText: "AuthorizationFailure" },
    );
    const s = summaries(parseAzureStorageLog(jsonl(rows)).events);
    expect(s).toHaveLength(1);
    expect(s[0].severity).toBe("Medium");
    expect(s[0].description).toContain("0 blob download(s)");
    expect(s[0].description).toContain("3 list call(s)");
  });

  it("re-reading blobs read hours earlier, all within 60 s, is still a burst (Codex review)", () => {
    const early = sasBurstRows()
      .slice(0, 5)
      .map((r, i) => ({ ...r, TimeGenerated: `2026-11-02T0${i + 1}:00:00Z`, CorrelationId: `early-${i}` }));
    const late = sasBurstRows()
      .slice(0, 5)
      .map((r, i) => ({ ...r, TimeGenerated: `2026-11-02T09:00:0${i}Z`, CorrelationId: `late-${i}` }));
    const s = summaries(parseAzureStorageLog(jsonl([...early, ...late])).events);
    expect(s[0].severity).toBe("High");
    expect(s[0].description).toMatch(/5 within 60 s/);
  });

  it("the summary is not read by the per-request bulk-read pass as another request", async () => {
    const { readCloudRecord } = await import("../../src/analysis/cloudBulkRead.js");
    const s = summaries(parseAzureStorageLog(jsonl(sasBurstRows())).events)[0];
    expect(readCloudRecord({ ...s, id: "x" } as never)).toBeNull();
  });
});

describe("through the pipeline (#3709)", () => {
  const base = (n: number) => ({
    label: `sbl-${n}.json`,
    idPrefix: `sbl${n}`,
    importedAt: "2026-11-03T00:00:00Z",
  });

  it("whole-file: the burst reaches the forensic timeline as High; a re-import adds nothing", async () => {
    const t = await tempCase();
    const state = await t.pipeline.importAzureStorageLog("c1", jsonl(sasBurstRows()), base(1));
    const s = summaries(state.forensicTimeline);
    expect(s).toHaveLength(1);
    expect(s[0].severity).toBe("High");
    expect(state.forensicTimeline.filter((e) => /GetBlob/.test(e.description)).length).toBeGreaterThan(0);
    expect(state.iocs.some((i) => i.value === ATTACKER_IP)).toBe(true);
    const again = await t.pipeline.importAzureStorageLog("c1", jsonl(sasBurstRows()), base(2));
    expect(summaries(again.forensicTimeline)).toHaveLength(1);
    expect(JSON.stringify(again)).not.toContain(SAS_SIG);
  });

  it("streamed gzip: the same High summary from every batch", async () => {
    const t = await tempCase();
    const path = join(t.root, "StorageBlobLogs.json.gz");
    await writeFile(path, gzipSync(Buffer.from(jsonl(sasBurstRows()))));
    const { state, disclosure } = await t.pipeline.importCloudFile("c1", "azurestoragelog", path, {
      ...base(1),
      batchRecords: 2,
    });
    expect(disclosure.records).toBe(6);
    const s = summaries(state.forensicTimeline);
    expect(s).toHaveLength(1);
    expect(s[0].severity).toBe("High");
    expect(s[0].description).toContain("6 blob download(s)");
    expect(JSON.stringify(state)).not.toContain(SAS_SIG);
  });
});
