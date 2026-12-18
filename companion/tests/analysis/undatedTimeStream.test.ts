import { describe, expect, it } from "vitest";
import { writeFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import { tempCase } from "../helpers/cloudCollectFakes.js";
import { blobLogRow, jsonl as storageJsonl } from "../helpers/storageBlobLogFixtures.js";
import { G, mgal, jsonl as graphJsonl } from "../helpers/graphActivityFixtures.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";

// #3806 part 1: a streamed (gzipped) import empties an unreadable record time, as the whole-file path
// does (#3783), and its import note now counts those records too. Synthetic values only.

const CLAUSE = "1 record(s) with an unreadable time, kept undated";
const opts = {
  label: "undated-stream",
  idPrefix: "us1",
  importedAt: "2026-11-03T00:00:00Z",
  batchRecords: 2,
};

const importNote = (state: InvestigationState, source: string): string =>
  state.timeline.map((t) => t.description).find((d) => d.startsWith(`${source} import`)) ?? "";

async function streamed(kind: string, name: string, text: string) {
  const t = await tempCase();
  const path = join(t.root, name);
  await writeFile(path, gzipSync(Buffer.from(text)));
  return t.pipeline.importCloudFile("c1", kind as never, path, opts);
}

describe("streamed imports count records kept undated (#3806)", () => {
  it("Azure Storage logs", async () => {
    const rows = [
      blobLogRow({ TimeGenerated: "yesterday-ish", CorrelationId: "00000000-0000-4000-a000-000000000201" }),
      blobLogRow({ CorrelationId: "00000000-0000-4000-a000-000000000202" }),
      blobLogRow({ CorrelationId: "00000000-0000-4000-a000-000000000203", OperationName: "PutBlob" }),
    ];
    const { state } = await streamed("azurestoragelog", "StorageBlobLogs.json.gz", storageJsonl(rows));
    expect(importNote(state, "Azure Storage Logs")).toContain(CLAUSE);
  });

  it("Microsoft Graph activity logs", async () => {
    const rows = [
      mgal({ n: 1, method: "POST", uri: `${G}/applications/x/addPassword`, time: "yesterday-ish" }),
      mgal({ n: 2 }),
      mgal({ n: 3, method: "POST", uri: `${G}/applications/y/addPassword` }),
    ];
    const { state } = await streamed("graph", "MicrosoftGraphActivityLogs.json.gz", graphJsonl(rows));
    expect(importNote(state, "Microsoft Graph activity")).toContain(CLAUSE);
  });

  it("AWS CloudTrail", async () => {
    const record = (time: string, name: string, id: string) => ({
      eventTime: time,
      eventID: id,
      eventSource: "iam.amazonaws.com",
      eventName: name,
      awsRegion: "us-east-1",
      sourceIPAddress: "203.0.113.10",
      readOnly: false,
      eventType: "AwsApiCall",
      recipientAccountId: "111122223333",
      userIdentity: { type: "IAMUser", userName: "bob", arn: "arn:aws:iam::111122223333:user/bob" },
    });
    const text = JSON.stringify({
      Records: [
        record("yesterday-ish", "CreateAccessKey", "00000000-0000-4000-c000-000000000001"),
        record("2026-05-01T10:00:00Z", "CreateUser", "00000000-0000-4000-c000-000000000002"),
        record("2026-05-01T10:01:00Z", "AttachUserPolicy", "00000000-0000-4000-c000-000000000003"),
      ],
    });
    const { state } = await streamed("aws", "cloudtrail.json.gz", text);
    expect(importNote(state, "AWS CloudTrail")).toContain(CLAUSE);
  });

  it("names nothing when every time is readable", async () => {
    const rows = [blobLogRow({ CorrelationId: "00000000-0000-4000-a000-000000000301" })];
    const { state } = await streamed("azurestoragelog", "StorageBlobLogs.json.gz", storageJsonl(rows));
    const note = importNote(state, "Azure Storage Logs");
    expect(note).not.toBe("");
    expect(note).not.toContain("unreadable time");
  });
});
