// Two readers that differ only in their client or project stay two bulk reads, and a second import of
// the same rows adds nothing.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { correlateEvents } from "../../src/analysis/correlate.js";
import { startImportHarness, type ImportHarness } from "../guardrails/importHarness.js";

interface Reader {
  project: string;
  client: string;
}
const ONE: Reader = { project: "acme-one", client: "gsutil/5.27" };

const time = (i: number): string => new Date(Date.UTC(2026, 4, 14, 12, 0, i)).toISOString();

const gcp = (r: Reader, i: number) => ({
  insertId: `${r.project}-${r.client}-${i}`,
  timestamp: time(i),
  logName: `projects/${r.project}/logs/cloudaudit.googleapis.com%2Fdata_access`,
  resource: { type: "gcs_bucket", labels: { project_id: r.project } },
  protoPayload: {
    methodName: "storage.objects.get",
    serviceName: "storage.googleapis.com",
    resourceName: `projects/_/buckets/acme-data/objects/report-${i}.pdf`,
    authenticationInfo: { principalEmail: "alice@acme.example" },
    requestMetadata: { callerIp: "203.0.113.7", callerSuppliedUserAgent: r.client },
  },
});

const aws = (r: Reader, i: number) => ({
  eventVersion: "1.08",
  eventID: `${r.client}-${i}`,
  eventTime: time(i),
  eventName: "GetObject",
  eventSource: "s3.amazonaws.com",
  awsRegion: "us-east-1",
  sourceIPAddress: "203.0.113.7",
  userAgent: r.client,
  userIdentity: { type: "IAMUser", userName: "alice", accountId: "111122223333" },
  requestParameters: { bucketName: "acme-data", key: `report-${i}.pdf` },
});

let harness: ImportHarness;
beforeAll(async () => {
  harness = await startImportHarness();
});
afterAll(async () => {
  await harness?.stop();
});

const reads = (r: Reader, record: (r: Reader, i: number) => object) =>
  Array.from({ length: 60 }, (_, i) => record(r, i));

describe("cloud bulk reads by two readers", () => {
  it.each([
    ["a GCP client", "cloud", gcp, { ...ONE, client: "curl/8.4.0" }],
    ["a GCP project", "cloud", gcp, { ...ONE, project: "acme-two" }],
    ["an AWS client", "aws", aws, { ...ONE, client: "curl/8.4.0" }],
  ] as const)("keeps apart two that differ in %s", async (_name, kind, record, other) => {
    const records = [...reads(ONE, record), ...reads(other, record)];
    const text = JSON.stringify(kind === "aws" ? { Records: records } : records);
    const { events } = await harness.parse({ kind, file: `${kind}.json` }, text);
    expect(events.filter((e) => /^cloud bulk read/i.test(e.description))).toHaveLength(2);
    const again = events.map((e) => ({ ...e, id: `${e.id}-again` }));
    expect(correlateEvents([...events, ...again])).toHaveLength(correlateEvents(events).length);
  });
});
