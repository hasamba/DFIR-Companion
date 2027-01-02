// GUARDRAIL: two bursts of cloud reads that differ in any one thing a summary is about stay two
// summary rows. The bursts happen in the same seconds, as two stolen credentials used together do.
//
// The things a summary is about are read from the grouping key in cloudBulkRead.ts: a new one fails
// the first test until a provider below varies it.
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { startImportHarness, type ImportHarness } from "./importHarness.js";

interface Caller {
  principal: string;
  credential: string;
  account: string;
  sourceIp: string;
  userAgent: string;
}
const ONE: Caller = {
  principal: "alice",
  credential: "AKIAEXAMPLEKEY000001",
  account: "111122223333",
  sourceIp: "203.0.113.7",
  userAgent: "aws-cli/2.15.0",
};
const OTHER: Caller = {
  principal: "mallory",
  credential: "AKIAEXAMPLEOTHERKEY1",
  account: "444455556666",
  sourceIp: "198.51.100.7",
  userAgent: "curl/8.4.0",
};
/** More distinct objects than a bulk read needs. */
const READS = 60;
const time = (i: number): string =>
  new Date(Date.UTC(2026, 4, 14, 12, 0, i)).toISOString().slice(0, 19) + "Z";

interface Provider {
  kind: string;
  file: string;
  /** The parts of a caller this provider's record states. */
  states: readonly (keyof Caller)[];
  record(c: Caller, i: number): object;
  wrap?(records: object[]): object;
}

const PROVIDERS: Readonly<Record<string, Provider>> = {
  aws: {
    kind: "aws",
    file: "cloudtrail.json",
    states: ["principal", "credential", "account", "sourceIp", "userAgent"],
    wrap: (Records) => ({ Records }),
    record: (c, i) => ({
      eventVersion: "1.08",
      eventID: `${c.principal}-${c.credential}-${c.account}-${c.sourceIp}-${c.userAgent}-${i}`,
      eventTime: time(i),
      eventName: "GetObject",
      eventSource: "s3.amazonaws.com",
      awsRegion: "us-east-1",
      sourceIPAddress: c.sourceIp,
      userAgent: c.userAgent,
      userIdentity: {
        type: "IAMUser",
        userName: c.principal,
        accountId: c.account,
        accessKeyId: c.credential,
      },
      requestParameters: { bucketName: "acme-data", key: `report-${i}.pdf` },
    }),
  },
  gcp: {
    kind: "cloud",
    file: "gcp.json",
    states: ["principal", "account", "sourceIp", "userAgent"],
    record: (c, i) => ({
      insertId: `${c.principal}-${c.account}-${c.sourceIp}-${c.userAgent}-${i}`,
      timestamp: time(i),
      logName: `projects/p${c.account}/logs/cloudaudit.googleapis.com%2Fdata_access`,
      resource: { type: "gcs_bucket", labels: { project_id: `p${c.account}` } },
      protoPayload: {
        methodName: "storage.objects.get",
        serviceName: "storage.googleapis.com",
        resourceName: `projects/_/buckets/acme-data/objects/report-${i}.pdf`,
        authenticationInfo: { principalEmail: `${c.principal}@acme.example` },
        requestMetadata: { callerIp: c.sourceIp, callerSuppliedUserAgent: c.userAgent },
      },
    }),
  },
};

let harness: ImportHarness;
beforeAll(async () => {
  harness = await startImportHarness();
});
afterAll(async () => {
  await harness?.stop();
});

async function summaries(p: Provider, callers: Caller[]): Promise<number> {
  const records = callers.flatMap((c) => Array.from({ length: READS }, (_, i) => p.record(c, i)));
  const parsed = await harness.parse(p, JSON.stringify(p.wrap ? p.wrap(records) : records));
  return parsed.events.filter((e) => /^cloud bulk read/i.test(e.description)).length;
}

describe("cloud read summaries", () => {
  it("vary every thing the grouping key is made of", () => {
    const source = readFileSync(new URL("../../src/analysis/cloudBulkRead.ts", import.meta.url), "utf8");
    const key = /function groupKey\([\s\S]*?\n\}/.exec(source.replaceAll("\r\n", "\n"))?.[0] ?? "";
    const parts = [...new Set([...key.matchAll(/\br\.(\w+)/g)].map((m) => m[1]))];
    expect(parts.length).toBeGreaterThan(3);
    const NAMES: Record<string, keyof Caller> = { credentialId: "credential", provider: "principal" };
    const varied = new Set(Object.values(PROVIDERS).flatMap((p) => p.states));
    expect(parts.filter((part) => !varied.has(NAMES[part] ?? (part as keyof Caller)))).toEqual([]);
  });

  it(
    "keeps two callers apart, whichever one thing differs",
    async () => {
      const broke: string[] = [];
      for (const [name, p] of Object.entries(PROVIDERS)) {
        expect(await summaries(p, [ONE]), `${name}: one burst makes one summary`).toBe(1);
        for (const field of p.states) {
          const got = await summaries(p, [ONE, { ...ONE, [field]: OTHER[field] }]);
          if (got < 2) broke.push(`${name} | ${field}`);
        }
      }
      expect(broke).toEqual([]);
    },
    timeBudget(60_000),
  );
});
