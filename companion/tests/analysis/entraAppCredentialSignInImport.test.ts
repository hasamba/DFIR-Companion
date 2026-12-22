import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { IocAttributionStore } from "../../src/analysis/iocAttributionStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";

// #4008 end to end: the audit log and the service principal sign-in log are two uploads.

const SP = "2b7f3c1a-1111-4aaa-8bbb-000000000001";
const APP = "5e0a6f4d-4444-4ddd-beee-000000000004";
const KEY = "7a2c8b6f-6666-4fff-9aaa-000000000007";
const TENANT = "6f1b7a5e-5555-4eee-8fff-000000000006";
const USUAL = "203.0.113.10";
const NEW = "198.51.100.7";

const key = `[KeyIdentifier=${KEY},KeyType=Password,KeyUsage=Verify,DisplayName=added]`;
const audit = JSON.stringify([
  {
    id: "audit-1",
    activityDateTime: "2024-05-01T10:00:00Z",
    activityDisplayName: "Add service principal credentials",
    result: "success",
    initiatedBy: { user: { id: "u1", userPrincipalName: "admin@example.invalid" } },
    targetResources: [
      {
        type: "ServicePrincipal",
        id: SP,
        displayName: "vendor-app",
        modifiedProperties: [
          { displayName: "KeyDescription", oldValue: "[]", newValue: JSON.stringify([key]) },
        ],
      },
    ],
    tenantId: TENANT,
  },
]);

const signIn = (id: string, time: string, ip: string) => ({
  id,
  createdDateTime: time,
  servicePrincipalId: SP,
  servicePrincipalName: "vendor-app",
  appId: APP,
  resourceDisplayName: "Microsoft Graph",
  ipAddress: ip,
  clientCredentialType: "clientSecret",
  servicePrincipalCredentialKeyId: KEY,
  resourceTenantId: TENANT,
  status: { errorCode: 0 },
});
const signIns = JSON.stringify([
  signIn("s1", "2024-04-20T09:00:00Z", USUAL),
  signIn("s2", "2024-05-01T10:05:00Z", NEW),
  signIn("s3", "2024-05-01T10:06:00Z", USUAL),
]);

async function setup() {
  const root = await mkdtemp(join(tmpdir(), "dfir-appcred-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const labels = new IocAttributionStore(cases);
  const pipeline = new AnalysisPipeline({
    stateStore,
    superTimelineStore: new SuperTimelineStore(cases),
    cloudRecordStore: new CloudRecordStore(cases),
    iocAttributionStore: labels,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const write = async (name: string, body: string) => {
    const p = join(root, name);
    await writeFile(p, body);
    return p;
  };
  const opts = (idPrefix: string) => ({
    label: `${idPrefix}.json`,
    idPrefix,
    importedAt: "2024-06-01T00:00:00Z",
    batchRecords: 1,
  });
  const importStreamed = async (idPrefix: string, body: string) =>
    pipeline.importCloudFile("c1", "m365", await write(`${idPrefix}.json`, body), opts(idPrefix));
  const rows = async () =>
    (await stateStore.load("c1")).forensicTimeline.filter((e) => e.canonical?.event?.type === "sign-in");
  return { pipeline, labels, importStreamed, rows, opts };
}

const severityFrom = (rows: Awaited<ReturnType<Awaited<ReturnType<typeof setup>>["rows"]>>, ip: string) =>
  rows.filter((e) => e.canonical?.network?.source?.address === ip).map((e) => e.severity);

describe("new credential sign-in across uploads (#4008)", () => {
  it("streamed: audit first, the history spans batches", async () => {
    const t = await setup();
    await t.importStreamed("a1", audit);
    await t.importStreamed("s1", signIns);
    const rows = await t.rows();
    expect(severityFrom(rows, NEW)).toEqual(["Medium"]);
    expect(severityFrom(rows, USUAL).every((s) => s === "Low")).toBe(true);
  });

  it("streamed: sign-ins first, the later audit log raises the waiting row to its own Medium, label or not (#4029)", async () => {
    const t = await setup();
    await t.labels.set("c1", NEW, "attacker", "analyst");
    await t.importStreamed("s1", signIns);
    expect(severityFrom(await t.rows(), NEW)).toEqual(["Low"]);
    await t.importStreamed("a1", audit);
    // The label's raise to High is the settle's, after the import (attackerAddressSync.ts).
    expect(severityFrom(await t.rows(), NEW)).toEqual(["Medium"]);
  });

  it("whole file: sign-ins first, then the audit log", async () => {
    const t = await setup();
    await t.pipeline.importM365("c1", signIns, t.opts("s1"));
    await t.pipeline.importM365("c1", audit, t.opts("a1"));
    expect(severityFrom(await t.rows(), NEW)).toEqual(["Medium"]);
  });
});
