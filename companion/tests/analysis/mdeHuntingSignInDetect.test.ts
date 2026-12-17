// #3713: AH user sign-ins through the real import path feed cross-upload password-spray and MFA
// fatigue, and a sign-in present in both a Graph export and an AH export is not double counted.
// AH ids (ReportId) and Graph ids differ, so the store keeps both copies; the detectors collapse
// them — spray by the shared ip|tenant|account|second|outcome key, fatigue by its episode identity
// (tenant + account + the success's second). Synthetic data only.
import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const TENANT = "00000000-0000-4000-8000-0000000000aa";
const BASE = Date.parse("2026-06-01T10:00:00Z");
const MIN = 60_000;
const SPRAY_IP = "203.0.113.20";

type Row = Record<string, unknown>;

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-ahsignin-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const authObservationStore = new AuthObservationStore(cases, 168);
  const pipeline = new AnalysisPipeline({
    stateStore: new StateStore(cases),
    authObservationStore,
    cloudRecordStore: new CloudRecordStore(cases),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  return { pipeline, authObservationStore };
}

const iso = (at: number): string => new Date(BASE + at * MIN).toISOString();

function ah(at: number, account: string, code: number, over: Row = {}): Row {
  return {
    Timestamp: iso(at),
    Type: "AADSignInEventsBeta",
    ResourceTenantId: TENANT,
    ReportId: `ah-${account}-${at}`,
    RequestId: `ah-req-${account}-${at}`,
    AccountUpn: account,
    Application: "Example Portal",
    ErrorCode: code,
    IPAddress: SPRAY_IP,
    LogonType: '["interactiveUser"]',
    ...over,
  };
}

function graph(at: number, account: string, status: Row, over: Row = {}): Row {
  return {
    id: `graph-${account}-${at}`,
    createdDateTime: iso(at),
    userPrincipalName: account,
    appDisplayName: "Example Portal",
    ipAddress: SPRAY_IP,
    resourceTenantId: TENANT,
    homeTenantId: TENANT,
    status,
    ...over,
  };
}

const jsonl = (rows: Row[]): string => rows.map((r) => JSON.stringify(r)).join("\n");
const user = (i: number): string => `user${i}@example.test`;
const opts = (idPrefix: string) => ({
  label: `${idPrefix}.json`,
  idPrefix,
  importedAt: "2026-06-02T00:00:00Z",
});
const sprayRows = (events: ForensicEvent[]) =>
  events.filter((e) => e.description.startsWith("Password-spray pattern"));
const fatigue = (events: ForensicEvent[]) =>
  events.filter((e) => e.description.startsWith("Possible MFA fatigue"));
const deniedStatus = { errorCode: 500121, additionalDetails: "MFA denied; user declined the authentication" };

describe("AH sign-ins feed cross-upload password spray (#3713)", () => {
  it("a spray split over two AH uploads is reported across uploads", async () => {
    const { pipeline } = await harness();
    await pipeline.importMdeHunting("c1", jsonl([0, 1, 2].map((i) => ah(i, user(i), 50126))), opts("a1"));
    const s = await pipeline.importMdeHunting(
      "c1",
      jsonl([3, 4].map((i) => ah(i, user(i), 50126))),
      opts("a2"),
    );
    const rows = sprayRows(s.forensicTimeline).filter((e) =>
      e.description.includes("burst, across 2 uploads"),
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain("failed against 5 distinct accounts");
  });

  const graphOf = (ids: number[]): string =>
    JSON.stringify(ids.map((i) => graph(i, user(i), { errorCode: 50126 })));
  const ahOf = (ids: number[]): string => jsonl(ids.map((i) => ah(i, user(i), 50126)));
  const importBoth = async (order: "graph-first" | "ah-first", graphIds: number[], ahIds: number[]) => {
    const { pipeline } = await harness();
    if (order === "graph-first") {
      await pipeline.importM365("c1", graphOf(graphIds), opts("g1"));
      return pipeline.importMdeHunting("c1", ahOf(ahIds), opts("a1"));
    }
    await pipeline.importMdeHunting("c1", ahOf(ahIds), opts("a1"));
    return pipeline.importM365("c1", graphOf(graphIds), opts("g1"));
  };

  for (const order of ["graph-first", "ah-first"] as const) {
    it(`four sign-ins held by both exports stay four, under the spray threshold (${order})`, async () => {
      const s = await importBoth(order, [0, 1, 2, 3], [0, 1, 2, 3]);
      expect(sprayRows(s.forensicTimeline)).toHaveLength(0);
    });

    it(`an overlap plus one new account names five accounts, never more (${order})`, async () => {
      const s = await importBoth(order, [0, 1, 2, 3], [0, 1, 2, 3, 4]);
      const rows = sprayRows(s.forensicTimeline);
      expect(rows.length).toBeGreaterThan(0);
      expect(rows.every((r) => r.description.includes("failed against 5 distinct accounts"))).toBe(true);
    });
  }
});

describe("AH sign-ins and MFA fatigue (#3713)", () => {
  it("AH success imported first, then Graph prompts and the same success: exactly one fatigue row", async () => {
    const { pipeline } = await harness();
    await pipeline.importMdeHunting("c1", jsonl([ah(6, "victim@example.test", 0)]), opts("a1"));
    const s = await pipeline.importM365(
      "c1",
      JSON.stringify([
        graph(0, "victim@example.test", deniedStatus),
        graph(2, "victim@example.test", deniedStatus),
        graph(4, "victim@example.test", deniedStatus),
        graph(6, "victim@example.test", { errorCode: 0 }),
      ]),
      opts("g1"),
    );
    expect(fatigue(s.forensicTimeline)).toHaveLength(1);
  });

  it("Graph prompts and success first, then the AH copy of the success: still one fatigue row", async () => {
    const { pipeline } = await harness();
    await pipeline.importM365(
      "c1",
      JSON.stringify([
        graph(0, "victim@example.test", deniedStatus),
        graph(2, "victim@example.test", deniedStatus),
        graph(4, "victim@example.test", deniedStatus),
        graph(6, "victim@example.test", { errorCode: 0 }),
      ]),
      opts("g1"),
    );
    const s = await pipeline.importMdeHunting("c1", jsonl([ah(6, "victim@example.test", 0)]), opts("a1"));
    expect(fatigue(s.forensicTimeline)).toHaveLength(1);
  });

  it("an AH-only export never yields a fatigue row: a bare 500121 is unconfirmed", async () => {
    const { pipeline } = await harness();
    const s = await pipeline.importMdeHunting(
      "c1",
      jsonl([
        ah(0, "victim@example.test", 500121),
        ah(1, "victim@example.test", 500121),
        ah(2, "victim@example.test", 500121),
        ah(3, "victim@example.test", 0),
      ]),
      opts("a1"),
    );
    expect(fatigue(s.forensicTimeline)).toHaveLength(0);
  });
});

describe("AH sign-in observations are stored once (#3713)", () => {
  it("twin tables in one file, and a re-upload, do not double the store", async () => {
    const { pipeline, authObservationStore } = await harness();
    const rows = [0, 1, 2].map((i) => ah(i, user(i), 50126));
    const twins = rows.map((r) => ({ ...r, Type: "EntraIdSignInEvents" }));
    await pipeline.importMdeHunting("c1", jsonl([...rows, ...twins]), opts("a1"));
    await pipeline.importMdeHunting("c1", jsonl(rows), opts("a2"));
    const { observations } = await authObservationStore.queryWindow("c1", "2026-01-01T00:00:00Z");
    expect(observations).toHaveLength(3);
  });
});
