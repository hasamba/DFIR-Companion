// #3713: Defender XDR advanced-hunting user sign-ins (AADSignInEventsBeta / EntraIdSignInEvents)
// record the same sign-in observations and spray candidates a Graph sign-in export records, so
// password-spray and MFA-fatigue detection cover them. Synthetic rows only: column names and value
// forms of the AH schema, every value made up.
import { describe, it, expect } from "vitest";
import { parseMdeHunting, mdeSignInIdentities } from "../../src/analysis/mdeHuntingImport.js";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import { sprayObservationKey } from "../../src/analysis/passwordSprayFanout.js";
import { verdictsFor } from "../../src/analysis/cloudRecordStore.js";

const TENANT = "00000000-0000-4000-8000-0000000000aa";
const WORKSPACE_TENANT = "00000000-0000-4000-8000-0000000000ff";
const BASE = Date.parse("2026-06-01T10:00:00Z");
const MIN = 60_000;

type Row = Record<string, unknown>;

function ahSignIn(at: number, over: Row = {}): Row {
  const ts = new Date(BASE + at * MIN).toISOString();
  return {
    Timestamp: ts,
    Type: "AADSignInEventsBeta",
    ResourceTenantId: TENANT,
    TenantId: WORKSPACE_TENANT,
    ReportId: `rep-${at}`,
    RequestId: `req-${at}`,
    SessionId: `sess-${at}`,
    CorrelationId: `corr-${at}`,
    AccountUpn: "victim@example.test",
    AccountObjectId: "22222222-0000-4000-8000-000000000001",
    Application: "Example Portal",
    ErrorCode: 0,
    IPAddress: "203.0.113.20",
    LogonType: '["interactiveUser"]',
    ConditionalAccessStatus: 2,
    RiskLevelAggregated: 0,
    RiskState: 0,
    ...over,
  };
}

const spn: Row = {
  Timestamp: "2026-06-01T10:00:00Z",
  Type: "AADSpnSignInEventsBeta",
  TenantId: TENANT,
  ReportId: "spn-1",
  ServicePrincipalId: "44444444-0000-4000-8000-000000000001",
  ServicePrincipalName: "build-agent",
  Application: "build-agent",
  ErrorCode: 7000215,
  IPAddress: "198.51.100.7",
  IsManagedIdentity: 0,
};

const jsonl = (rows: Row[]): string => rows.map((r) => JSON.stringify(r)).join("\n");

describe("AH sign-ins feed the sign-in observation store and spray detection (#3713)", () => {
  it("records one observation per user sign-in, stamped m365, with the resource tenant lower-cased", () => {
    const res = parseMdeHunting(
      jsonl([ahSignIn(0, { ResourceTenantId: TENANT.toUpperCase(), ErrorCode: 50126 })]),
    );
    expect(res.signInObservations).toHaveLength(1);
    const o = res.signInObservations[0];
    expect(o).toMatchObject({
      account: "victim@example.test",
      sourceIp: "203.0.113.20",
      hostOrTenant: TENANT,
      outcome: "failed",
      importer: "m365",
      resultCode: "50126",
      sessionId: "sess-0",
      correlationId: "corr-0",
      locator: "record:0",
    });
    expect(res.sprayCandidates).toEqual([
      expect.objectContaining({ account: "victim@example.test", hostOrTenant: TENANT, outcome: "failed" }),
    ]);
  });

  it("falls back to TenantId when the row has no ResourceTenantId", () => {
    const res = parseMdeHunting(jsonl([ahSignIn(0, { ResourceTenantId: undefined, TenantId: TENANT })]));
    expect(res.signInObservations[0]?.hostOrTenant).toBe(TENANT);
  });

  it("leaves the ledger identity's payload hash unchanged (the tenant is read apart from the projection)", () => {
    const row = ahSignIn(0);
    const before = mdeSignInIdentities([row]).identities[0];
    parseMdeHunting(jsonl([row]));
    expect(mdeSignInIdentities([row]).identities[0]).toEqual(before);
  });

  it("an MFA interruption is kept for the store but is never a spray candidate", () => {
    const res = parseMdeHunting(
      jsonl([ahSignIn(0, { ErrorCode: 500121 }), ahSignIn(1, { ErrorCode: 50074 })]),
    );
    expect(res.signInObservations.map((o) => o.outcome)).toEqual(["interrupted", "interrupted"]);
    // No step detail in an AH row: a bare 500121 stays unconfirmed and never counts as a rejected prompt.
    expect(res.signInObservations[0].mfaDetail).toBe("unconfirmed");
    expect(res.signInObservations[0].mfaConfirmed).toBeUndefined();
    expect(res.sprayCandidates).toHaveLength(0);
  });

  it("a service-principal sign-in records no observation", () => {
    const res = parseMdeHunting(jsonl([spn]));
    expect(res.signInObservations).toHaveLength(0);
    expect(res.sprayCandidates).toHaveLength(0);
  });

  it("a sign-in the record gate marks duplicate records nothing; a new one carries its ledger key", () => {
    const rows = [ahSignIn(0, { ErrorCode: 50126 }), ahSignIn(1, { ErrorCode: 50126 })];
    const { identities, positions } = mdeSignInIdentities(rows);
    const known = new Map([[identities[0].key, new Set([identities[0].payloadHash])]]);
    const res = parseMdeHunting(jsonl(rows), {
      records: rows,
      recordGate: { identities, verdicts: verdictsFor(identities, known).verdicts },
      signInPositions: positions,
    });
    expect(res.signInObservations).toHaveLength(1);
    expect(res.signInObservations[0].recordId).toBe(identities[1].key);
    expect(res.sprayCandidates).toHaveLength(1);
  });

  it("emits the in-upload password-spray summary for many accounts failing from one IP", () => {
    const rows = Array.from({ length: 6 }, (_, i) =>
      ahSignIn(i, { AccountUpn: `user${i}@example.test`, ErrorCode: 50126 }),
    );
    const res = parseMdeHunting(jsonl(rows));
    const spray = res.events.filter((e) => e.description.startsWith("Password-spray pattern (burst)"));
    expect(spray).toHaveLength(1);
    expect(spray[0].description).toContain("failed against 6 distinct accounts");
    expect(spray[0].sources).toEqual(["Microsoft Defender XDR (advanced hunting)"]);
    // A summary never counts as a source row.
    expect(res.kept).toBe(res.events.filter((e) => !e.description.startsWith("Password-spray")).length);
  });

  it("an AH sign-in and the Graph export of the same sign-in share one spray identity", () => {
    const ah = parseMdeHunting(jsonl([ahSignIn(0, { ErrorCode: 50126 })])).sprayCandidates[0];
    const graph = parseM365Audit(
      JSON.stringify([
        {
          id: "graph-id-differs",
          createdDateTime: new Date(BASE).toISOString(),
          userPrincipalName: "victim@example.test",
          appDisplayName: "Example Portal",
          ipAddress: "203.0.113.20",
          resourceTenantId: TENANT,
          homeTenantId: TENANT,
          status: { errorCode: 50126 },
        },
      ]),
    ).sprayCandidates[0];
    expect(sprayObservationKey(ah)).toBe(sprayObservationKey(graph));
  });
});
