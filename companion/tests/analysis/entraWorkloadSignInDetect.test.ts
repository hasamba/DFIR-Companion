import { describe, it, expect } from "vitest";
import { detectImportKind, detectImportKindEx } from "../../src/analysis/importDetect.js";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import { parseLoginEvent } from "../../src/analysis/loginGraph.js";
import { isEntraSignIn } from "../../src/analysis/ualLogon.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3690: one Graph /auditLogs/signIns export, saved per sign-in type. Every type shares the
// schema; the workload types (service principal, managed identity) carry an EMPTY
// userPrincipalName, which used to send them to the generic SIEM importer. Synthetic values only.

const TENANT = "00000000-0000-4000-8000-0000000000aa";
const SP_ID = "11111111-0000-4000-8000-000000000001";
const MI_ID = "22222222-0000-4000-8000-000000000002";
const GRAPH = "00000003-0000-0000-c000-000000000000";
const GRAPH_SP = "33333333-0000-4000-8000-000000000003";

/** The full Graph sign-in shape every exported type carries, user fields included. */
function graphSignIn(over: Record<string, unknown>): Record<string, unknown> {
  return {
    id: "row-1",
    createdDateTime: "2026-03-02T10:00:00Z",
    userDisplayName: "",
    userPrincipalName: "",
    userId: "",
    appId: "44444444-0000-4000-8000-000000000004",
    appDisplayName: "Example App",
    ipAddress: "",
    clientAppUsed: "",
    userAgent: "",
    correlationId: "55555555-0000-4000-8000-000000000005",
    conditionalAccessStatus: "notApplied",
    isInteractive: false,
    clientCredentialType: "none",
    riskDetail: "none",
    riskLevelAggregated: "none",
    riskLevelDuringSignIn: "none",
    riskState: "none",
    resourceDisplayName: "Microsoft Graph",
    resourceId: GRAPH,
    resourceTenantId: TENANT,
    homeTenantId: TENANT,
    servicePrincipalName: "",
    servicePrincipalId: "",
    signInEventTypes: [],
    servicePrincipalCredentialKeyId: "",
    servicePrincipalCredentialThumbprint: "",
    resourceServicePrincipalId: GRAPH_SP,
    managedServiceIdentity: { msiType: "none" },
    status: { errorCode: 0, failureReason: "Other.", additionalDetails: null },
    location: { city: "", countryOrRegion: "" },
    ...over,
  };
}

const interactive = graphSignIn({
  id: "u-1",
  userDisplayName: "Alice Example",
  userPrincipalName: "alice@example.test",
  userId: "66666666-0000-4000-8000-000000000006",
  ipAddress: "203.0.113.10",
  isInteractive: true,
  signInEventTypes: ["interactiveUser"],
});
const nonInteractive = graphSignIn({
  id: "u-2",
  userDisplayName: "Bob Example",
  userPrincipalName: "bob@example.test",
  userId: "77777777-0000-4000-8000-000000000007",
  ipAddress: "203.0.113.11",
  signInEventTypes: ["nonInteractiveUser"],
});
const servicePrincipal = graphSignIn({
  id: "sp-1",
  appDisplayName: "Backup Sync",
  servicePrincipalName: "Backup Sync",
  servicePrincipalId: SP_ID,
  ipAddress: "198.51.100.20",
  clientCredentialType: "clientSecret",
  servicePrincipalCredentialKeyId: "88888888-0000-4000-8000-000000000008",
  signInEventTypes: ["servicePrincipal"],
});
const managedIdentity = graphSignIn({
  id: "mi-1",
  appDisplayName: "vm-example-identity",
  servicePrincipalName: "vm-example-identity",
  servicePrincipalId: MI_ID,
  clientCredentialType: "managedIdentity",
  signInEventTypes: ["managedIdentity"],
  managedServiceIdentity: { msiType: "systemAssigned" },
});

const ndjson = (...rows: unknown[]): string => rows.map((r) => JSON.stringify(r)).join("\n");

describe("Graph sign-in export — every sign-in type goes to the m365 importer (#3690)", () => {
  it.each([
    ["signIns-interactiveUser.jsonl", interactive],
    ["signIns-nonInteractiveUser.jsonl", nonInteractive],
    ["signIns-servicePrincipal.jsonl", servicePrincipal],
    ["signIns-managedIdentity.jsonl", managedIdentity],
  ])("%s is m365, confidently", (name, row) => {
    expect(detectImportKindEx(name, ndjson(row, row))).toEqual({ kind: "m365", confident: true });
  });

  it("a Graph response page ({ value: [...] }) of workload sign-ins is m365", () => {
    expect(detectImportKind("signins.json", JSON.stringify({ value: [servicePrincipal] }))).toBe("m365");
    expect(detectImportKind("signins.json", JSON.stringify({ value: [managedIdentity] }))).toBe("m365");
  });

  it("a row with no usable Graph timestamp is not claimed", () => {
    expect(detectImportKind("x.jsonl", ndjson({ ...servicePrincipal, createdDateTime: "" }))).not.toBe(
      "m365",
    );
    expect(detectImportKind("x.jsonl", ndjson({ ...servicePrincipal, createdDateTime: null }))).not.toBe(
      "m365",
    );
  });

  it("an invalid createdDateTime beside a valid Timestamp keeps the SIEM route", () => {
    for (const bad of [false, 1700000000, "not a date", "2026-13-45T99:00:00Z"]) {
      const row = { ...servicePrincipal, createdDateTime: bad, Timestamp: "2026-03-02T10:00:00Z" };
      expect(detectImportKind("x.jsonl", ndjson(row))).not.toBe("m365");
    }
  });

  it("a dated row with a service principal but no sign-in evidence is not claimed", () => {
    const bare = { createdDateTime: "2026-03-02T10:00:00Z", servicePrincipalId: SP_ID, status: null };
    expect(detectImportKind("x.jsonl", ndjson(bare))).not.toBe("m365");
  });

  // Not claimed by the Graph sign-in signature; since #3688 the Defender advanced-hunting importer reads them.
  it("Defender advanced-hunting AADSpnSignInEventsBeta rows go to the advanced-hunting importer, not m365", () => {
    const ahRow = {
      Timestamp: "2026-03-02T10:00:00Z",
      Application: "Backup Sync",
      ApplicationId: "44444444-0000-4000-8000-000000000004",
      IsManagedIdentity: false,
      ErrorCode: 0,
      CorrelationId: "55555555-0000-4000-8000-000000000005",
      ServicePrincipalName: "Backup Sync",
      ServicePrincipalId: SP_ID,
      ResourceDisplayName: "Microsoft Graph",
      ResourceId: GRAPH,
      ResourceTenantId: TENANT,
      IPAddress: "198.51.100.20",
      Country: "",
      ReportId: "r-1",
    };
    expect(detectImportKind("spn.json", ndjson(ahRow))).toBe("mdehunting");
  });
});

describe("Graph sign-in export — one row of each type through the m365 importer (#3690)", () => {
  const file = JSON.stringify([interactive, nonInteractive, servicePrincipal, managedIdentity]);
  const r = parseM365Audit(file);
  const spEvent = r.events.find((e) => e.description.includes("Backup Sync"));
  const miEvent = r.events.find((e) => e.description.includes("vm-example-identity"));

  it("maps all four rows", () => {
    expect(r.events).toHaveLength(4);
  });

  it("names the service principal and app as the actor, with IP, resource, result and credential type", () => {
    expect(spEvent?.description).toContain("application Backup Sync (44444444-0000-4000-8000-000000000004)");
    expect(spEvent?.description).toContain("token issued");
    expect(spEvent?.description).toContain("→ Microsoft Graph");
    expect(spEvent?.description).toContain("from 198.51.100.20");
    expect(spEvent?.description).toContain("credential: clientSecret");
    expect(spEvent?.canonical?.actor).toMatchObject({
      kind: "cloud_principal",
      id: SP_ID,
      name: "Backup Sync",
    });
    expect(spEvent?.canonical?.event).toMatchObject({
      type: "sign-in",
      action: "service-principal",
      outcome: "success",
    });
  });

  it("a managed identity with no address carries none; one with an address carries it", () => {
    expect(miEvent?.description).toContain("credential: managedIdentity");
    expect(miEvent?.description).not.toContain(" from ");
    expect(miEvent?.canonical?.actor).toMatchObject({ kind: "cloud_principal", id: MI_ID });
    expect(miEvent?.canonical?.network).toBeUndefined();
    const withIp = parseM365Audit(JSON.stringify([{ ...managedIdentity, ipAddress: "198.51.100.30" }]))
      .events[0];
    expect(withIp.description).toContain("from 198.51.100.30");
    expect(withIp.canonical?.network?.source?.address).toBe("198.51.100.30");
  });

  it("workload sign-ins add no user sign-in observations and never enter the login graph", () => {
    const accounts = r.signInObservations.map((o) => o.account).sort();
    expect(accounts).toEqual(["alice@example.test", "bob@example.test"]);
    for (const e of [spEvent, miEvent]) {
      expect(e).toBeDefined();
      expect(parseLoginEvent({ ...e, id: "x", asset: "" } as unknown as ForensicEvent)).toBeNull();
    }
  });
});

describe("Graph user sign-ins that carry the client app's servicePrincipalId (#3700)", () => {
  const appSp = { servicePrincipalId: "99999999-0000-4000-8000-000000000009" };

  it("are user sign-ins; workload-typed rows are not, even with a user name", () => {
    expect(isEntraSignIn({ ...interactive, ...appSp })).toBe(true);
    expect(isEntraSignIn({ ...nonInteractive, ...appSp })).toBe(true);
    expect(isEntraSignIn(servicePrincipal)).toBe(false);
    expect(isEntraSignIn(managedIdentity)).toBe(false);
    for (const types of [
      ["servicePrincipal"],
      ["managedIdentity"],
      ["interactiveUser", "servicePrincipal"],
    ]) {
      expect(isEntraSignIn({ ...interactive, ...appSp, signInEventTypes: types })).toBe(false);
    }
  });

  it("record sign-in observations and feed the spray pass", () => {
    const wrongPassword = {
      ...interactive,
      ...appSp,
      id: "u-3",
      status: { errorCode: 50126, failureReason: "Invalid username or password." },
    };
    const mfaInterrupt = {
      ...nonInteractive,
      ...appSp,
      id: "u-4",
      status: { errorCode: 50074, failureReason: "Strong authentication is required." },
    };
    const r = parseM365Audit(JSON.stringify([{ ...interactive, ...appSp }, wrongPassword, mfaInterrupt]));
    expect(r.signInObservations).toHaveLength(3);
    expect(r.sprayCandidates.map((c) => c.outcome).sort()).toEqual(["failed", "success"]);
  });

  it("workload-typed rows with a user name add no observation or spray candidate", () => {
    const rows = [["servicePrincipal"], ["managedIdentity"]].map((types) => ({
      ...interactive,
      ...appSp,
      signInEventTypes: types,
    }));
    const r = parseM365Audit(JSON.stringify(rows));
    expect(r.signInObservations).toHaveLength(0);
    expect(r.sprayCandidates).toHaveLength(0);
  });
});
