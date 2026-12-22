import { describe, it, expect } from "vitest";
import { detectImportKind } from "../../src/analysis/importDetect.js";
import { adaptM365ExportRow } from "../../src/analysis/m365ExportAdapters.js";
import { parseM365Audit } from "../../src/analysis/m365Import.js";

// #4023: the flat Log Analytics tables AADServicePrincipalSignInLogs and AADManagedIdentitySignInLogs
// have no UserPrincipalName and no `status`. Every value is synthetic (example.com, RFC 5737).

const WORKSPACE = "00000000-0000-4000-8000-000000001300";
const TENANT = "00000000-0000-4000-8000-000000000001";
const SP = "11111111-0000-4000-8000-000000000001";
const APP = "44444444-0000-4000-8000-000000000004";
const GRAPH = "00000003-0000-0000-c000-000000000000";
const AT = "2026-11-01T11:01:05Z";

const spRow = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  TenantId: WORKSPACE,
  TimeGenerated: AT,
  ResourceId: `/tenants/${TENANT}/providers/Microsoft.aadiam`,
  OperationName: "Sign-in activity",
  ResultType: "0",
  Id: "sp-signin-1",
  ServicePrincipalId: SP,
  ServicePrincipalName: "vendor-app",
  AppId: APP,
  IPAddress: "198.51.100.7",
  ClientCredentialType: "clientSecret",
  ResourceDisplayName: "Microsoft Graph",
  ResourceIdentity: GRAPH,
  AADTenantId: TENANT,
  Type: "AADServicePrincipalSignInLogs",
  ...over,
});

const miRow = (over: Record<string, unknown> = {}): Record<string, unknown> =>
  spRow({
    ServicePrincipalName: "vm-identity",
    ClientCredentialType: "",
    Type: "AADManagedIdentitySignInLogs",
    ...over,
  });

const csv = (rows: Record<string, unknown>[]): string => {
  const keys = Object.keys(rows[0]);
  const cell = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  return [keys.join(","), ...rows.map((r) => keys.map((k) => cell(r[k])).join(","))].join("\n");
};

const FORMATS = [
  ["JSON", "export.json", (r: Record<string, unknown>[]) => JSON.stringify(r)],
  ["CSV", "export.csv", csv],
] as const;

describe.each(FORMATS)("flat workload sign-in rows, %s (#4023)", (_format, file, write) => {
  const parse = (row: Record<string, unknown>) =>
    parseM365Audit(write([row]), { aggregate: false }).events[0];

  it("routes service principal and managed identity rows to the M365 importer", () => {
    expect(detectImportKind(file, write([spRow()]))).toBe("m365");
    expect(detectImportKind(file, write([miRow()]))).toBe("m365");
  });

  it("routes a projected row with no CreatedDateTime, AADTenantId or Type", () => {
    const { TimeGenerated, ServicePrincipalId, ServicePrincipalName, AppId, ResultType } = spRow();
    const minimal = { TimeGenerated, ServicePrincipalId, ServicePrincipalName, AppId, ResultType };
    expect(detectImportKind(file, write([minimal]))).toBe("m365");
  });

  it("reads ResultType 0 with a secret as a Low token issue, timed from TimeGenerated", () => {
    const e = parse(spRow());
    expect(e.severity).toBe("Low");
    expect(e.description).toContain("token issued");
    expect(e.timestamp).toContain("2026-11-01T11:01:05");
    expect(e.canonical?.event?.outcome).toBe("success");
  });

  it("reads ResultType 7000215 as a Medium rejected credential", () => {
    const e = parse(spRow({ ResultType: "7000215" }));
    expect(e.severity).toBe("Medium");
    expect(e.description).toContain("credential rejected");
  });

  it("reads a successful managed identity token as Info", () => {
    const e = parse(miRow());
    expect(e.severity).toBe("Info");
    expect(e.description).toContain("token issued");
  });

  // Microsoft's table reference: ResultType is "Success or Failure", ResultSignature holds the error
  // code, ResultDescription the error description.
  it.each([
    ["Success", {}, "success", "Low", "token issued"],
    [
      "Success beside placeholders",
      { ResultSignature: "None", ResultDescription: "" },
      "success",
      "Low",
      "token issued",
    ],
    ["Success with signature 0", { ResultSignature: "0" }, "success", "Low", "token issued"],
    [
      "Failure with a rejected-credential code",
      { ResultType: "Failure", ResultSignature: "7000215" },
      "failure",
      "Medium",
      "credential rejected",
    ],
    [
      "Failure with another code",
      { ResultType: "Failure", ResultSignature: "50079" },
      "failure",
      "Low",
      "failed (AADSTS50079)",
    ],
    ["Failure with no code", { ResultType: "Failure" }, "failure", "Low", "failed (no error code)"],
    [
      "Failure with signature None",
      { ResultType: "Failure", ResultSignature: "None" },
      "failure",
      "Low",
      "failed (no error code)",
    ],
    [
      "Success against a signature code",
      { ResultType: "Success", ResultSignature: "7000215" },
      "failure",
      "Medium",
      "credential rejected",
    ],
    [
      "0 against a signature code",
      { ResultType: "0", ResultSignature: "7000215" },
      "failure",
      "Medium",
      "credential rejected",
    ],
    [
      "0 against a Status code",
      { ResultType: "0", Status: '{"errorCode":7000215}' },
      "failure",
      "Medium",
      "credential rejected",
    ],
    [
      "Failure against Status 0",
      { ResultType: "Failure", Status: '{"errorCode":0}' },
      "failure",
      "Low",
      "failed (no error code)",
    ],
    [
      "a code against Status 0",
      { ResultType: "7000215", Status: '{"errorCode":0}' },
      "failure",
      "Medium",
      "credential rejected",
    ],
    [
      "Success against an error description",
      { ResultDescription: "Invalid client secret provided.", ResultType: "Success" },
      "unknown",
      "Info",
      "outcome unknown",
    ],
    [
      "Success against an unreadable signature",
      { ResultType: "Success", ResultSignature: "FAILURE" },
      "unknown",
      "Info",
      "outcome unknown",
    ],
    // A numeric ResultType reads as before: text in the other columns does not overrule it.
    [
      "0 beside an error description",
      { ResultType: "0", ResultDescription: "Other." },
      "success",
      "Low",
      "token issued",
    ],
    [
      "0 beside an unreadable signature",
      { ResultType: "0", ResultSignature: "FAILURE" },
      "success",
      "Low",
      "token issued",
    ],
    ["success in lower case", { ResultType: "success" }, "unknown", "Info", "outcome unknown"],
    ["Succeeded", { ResultType: "Succeeded" }, "unknown", "Info", "outcome unknown"],
    [
      "another word beside Status 0",
      { ResultType: "Other", Status: '{"errorCode":0}' },
      "unknown",
      "Info",
      "outcome unknown",
    ],
  ])("reads %s", (_name, over, outcome, severity, verdict) => {
    const row = spRow({
      ResultType: "Success",
      ResultSignature: "",
      ResultDescription: "",
      Status: "",
      ...over,
    });
    const e = parse(row);
    expect(e.canonical?.event?.outcome).toBe(outcome);
    expect(e.severity).toBe(severity);
    expect(e.description).toContain(verdict);
    expect(e.description).not.toContain("null");
  });

  it("reads a documented failure on a managed identity row", () => {
    const e = parse(miRow({ ResultType: "Failure", ResultSignature: "7000215" }));
    expect(e.severity).toBe("Medium");
    expect(e.canonical?.event?.outcome).toBe("failure");
  });

  it("takes the resource from ResourceIdentity and the tenant from AADTenantId", () => {
    const adapted = adaptM365ExportRow(spRow());
    expect(adapted.resourceId).toBe(GRAPH);
    expect(adapted.resourceTenantId).toBe(TENANT);
    expect(Object.keys(adapted)).not.toContain("ResourceId");
    expect(parse(spRow()).canonical?.cloud?.tenant).toBe(TENANT);
  });

  it("never uses the workspace TenantId or the ARM ResourceId", () => {
    const row = spRow({ AADTenantId: "", ResourceIdentity: "" });
    expect(parse(row).canonical?.cloud?.tenant).toBeUndefined();
    expect(Object.keys(adaptM365ExportRow(row))).not.toContain("ResourceId");
  });
});

// Routing that must not move: these kinds are what HEAD returned before #4023.
describe("other flat exports are routed as before (#4023)", () => {
  const userRow = {
    TenantId: WORKSPACE,
    TimeGenerated: AT,
    ResourceId: `/tenants/${TENANT}/providers/Microsoft.aadiam`,
    OperationName: "Sign-in activity",
    ResultType: "50126",
    UserPrincipalName: "user1@example.com",
    AppDisplayName: "Example App",
    AppId: APP,
    ServicePrincipalId: "",
    ServicePrincipalName: "",
    Type: "SigninLogs",
  };
  const activity = {
    TimeGenerated: AT,
    OperationNameValue: "MICROSOFT.COMPUTE/VIRTUALMACHINES/WRITE",
    Caller: "admin@example.com",
    CorrelationId: "00000000-0000-4000-8000-000000000801",
    ResultType: "Success",
    ResourceId: "/subscriptions/00000000-0000-4000-8000-000000000700/resourceGroups/rg1",
    Type: "AzureActivity",
  };
  const generic = { TimeGenerated: AT, ResultType: "0", Computer: "h1", Message: "x" };
  // A projection with a UPN column and no app name is not a workload export.
  const projectedUser = {
    TimeGenerated: AT,
    ResultType: "0",
    UserPrincipalName: "user1@example.com",
    ServicePrincipalId: SP,
    AppId: APP,
  };

  it.each([
    ["user sign-ins", userRow, "m365", "m365"],
    ["non-interactive sign-ins", { ...userRow, Type: "AADNonInteractiveUserSignInLogs" }, "m365", "m365"],
    ["Activity Log", activity, "cloud", "cloud"],
    ["generic rows with a ResultType column", generic, "siem", "csv"],
    ["a user projection without an app name", projectedUser, "siem", "csv"],
  ])("%s", (_name, row, jsonKind, csvKind) => {
    expect(detectImportKind("export.json", JSON.stringify([row]))).toBe(jsonKind);
    expect(detectImportKind("export.csv", csv([row]))).toBe(csvKind);
  });

  it("leaves a user sign-in row's ResourceId alone", () => {
    expect(adaptM365ExportRow(userRow).ResourceId).toBe(userRow.ResourceId);
  });
});

// #4023 review: a projected ResultType must not turn Graph request rows into sign-ins.
describe("Graph request rows with a ResultType column (#4023)", () => {
  const request = {
    TimeGenerated: AT,
    ResultType: "0",
    AppId: APP,
    ServicePrincipalId: SP,
    RequestMethod: "GET",
    RequestUri: "https://graph.microsoft.com/v1.0/users",
    ResponseStatusCode: "200",
    Type: "MicrosoftGraphActivityLogs",
  };

  it.each(FORMATS)("routes to the Graph importer as %s", (_format, file, write) => {
    expect(detectImportKind(file, write([request]))).toBe("graph");
  });

  it("is not adapted as a sign-in", () => {
    expect(adaptM365ExportRow(request)).toBe(request);
  });
});
