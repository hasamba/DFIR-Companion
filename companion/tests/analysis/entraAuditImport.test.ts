// entraAuditImport — direct tests for mapEntraAuditRows and the service-principal sign-in path
// (#2170). Indirect coverage lives in m365Import.test.ts through parseM365Audit; these pin the
// exported functions themselves, including their behaviour on malformed records.
import { describe, expect, it } from "vitest";
import {
  isServicePrincipalSignIn,
  learnApiResolver,
  mapEntraAuditRows,
  mapSpSignIn,
  readSpSignIn,
} from "../../src/analysis/entraAuditImport.js";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import type { SiemIoc } from "../../src/analysis/siemImport.js";
import type { Severity } from "../../src/analysis/stateTypes.js";

const plain = (activity: string): { severity: Severity; mitre?: string[] } =>
  /role/i.test(activity) ? { severity: "High", mitre: ["T1098.003"] } : { severity: "Info" };
const noResolve = learnApiResolver([]);

const roleAssignment = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: "audit-1",
  activityDateTime: "2023-05-02T09:00:00Z",
  activityDisplayName: "Add member to role",
  result: "success",
  initiatedBy: {
    user: { id: "u-admin", userPrincipalName: "admin@example.invalid", ipAddress: "203.0.113.60" },
  },
  targetResources: [{ type: "User", id: "u-target", userPrincipalName: "attacker@example.invalid" }],
  ...over,
});

const SP_ID = "11111111-1111-1111-1111-111111111111";
const APP_ID = "22222222-2222-2222-2222-222222222222";

const spSignIn = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: "signin-1",
  createdDateTime: "2023-05-03T08:00:00Z",
  servicePrincipalId: SP_ID,
  servicePrincipalName: "Backup App",
  appId: APP_ID,
  resourceDisplayName: "Microsoft Graph",
  ipAddress: "198.51.100.7",
  clientCredentialType: "clientSecret",
  status: { errorCode: 0 },
  ...over,
});

describe("mapEntraAuditRows — happy path", () => {
  it("maps a role assignment to one row with the table's grade, the target and an IP IOC", () => {
    const sink = new Map<string, SiemIoc>();
    const rows = mapEntraAuditRows(roleAssignment(), sink, 2, noResolve, plain);
    expect(rows).toHaveLength(1);
    const [e] = rows;
    expect(e.description).toContain(
      "Entra audit: Add member to role by admin@example.invalid from 203.0.113.60",
    );
    expect(e.description).toContain("→ attacker@example.invalid");
    expect(e.severity).toBe("High");
    expect(e.mitre).toEqual(["T1098.003"]);
    expect(e.sources).toEqual(["Entra ID"]);
    expect(e.timestamp).toContain("2023-05-02T09:00:00");
    expect(e.canonical?.target).toMatchObject({ kind: "account", id: "u-target" });
    expect(e.canonical?.evidence?.rawRecords?.[0]).toMatchObject({
      source: "entra-audit",
      locator: "record:2",
    });
    expect([...sink.values()].some((i) => i.type === "ip" && i.value === "203.0.113.60")).toBe(true);
  });

  it("tags a failed record with its outcome", () => {
    const [e] = mapEntraAuditRows(roleAssignment({ result: "failure" }), new Map(), 0, noResolve, plain);
    expect(e.description).toContain("[failure]");
  });

  it("summarises extra targets as '+n more'", () => {
    const rec = roleAssignment({
      targetResources: [
        { type: "User", id: "a", userPrincipalName: "a@example.invalid" },
        { type: "User", id: "b", userPrincipalName: "b@example.invalid" },
      ],
    });
    const [e] = mapEntraAuditRows(rec, new Map(), 0, noResolve, plain);
    expect(e.description).toContain("→ a@example.invalid +1 more");
  });
});

describe("mapEntraAuditRows — UAL NotAgentic flag (#2484)", () => {
  const TARGET = "33333333-3333-4333-8333-333333333333";
  const ual = (Target: unknown[]): Record<string, unknown> => ({
    Id: "ual-2484",
    CreationTime: "2023-05-02T09:00:00Z",
    Workload: "AzureActiveDirectory",
    RecordType: 8,
    Operation: "Update user.",
    ResultStatus: "Success",
    OrganizationId: "tenant-1",
    UserId: "admin@example.invalid",
    UserType: 2,
    Actor: [{ ID: "admin@example.invalid", Type: 5 }],
    Target,
    ModifiedProperties: [],
  });

  it("shows the target's display name, never the NotAgentic flag", () => {
    const rec = ual([
      { ID: `User_${TARGET}`, Type: 2 },
      { ID: "NotAgentic", Type: 2 },
      { ID: "Jane Analyst", Type: 1 },
    ]);
    const [e] = mapEntraAuditRows(rec, new Map(), 0, noResolve, plain);
    expect(e.description).toContain("→ Jane Analyst");
    expect(e.description).not.toContain("NotAgentic");
    expect(e.canonical?.target).toMatchObject({ name: "Jane Analyst" });
  });

  it("with no display name, the flag word never appears in the row", () => {
    const rec = ual([
      { ID: `User_${TARGET}`, Type: 2 },
      { ID: "NotAgentic", Type: 2 },
    ]);
    const [e] = mapEntraAuditRows(rec, new Map(), 0, noResolve, plain);
    expect(e.description).not.toContain("NotAgentic");
    expect(JSON.stringify(e.canonical ?? {})).not.toContain("NotAgentic");
  });
});

describe("mapEntraAuditRows — malformed records", () => {
  it("returns no rows for a record that is neither export shape", () => {
    const sink = new Map<string, SiemIoc>();
    expect(mapEntraAuditRows({}, sink, 0, noResolve, plain)).toEqual([]);
    expect(sink.size).toBe(0);
  });

  it.each([
    ["targetResources as a string", roleAssignment({ targetResources: "not-an-array" })],
    ["targetResources with null entries", roleAssignment({ targetResources: [null, 7] })],
    [
      "modifiedProperties not an array",
      roleAssignment({ targetResources: [{ id: "x", modifiedProperties: "x" }] }),
    ],
    ["initiatedBy as null", roleAssignment({ initiatedBy: null })],
    ["an empty activity name", roleAssignment({ activityDisplayName: "" })],
  ])("does not throw on %s", (_name, rec) => {
    expect(() => mapEntraAuditRows(rec, new Map(), 0, noResolve, plain)).not.toThrow();
  });

  it("does not throw on a UAL record whose AuditData-style fields are the wrong type", () => {
    const ual = {
      Workload: "AzureActiveDirectory",
      RecordType: 8,
      Operation: "Add member to role.",
      ModifiedProperties: "not-an-array",
      Target: { not: "an array" },
      Actor: "nope",
    };
    expect(() => mapEntraAuditRows(ual, new Map(), 0, noResolve, plain)).not.toThrow();
  });

  it("does not throw on a UAL record with an unparseable AuditData string", () => {
    const ual = {
      Workload: "AzureActiveDirectory",
      RecordType: 8,
      Operation: "Add member to role.",
      AuditData: "{trunc",
    };
    expect(() => mapEntraAuditRows(ual, new Map(), 0, noResolve, plain)).not.toThrow();
  });
});

describe("isServicePrincipalSignIn", () => {
  it("is true for a sign-in with a service principal and no user", () => {
    expect(isServicePrincipalSignIn(spSignIn())).toBe(true);
  });

  it.each([
    ["a user sign-in", spSignIn({ userPrincipalName: "bob@example.invalid" })],
    ["no service principal id or name", spSignIn({ servicePrincipalId: "", servicePrincipalName: "" })],
    ["no status, resource or appId", { servicePrincipalId: SP_ID }],
    ["an empty record", {}],
  ])("is false for %s", (_name, rec) => {
    expect(isServicePrincipalSignIn(rec)).toBe(false);
  });
});

describe("readSpSignIn / mapSpSignIn", () => {
  it("reads the sign-in's identity, resource, credential and outcome", () => {
    const s = readSpSignIn(spSignIn());
    expect(s).toMatchObject({
      spId: SP_ID,
      appId: APP_ID,
      name: "Backup App",
      resourceName: "Microsoft Graph",
      ip: "198.51.100.7",
      credType: "clientSecret",
      code: 0,
      rejected: false,
      outcome: "success",
    });
  });

  it("maps a successful client-secret token issue to Low with an IP IOC", () => {
    const sink = new Map<string, SiemIoc>();
    const e = mapSpSignIn(spSignIn(), sink, 1);
    expect(e.severity).toBe("Low");
    expect(e.mitre).toEqual([]);
    expect(e.description).toContain(`Entra sign-in: application Backup App (${APP_ID})`);
    expect(e.description).toContain("token issued");
    expect(e.canonical?.event).toMatchObject({ category: "authentication", outcome: "success" });
    expect([...sink.values()].some((i) => i.type === "ip" && i.value === "198.51.100.7")).toBe(true);
  });

  it("grades a rejected workload credential Medium with T1078.004", () => {
    const e = mapSpSignIn(spSignIn({ status: { errorCode: 7000215 } }), new Map(), 0);
    expect(e.severity).toBe("Medium");
    expect(e.mitre).toEqual(["T1078.004"]);
    expect(e.description).toContain("invalid client secret");
  });

  it("grades any other failure Low and a missing status Info", () => {
    expect(mapSpSignIn(spSignIn({ status: { errorCode: "53003" } }), new Map(), 0).severity).toBe("Low");
    expect(mapSpSignIn(spSignIn({ status: undefined }), new Map(), 0).severity).toBe("Info");
  });

  it.each([
    ["an empty record", {}],
    ["status as a string", spSignIn({ status: "failed" })],
    ["a non-numeric errorCode", spSignIn({ status: { errorCode: "abc" } })],
  ])("does not throw on %s and reports an unknown outcome as Info", (_name, rec) => {
    expect(readSpSignIn(rec).outcome).toBe("unknown");
    expect(mapSpSignIn(rec, new Map(), 0).severity).toBe("Info");
  });

  it("drops a garbage IP rather than recording it as an IOC", () => {
    const sink = new Map<string, SiemIoc>();
    const e = mapSpSignIn(spSignIn({ ipAddress: "not-an-ip" }), sink, 0);
    expect(readSpSignIn(spSignIn({ ipAddress: "not-an-ip" })).ip).toBe("");
    expect(e.description).not.toContain("not-an-ip");
    expect(sink.size).toBe(0);
  });
});

// #2549 — Microsoft's own backend services provisioning service principals (app-only, UserType 4)
// are upkeep: Low, still in the forensic timeline. Keyed on the immutable app id or Microsoft's
// internal certificate actor shape — never the display name, never a public client, never a
// credential add, never a person.
describe("parseM365Audit — Microsoft first-party service principal provisioning (#2549)", () => {
  const SERVICE_MGMT_APP = "797f4846-ba00-4fd7-ba43-dac1f8f63013"; // Windows Azure Service Management API
  const AZURE_CLI = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";
  const THIRD_PARTY = "33333333-3333-4333-8333-333333333333";
  const SP_OBJECT = "44444444-4444-4444-8444-444444444444";
  const appActor = (name: string, appId: string) => [
    { ID: name, Type: 1 },
    { ID: appId, Type: 2 },
    { ID: `ServicePrincipal_${SP_OBJECT}`, Type: 2 },
    { ID: SP_OBJECT, Type: 2 },
    { ID: "ServicePrincipal", Type: 2 },
  ];
  const ual = (op: string, over: Record<string, unknown>) => ({
    CreationTime: "2026-03-01T10:00:00",
    Id: "00000000-0000-0000-0000-0000000000d1",
    Operation: op,
    OrganizationId: "00000000-0000-0000-0000-0000000000aa",
    RecordType: 8,
    ResultStatus: "Success",
    Workload: "AzureActiveDirectory",
    UserType: 4,
    UserId: `ServicePrincipal_${SP_OBJECT}`,
    Target: [
      { ID: "ServicePrincipal_55555555-5555-4555-8555-555555555555", Type: 2 },
      { ID: "Some App", Type: 1 },
    ],
    ...over,
  });
  const grade = (rec: Record<string, unknown>) => {
    const r = parseM365Audit(JSON.stringify([rec]), { aggregate: false });
    expect(r.events).toHaveLength(1);
    return r.events[0];
  };

  it("a listed Microsoft backend service adding or updating a service principal is Low with no technique", () => {
    for (const op of ["Add service principal.", "Update service principal."]) {
      const e = grade(ual(op, { Actor: appActor("Windows Azure Service Management API", SERVICE_MGMT_APP) }));
      expect(e.severity).toBe("Low");
      expect(e.mitreTechniques).toEqual([]);
    }
  });

  it("Microsoft's internal certificate actor (UserId Certificate, type Other) is Low", () => {
    const e = grade(
      ual("Add service principal.", {
        UserId: "Certificate",
        Actor: [
          { ID: "Microsoft Azure AD Internal - Jit Provisioning", Type: 1 },
          { ID: "Certificate", Type: 2 },
          { ID: "Other", Type: 2 },
        ],
      }),
    );
    expect(e.severity).toBe("Low");
  });

  it("a third-party app named like a Microsoft service stays High (the display name is never read)", () => {
    const e = grade(
      ual("Add service principal.", { Actor: appActor("Microsoft Online Services", THIRD_PARTY) }),
    );
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1098.001");
  });

  it("an app NAMED with the app id of a Microsoft service stays High (#4325)", () => {
    const [name, , ...ids] = appActor(SERVICE_MGMT_APP, THIRD_PARTY);
    const prefixed = { ...name, ID: `ServicePrincipal_${SERVICE_MGMT_APP}` };
    const lists = [name, prefixed].flatMap((n) => [
      [n, { ID: THIRD_PARTY, Type: 2 }, ...ids],
      [n, ...ids],
      [...ids, n],
    ]);
    for (const Actor of lists) {
      const e = grade(ual("Add service principal.", { Actor }));
      expect(e.severity).toBe("High");
      expect(e.canonical?.actor?.id).toBe(SP_OBJECT);
    }
  });

  it("a public client (Azure CLI) acting app-only stays High", () => {
    const e = grade(ual("Add service principal.", { Actor: appActor("Microsoft Azure CLI", AZURE_CLI) }));
    expect(e.severity).toBe("High");
  });

  it("a credential add by a first-party service stays High", () => {
    const e = grade(
      ual("Add service principal credentials.", {
        Actor: appActor("Windows Azure Service Management API", SERVICE_MGMT_APP),
      }),
    );
    expect(e.severity).toBe("High");
  });

  it("a person (UPN actor) adding a service principal stays High, whatever client they used", () => {
    const e = grade(
      ual("Add service principal.", {
        UserType: 0,
        UserId: "admin@example.test",
        Actor: [
          { ID: "admin@example.test", Type: 5 },
          { ID: SERVICE_MGMT_APP, Type: 2 },
          { ID: "User_66666666-6666-4666-8666-666666666666", Type: 2 },
          { ID: "User", Type: 2 },
        ],
      }),
    );
    expect(e.severity).toBe("High");
  });
});

// #3723 — a long role or owner name is whole in the stored description on every row shape: the
// name sits in the reserved object slot with the member, never in the 90-char posture slot.
describe("mapEntraAuditRows — long role and owner names are never clipped (#3723)", () => {
  // 62 characters: stored at 60 (NAME_MAX). Every name here is synthetic.
  const ROLE_62 = "Synthetic Tenant Identity Governance Approver Role For Break-Gl";
  const ROLE = ROLE_62.slice(0, 60);
  const SP_LONG = "Synthetic Backup And Reporting Connector For Finance Tenant 1";
  const UPN_LONG = "helpdesk.operations.contractor.synth.0042@corp-sub.example.co";
  // The stored label: 60 characters at most, trailing space trimmed.
  const SP_60 = SP_LONG.slice(0, 60).trimEnd();
  const UPN_60 = UPN_LONG.slice(0, 60).trimEnd();
  const roleRow = (activity: string, result: string, over: Record<string, unknown> = {}) =>
    roleAssignment({
      activityDisplayName: activity,
      result,
      targetResources: [
        {
          type: "ServicePrincipal",
          id: SP_ID,
          displayName: SP_LONG,
          modifiedProperties: [
            { displayName: "Role.DisplayName", oldValue: null, newValue: ROLE_62 },
            { displayName: "Role.ObjectID", oldValue: null, newValue: "role-obj-synth" },
          ],
        },
      ],
      ...over,
    });
  const describeOf = (rec: Record<string, unknown>): string => {
    const rows = mapEntraAuditRows(rec, new Map(), 2, noResolve, plain);
    expect(rows).toHaveLength(1);
    return rows[0].description;
  };
  const shapes: Array<[string, string, string]> = [
    ["eligible grant", "Add eligible member to role", "success"],
    ["failed eligible grant", "Add eligible member to role", "failure"],
    ["failed grant", "Add member to role", "failure"],
    ["failed activation", "Add member to role completed (PIM activation)", "failure"],
    ["timed-out activation", "Add member to role completed (PIM activation)", "timeout"],
    ["failed removal", "Remove eligible member from role", "failure"],
  ];
  for (const [name, activity, result] of shapes) {
    it(`${name}: the whole stored role name and the whole member`, () => {
      const d = describeOf(roleRow(activity, result));
      const dir = /^remove/i.test(activity) ? "from" : "to";
      expect(d).toContain(`${ROLE} ${dir} service principal ${SP_60}`);
    });
  }
  it("a self-grant by the service principal keeps the whole role name and member", () => {
    const d = describeOf(
      roleRow("Add member to role", "success", {
        initiatedBy: { app: { appId: APP_ID, servicePrincipalId: SP_ID, displayName: SP_LONG } },
      }),
    );
    expect(d).toContain("self-grant: assigns directory role");
    expect(d).toContain(`${ROLE} to service principal ${SP_60}`);
  });
  it("a failed eligible grant reads attempt, outcome, then role and member", () => {
    const d = describeOf(roleRow("Add eligible member to role", "failure"));
    expect(d).toContain(
      `attempted to assign eligible directory role — failed ${ROLE} to service principal ${SP_60}`,
    );
  });
  it("a PIM activation is worded by its verb, with no redundant suffix", () => {
    const d = describeOf(roleRow("Add member to role completed (PIM activation)", "success"));
    expect(d).toContain(`activates directory role ${ROLE} to service principal ${SP_60}`);
    // The operation name in the head still says so; the grant clause no longer repeats it.
    expect(d).not.toContain(`${SP_60} (PIM activation)`);
  });
  it("a failed owner add keeps the whole owner and the whole application", () => {
    const d = describeOf(
      roleAssignment({
        activityDisplayName: "Add owner to service principal",
        result: "failure",
        targetResources: [
          { type: "User", id: "u-owner", userPrincipalName: UPN_LONG },
          { type: "ServicePrincipal", id: SP_ID, displayName: SP_LONG },
        ],
      }),
    );
    expect(d).toContain(`attempted to add owner — failed ${UPN_60} to service principal ${SP_60}`);
  });
});

// #3742 — a long permission name is whole in the stored description on every row shape: the name
// leads the reserved object slot, never the 90-char posture slot the failure wording shares. The
// grantee and the consent reach are whole too; only recoverable text and curated wording give way.
describe("mapEntraAuditRows — long permission names are never clipped (#3742)", () => {
  const GRAPH_APP = "00000003-0000-0000-c000-000000000000";
  const GRAPH_SP = "3c8e4d2b-2222-4bbb-9ccc-000000000002";
  const OTHER_APP = "44444444-5555-6666-7777-888888888888";
  // Real Microsoft Graph permission names (43 and 55 characters).
  const NAME_43 = "DeviceManagementServiceConfig.ReadWrite.All";
  const NAME_55 = "DeviceManagementManagedDevices.PrivilegedOperations.All";
  // Every display name here is synthetic; the stored label is 60 characters, trailing space trimmed.
  const SP_LONG = "Synthetic Backup And Reporting Connector For Finance Tenant 1";
  const SP_60 = SP_LONG.slice(0, 60).trimEnd();
  const API_LONG = "Synthetic Line Of Business Records Archive Service Endpoint1";
  const prop = (displayName: string, newValue: unknown) => ({ displayName, oldValue: null, newValue });
  const appRole = (
    value: string,
    result: string,
    opts: { remove?: boolean; appId?: string; apiName?: string; over?: Record<string, unknown> } = {},
  ) =>
    roleAssignment({
      activityDisplayName: opts.remove
        ? "Remove app role assignment from service principal"
        : "Add app role assignment to service principal",
      result,
      targetResources: [
        {
          type: "ServicePrincipal",
          id: GRAPH_SP,
          displayName: opts.apiName ?? "Microsoft Graph",
          modifiedProperties: [
            prop("AppRole.Id", "role-id-synth"),
            prop("AppRole.Value", value),
            prop("ServicePrincipal.AppId", APP_ID),
            prop("ServicePrincipal.DisplayName", SP_LONG),
            prop("ServicePrincipal.ObjectID", SP_ID),
            prop("TargetId.ServicePrincipalNames", [opts.appId ?? GRAPH_APP]),
          ],
        },
      ],
      ...opts.over,
    });
  const delegated = (scope: string, result: string, consentType: string) =>
    roleAssignment({
      activityDisplayName: "Add delegated permission grant",
      result,
      targetResources: [
        {
          type: "ServicePrincipal",
          id: GRAPH_SP,
          displayName: "Microsoft Graph",
          modifiedProperties: [
            prop("DelegatedPermissionGrant.Scope", scope),
            prop("DelegatedPermissionGrant.ConsentType", consentType),
            prop("DelegatedPermissionGrant.PrincipalId", "9f9f9f9f-aaaa-4bbb-8ccc-000000000009"),
            prop("ServicePrincipal.ObjectID", SP_ID),
            prop("ServicePrincipal.DisplayName", SP_LONG),
            prop("TargetId.ServicePrincipalNames", [GRAPH_APP]),
          ],
        },
      ],
    });
  const describeOf = (rec: Record<string, unknown>): string => {
    const rows = mapEntraAuditRows(rec, new Map(), 2, noResolve, plain);
    expect(rows).toHaveLength(1);
    return rows[0].description;
  };

  const outcomes: Array<[string, string]> = [
    ["failure", "failed"],
    ["timeout", "timed out"],
    ["unknownFutureValue", "result unknown"],
  ];
  for (const [result, word] of outcomes) {
    for (const name of [NAME_43, NAME_55]) {
      it(`a ${result} application grant keeps the whole ${name.length}-char name and grantee`, () => {
        const d = describeOf(appRole(name, result));
        expect(d).toContain(
          `attempted to grant application permission — ${word} ${name} on Microsoft Graph for ${SP_60}`,
        );
      });
    }
  }
  it("a failed revoke keeps the whole name", () => {
    const d = describeOf(appRole(NAME_55, "failure", { remove: true }));
    expect(d).toContain(
      `attempted to revoke application permission — failed ${NAME_55} on Microsoft Graph for ${SP_60}`,
    );
  });
  it("a self-grant keeps the whole name; the success sentence is the one the tag rules match", () => {
    const d = describeOf(
      appRole(NAME_55, "success", {
        over: { initiatedBy: { app: { appId: APP_ID, servicePrincipalId: SP_ID, displayName: "Sync" } } },
      }),
    );
    expect(d).toContain(
      `self-grant: grants application permission ${NAME_55} on Microsoft Graph for ${SP_60}`,
    );
  });
  it("a failed one-user delegated grant keeps the name, the grantee and 'for one user'", () => {
    const d = describeOf(delegated(NAME_55, "failure", "Principal"));
    expect(d).toContain(`attempted to grant delegated permission — failed ${NAME_55} on `);
    expect(d).toContain(` for ${SP_60} (for one user)`);
  });
  it("a failed all-users delegated grant keeps the name, the grantee and 'for all users'", () => {
    const d = describeOf(delegated(NAME_55, "failure", "AllPrincipals"));
    expect(d).toContain(`— failed ${NAME_55} on `);
    expect(d).toContain(` for ${SP_60} (for all users)`);
  });
  it("an unidentified API with a long name gives way before the permission and the grantee", () => {
    const d = describeOf(appRole(NAME_55, "failure", { appId: OTHER_APP, apiName: API_LONG }));
    expect(d).toContain(`— failed ${NAME_55} on API Synthetic`);
    expect(d).toMatch(new RegExp(`… for ${SP_60}`));
    expect(d).toContain("API not identified in this record");
  });
  it("an ordinary success row reads exactly as before", () => {
    const d = describeOf(appRole("Mail.Read", "success"));
    expect(d).toContain("grants application permission Mail.Read on Microsoft Graph for ");
  });
});

// #3743 — a credential row keeps the whole key id and the whole key name on every row shape: both sit
// in the reserved object slot with the application, never in the 90-char posture slot the failure
// wording shares (a failed certificate row used to cut the key id itself).
describe("mapEntraAuditRows — credential key ids and names are never clipped (#3743)", () => {
  // Every value here is synthetic. A 36-char GUID key id and a 40-char key name.
  const KEY_ID = "8f3c2a1e-5b7d-4c9e-a1f2-3d4e5f6a7b8c";
  const KEY_NAME = "Terraform pipeline client secret 2024Q2x";
  const SP_LONG = "Synthetic Backup And Reporting Connector For Finance Tenant 1";
  const SP_60 = SP_LONG.slice(0, 60).trimEnd();
  const key = (type: string) =>
    `[KeyIdentifier=${KEY_ID},KeyType=${type},KeyUsage=Verify,DisplayName=${KEY_NAME}]`;
  const credRow = (type: string, result: string, remove: boolean) => {
    const listed = JSON.stringify([key(type)]);
    return roleAssignment({
      activityDisplayName: remove
        ? "Remove service principal credentials"
        : "Add service principal credentials",
      result,
      targetResources: [
        {
          type: "ServicePrincipal",
          id: SP_ID,
          displayName: SP_LONG,
          modifiedProperties: [
            {
              displayName: "KeyDescription",
              oldValue: remove ? listed : JSON.stringify([]),
              newValue: remove ? JSON.stringify([]) : listed,
            },
          ],
        },
      ],
    });
  };
  const describeOf = (rec: Record<string, unknown>): string => {
    const rows = mapEntraAuditRows(rec, new Map(), 2, noResolve, plain);
    expect(rows).toHaveLength(1);
    return rows[0].description;
  };
  const outcomes: Array<[string, string]> = [
    ["success", ""],
    ["failure", "failed"],
    ["timeout", "timed out"],
    ["unknownFutureValue", "result unknown"],
  ];
  for (const type of ["Password", "AsymmetricX509Cert"]) {
    for (const remove of [false, true]) {
      for (const [result, word] of outcomes) {
        it(`${type} ${remove ? "remove" : "add"}, ${result}: whole key id, whole name, outcome and app`, () => {
          const d = describeOf(credRow(type, result, remove));
          const count = remove ? 0 : 1;
          const posture = word
            ? `attempted to ${remove ? "remove" : "add"} ${type} credential (${count} now) — ${word}`
            : `${remove ? "removes" : "adds"} ${type} credential (${count} now)`;
          expect(d).toContain(`${posture} ${KEY_ID} "${KEY_NAME}" for ${SP_60}`);
        });
      }
    }
  }
  it("an owner row on a 61-char owner name cut at a space has no double space", () => {
    const d = describeOf(
      roleAssignment({
        activityDisplayName: "Add owner to service principal",
        targetResources: [
          { type: "User", id: "u-owner", displayName: SP_LONG },
          { type: "ServicePrincipal", id: SP_ID, displayName: SP_LONG },
        ],
      }),
    );
    expect(d).toContain(`adds owner ${SP_60} to service principal ${SP_60}`);
    expect(d).not.toContain("  ");
  });
});
