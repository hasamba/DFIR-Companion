// The two Entra audit shapes read into one view (#931 item 1): identities by shape, values
// JSON-first and bounded, the credential and consent composites parsed into fields.
import { describe, expect, it } from "vitest";
import {
  isEntraUalRecord,
  normalizeOperation,
  parseAuditValue,
  parseConsentPermissions,
  parseKeyDescriptions,
  readEntraAuditRecord,
} from "../../src/analysis/entraAuditRecord.js";

const SP = "2b7f3c1a-1111-4aaa-8bbb-000000000001";
const GRAPH_SP = "3c8e4d2b-2222-4bbb-9ccc-000000000002";
const USER = "4d9f5e3c-3333-4ccc-addd-000000000003";

describe("normalizeOperation", () => {
  it("maps every dash variant to the ASCII hyphen, collapses whitespace, strips the trailing period", () => {
    for (const dash of ["-", "–", "—", "−"]) {
      expect(normalizeOperation(`Update application ${dash}  Certificates and secrets management.`)).toBe(
        "Update application - Certificates and secrets management",
      );
    }
  });
});

describe("parseAuditValue", () => {
  it("reads JSON-encoded, plain and over-bound values", () => {
    expect(parseAuditValue('["Directory.ReadWrite.All"]').value).toEqual(["Directory.ReadWrite.All"]);
    expect(parseAuditValue('"AppRoleAssignment.ReadWrite.All"').value).toBe(
      "AppRoleAssignment.ReadWrite.All",
    );
    expect(parseAuditValue("true").value).toBe(true);
    expect(parseAuditValue("plain text").value).toBe("plain text");
    const big = parseAuditValue("x".repeat(5000));
    expect(big.unreadable).toBe(true);
    expect(big.rawDigest).toMatch(/^[0-9a-f]{16}$/);
    expect(parseAuditValue("a").rawDigest).not.toBe(parseAuditValue("b").rawDigest);
  });
});

describe("parseKeyDescriptions", () => {
  it("reads the four named fields of each bracketed credential and drops anything else", () => {
    const list = parseKeyDescriptions([
      "[KeyIdentifier=9c1d2e3f-0000-4000-8000-000000000001,KeyType=Password,KeyUsage=Verify,DisplayName=deploy]",
      "[KeyIdentifier=9c1d2e3f-0000-4000-8000-000000000002,KeyType=AsymmetricX509Cert,KeyUsage=Verify,DisplayName=CN=x,Value=SHOULD-NOT-SURVIVE]",
      "not a credential",
    ]);
    expect(list).toHaveLength(2);
    expect(list[0]).toEqual({
      keyId: "9c1d2e3f-0000-4000-8000-000000000001",
      keyType: "Password",
      usage: "Verify",
      displayName: "deploy",
    });
    expect(list[1].keyType).toBe("AsymmetricX509Cert");
    expect(JSON.stringify(list)).not.toContain("SHOULD-NOT-SURVIVE");
  });
});

describe("parseConsentPermissions", () => {
  it("parses the composite '[] => [[…]]' form into entries with split scopes", () => {
    const v = `[] => [[Id: abc-1, ClientId: ${SP}, PrincipalId: ${USER}, ResourceId: ${GRAPH_SP}, ConsentType: Principal, Scope: Mail.Read openid profile, CreatedDateTime: 2024-01-01, ExpiryTime: ], [Id: abc-2, ClientId: ${SP}, PrincipalId: , ResourceId: ${GRAPH_SP}, ConsentType: AllPrincipals, Scope: User.Read.All]]`;
    const entries = parseConsentPermissions(v);
    expect(entries).toHaveLength(2);
    expect(entries[0]).toMatchObject({
      id: "abc-1",
      clientId: SP,
      principalId: USER,
      resourceId: GRAPH_SP,
      consentType: "Principal",
      scopes: ["Mail.Read", "openid", "profile"],
    });
    expect(entries[1]).toMatchObject({
      consentType: "AllPrincipals",
      principalId: "",
      scopes: ["User.Read.All"],
    });
  });
  it("returns nothing for text without consent entries", () => {
    expect(parseConsentPermissions("[] => []")).toEqual([]);
    expect(parseConsentPermissions(42)).toEqual([]);
  });
});

describe("readEntraAuditRecord — Graph shape", () => {
  it("reads the initiator, every target, and every target's properties with their index", () => {
    const r = readEntraAuditRecord({
      id: "rec-1",
      activityDateTime: "2024-05-01T10:00:00Z",
      activityDisplayName: "Add app role assignment to service principal",
      result: "success",
      initiatedBy: {
        user: { id: USER, userPrincipalName: "admin@example.invalid", ipAddress: "203.0.113.5" },
      },
      targetResources: [
        {
          id: GRAPH_SP,
          displayName: "Microsoft Graph",
          type: "ServicePrincipal",
          modifiedProperties: [
            { displayName: "AppRole.Value", oldValue: null, newValue: '"Mail.Read"' },
            { displayName: "ServicePrincipal.ObjectID", oldValue: null, newValue: `"${SP}"` },
          ],
        },
      ],
    })!;
    expect(r.shape).toBe("graph");
    expect(r.initiator).toMatchObject({
      kind: "user",
      id: USER,
      upn: "admin@example.invalid",
      ip: "203.0.113.5",
    });
    expect(r.targets[0]).toMatchObject({ type: "ServicePrincipal", id: GRAPH_SP, name: "Microsoft Graph" });
    expect(r.props.map((p) => [p.name, p.newValue, p.targetIndex])).toEqual([
      ["AppRole.Value", "Mail.Read", 0],
      ["ServicePrincipal.ObjectID", SP, 0],
    ]);
    expect(r.outcome).toBe("success");
  });
  it("an app initiator is read by its service principal id", () => {
    const r = readEntraAuditRecord({
      activityDisplayName: "Add service principal credentials",
      result: "failure",
      initiatedBy: { app: { appId: "app-1", servicePrincipalId: SP, displayName: "Sync" } },
      targetResources: [],
    })!;
    expect(r.initiator).toMatchObject({ kind: "app", id: SP, appId: "app-1", name: "Sync" });
    expect(r.outcome).toBe("failure");
  });
});

describe("readEntraAuditRecord — UAL shape", () => {
  it("groups Actor/Target entries by shape — GUID, UPN, type label — and ignores the numeric Type", () => {
    const r = readEntraAuditRecord({
      Id: "ual-1",
      CreationTime: "2024-05-01T10:00:00Z",
      Workload: "AzureActiveDirectory",
      Operation: "Add member to role.",
      ResultStatus: "Success",
      OrganizationId: "tenant-1",
      ActorIpAddress: "203.0.113.9",
      Actor: [
        { ID: "admin@example.invalid", Type: 5 },
        { ID: "User", Type: 2 },
        { ID: USER, Type: 3 },
      ],
      Target: [
        { ID: "svc-sync", Type: 1 },
        { ID: "ServicePrincipal", Type: 2 },
        { ID: SP, Type: 3 },
      ],
      ModifiedProperties: [
        { Name: "Role.DisplayName", NewValue: "Global Administrator", OldValue: "" },
        { Name: "Role.TemplateId", NewValue: "62e90394-69f5-4237-9190-012177145e10", OldValue: "" },
      ],
    })!;
    expect(r.shape).toBe("ual");
    expect(r.operation).toBe("Add member to role");
    expect(r.tenant).toBe("tenant-1");
    expect(r.initiator).toMatchObject({
      kind: "user",
      id: USER,
      upn: "admin@example.invalid",
      ip: "203.0.113.9",
    });
    expect(r.targets).toEqual([{ type: "ServicePrincipal", id: SP, name: "svc-sync", upn: "" }]);
    expect(r.props.map((p) => [p.name, p.newValue, p.targetIndex])).toEqual([
      ["Role.DisplayName", "Global Administrator", -1],
      ["Role.TemplateId", "62e90394-69f5-4237-9190-012177145e10", -1],
    ]);
  });
  it("reads Microsoft's multi-identifier layout: one actor over UPN, PUID, prefixed id, guid and label; one target likewise", () => {
    const r = readEntraAuditRecord({
      Workload: "AzureActiveDirectory",
      RecordType: 8,
      Operation: "Add app role assignment to service principal.",
      ResultStatus: "Success",
      UserId: "admin@example.invalid",
      UserType: 2,
      UserKey: "10030000A6C4D0C6",
      Actor: [
        { ID: "admin@example.invalid", Type: 5 },
        { ID: "10030000A6C4D0C6", Type: 3 },
        { ID: `User_${USER}`, Type: 2 },
        { ID: USER, Type: 2 },
        { ID: "User", Type: 2 },
      ],
      Target: [
        { ID: `ServicePrincipal_${GRAPH_SP}`, Type: 2 },
        { ID: GRAPH_SP, Type: 2 },
        { ID: "ServicePrincipal", Type: 2 },
        { ID: "Microsoft Graph", Type: 1 },
      ],
      ModifiedProperties: [],
    })!;
    expect(r.initiator).toMatchObject({ kind: "user", id: USER, upn: "admin@example.invalid" });
    expect(r.initiator.name).not.toBe("10030000A6C4D0C6");
    expect(r.targets).toEqual([{ type: "ServicePrincipal", id: GRAPH_SP, name: "Microsoft Graph", upn: "" }]);
  });
  it("two prefixed ids with different guids are two targets; an application actor is read from UserType", () => {
    const r = readEntraAuditRecord({
      Workload: "AzureActiveDirectory",
      RecordType: 8,
      Operation: "Add owner to service principal.",
      ResultStatus: "Success",
      UserId: "app-1-client-id",
      UserType: 6,
      Actor: [
        { ID: `ServicePrincipal_${SP}`, Type: 2 },
        { ID: SP, Type: 2 },
        { ID: "ServicePrincipal", Type: 2 },
      ],
      Target: [
        { ID: `User_${USER}`, Type: 2 },
        { ID: USER, Type: 2 },
        { ID: "u@example.invalid", Type: 5 },
        { ID: "User", Type: 2 },
        { ID: `ServicePrincipal_${GRAPH_SP}`, Type: 2 },
        { ID: GRAPH_SP, Type: 2 },
        { ID: "ServicePrincipal", Type: 2 },
        { ID: "svc-b", Type: 1 },
      ],
      ModifiedProperties: [],
    })!;
    expect(r.initiator).toMatchObject({ kind: "app", id: SP });
    expect(r.targets.map((t) => [t.type, t.id, t.upn || t.name])).toEqual([
      ["User", USER, "u@example.invalid"],
      ["ServicePrincipal", GRAPH_SP, "svc-b"],
    ]);
  });
  it("a sign-in record (RecordType 15, or a logon operation without a RecordType) is never a directory record", () => {
    const sts = {
      Workload: "AzureActiveDirectory",
      RecordType: 15,
      Operation: "UserLoggedIn",
      ResultStatus: "Succeeded",
      Actor: [{ ID: "u@example.invalid", Type: 5 }],
      Target: [{ ID: "Windows Azure Active Directory", Type: 0 }],
    };
    expect(isEntraUalRecord(sts)).toBe(false);
    expect(isEntraUalRecord({ ...sts, RecordType: undefined, Operation: "UserLoginFailed" })).toBe(false);
    expect(isEntraUalRecord({ ...sts, RecordType: 8, Operation: "Add member to role." })).toBe(true);
    expect(
      isEntraUalRecord({ Workload: "AzureActiveDirectory", Operation: "Add member to role.", Target: [] }),
    ).toBe(true);
  });
  it("an Actor typed ServicePrincipal is an app initiator", () => {
    const r = readEntraAuditRecord({
      Workload: "AzureActiveDirectory",
      Operation: "Add app role assignment to service principal.",
      ResultStatus: "Success",
      Actor: [
        { ID: "Sync", Type: 1 },
        { ID: "ServicePrincipal", Type: 2 },
        { ID: SP, Type: 3 },
      ],
      Target: [],
      ModifiedProperties: [],
    })!;
    expect(r.initiator).toMatchObject({ kind: "app", id: SP, name: "Sync" });
  });
  // #2484: real UAL exports carry a `NotAgentic` flag pair inside a Target identity. It is a flag
  // word, not an identifier, so it must never become the target's name.
  const ualTargets = (Target: unknown[]) =>
    readEntraAuditRecord({
      Workload: "AzureActiveDirectory",
      RecordType: 8,
      Operation: "Update user.",
      ResultStatus: "Success",
      UserId: "admin@example.invalid",
      UserType: 2,
      Actor: [{ ID: "admin@example.invalid", Type: 5 }],
      Target,
      ModifiedProperties: [],
    })!.targets;
  it("a NotAgentic flag pair before the display name does not become the target's name", () => {
    expect(
      ualTargets([
        { ID: `User_${USER}`, Type: 2 },
        { ID: USER, Type: 2 },
        { ID: "NotAgentic", Type: 2 },
        { ID: "Jane Analyst", Type: 1 },
      ]),
    ).toEqual([{ type: "User", id: USER, name: "Jane Analyst", upn: "" }]);
  });
  it("a NotAgentic flag pair after the display name is ignored", () => {
    expect(
      ualTargets([
        { ID: `User_${USER}`, Type: 2 },
        { ID: "Jane Analyst", Type: 1 },
        { ID: "NotAgentic", Type: 2 },
      ]),
    ).toEqual([{ type: "User", id: USER, name: "Jane Analyst", upn: "" }]);
  });
  it("with no display name the identity keeps its id and an empty name", () => {
    expect(
      ualTargets([
        { ID: `User_${USER}`, Type: 2 },
        { ID: "NotAgentic", Type: 2 },
      ]),
    ).toEqual([{ type: "User", id: USER, name: "", upn: "" }]);
    expect(
      ualTargets([
        { ID: "NotAgentic", Type: 2 },
        { ID: USER, Type: 2 },
      ]),
    ).toEqual([{ type: "", id: USER, name: "", upn: "" }]);
    expect(ualTargets([{ ID: "notagentic", Type: 2 }])).toEqual([]);
  });
  it("recognises only AzureActiveDirectory records with identity or property arrays", () => {
    expect(isEntraUalRecord({ Workload: "AzureActiveDirectory", Target: [] })).toBe(true);
    expect(isEntraUalRecord({ Workload: "Exchange", Operation: "Set-InboxRule" })).toBe(false);
    expect(readEntraAuditRecord({ Workload: "Exchange", Operation: "Set-InboxRule" })).toBeNull();
  });
});

// #4225: the unified log writes an acting application as its name, its app id, then its object id.
describe("readEntraAuditRecord — the ids of a UAL application actor", () => {
  const APP = "5e0a6f4d-4444-4ddd-beee-000000000004";
  const OTHER = "5e0a6f4d-4444-4ddd-beee-000000000005";
  const EMPTY = "00000000-0000-0000-0000-000000000000";
  const objectPairs = [`ServicePrincipal_${SP}`, SP, "ServicePrincipal"];
  const actor = (ids: string[], over: Record<string, unknown> = {}) =>
    readEntraAuditRecord({
      Workload: "AzureActiveDirectory",
      RecordType: 8,
      Operation: "Add member to role.",
      ResultStatus: "Success",
      UserId: `ServicePrincipal_${SP}`,
      UserType: 4,
      Actor: ids.map((ID) => ({ ID, Type: 2 })),
      ...over,
    })!.initiator;

  it("reads the prefixed id as the object id and the one before it as the app id", () => {
    const want = { kind: "app", id: SP, appId: APP, name: "Sync", objectIds: [SP] };
    expect(actor(["Sync", APP, ...objectPairs])).toMatchObject(want);
    const upper = objectPairs.map((x) => x.replace(SP, SP.toUpperCase()));
    expect(actor(["Sync", APP.toUpperCase(), ...upper])).toMatchObject(want);
  });

  it("does not take a user id that repeats the object id for the app id", () => {
    expect(actor(["Sync", APP, ...objectPairs], { UserId: SP, UserType: 6 })).toMatchObject({
      id: SP,
      appId: APP,
    });
    expect(actor([...objectPairs, "Sync"], { UserId: SP, UserType: 6 })).toMatchObject({
      id: SP,
      appId: "",
      objectIds: [SP],
    });
  });

  it("gives no app id when the list does not say which one it is", () => {
    expect(actor(["Sync", APP, OTHER, ...objectPairs])).toMatchObject({ id: SP, appId: "" });
    expect(actor(["Sync", EMPTY, ...objectPairs]).appId).toBe("");
    expect(actor(["Sync", APP, ...objectPairs, `ServicePrincipal_${GRAPH_SP}`]).appId).toBe("");
    expect(actor(["Sync", APP, ...objectPairs], { UserId: `ServicePrincipal_${GRAPH_SP}` }).appId).toBe("");
    expect(actor(["Sync", APP, SP, "ServicePrincipal"], { UserId: "" }).appId).toBe("");
  });

  // #4325: the owner of an application chooses its name.
  it("never lets the display name act as an id, a user or a type", () => {
    for (const name of [OTHER, "User", "a@example.invalid", `User_${USER}`, `ServicePrincipal_${GRAPH_SP}`])
      expect(actor([name, APP, ...objectPairs])).toMatchObject({
        kind: "app",
        id: SP,
        appId: APP,
        name,
        upn: "",
        objectIds: [SP],
      });
    for (const name of [OTHER, "User", `User_${USER}`, `ServicePrincipal_${GRAPH_SP}`])
      expect(actor([name, ...objectPairs])).toMatchObject({ id: SP, appId: "", name, objectIds: [SP] });
    expect(actor(["", APP, ...objectPairs])).toMatchObject({ id: SP, appId: APP });
    expect(actor([...objectPairs, OTHER])).toMatchObject({ id: SP, appId: "" });
    expect(actor([APP, OTHER, APP, ...objectPairs]).appId).toBe("");
  });

  it("reads a user before the ids as a user when the record does not name the application as the actor", () => {
    const user = ["admin@example.invalid", APP, ...objectPairs];
    expect(actor(user, { UserId: "admin@example.invalid", UserType: 0 }).appId).toBe("");
    expect(actor(user, { UserId: "" })).toMatchObject({ appId: "", upn: "admin@example.invalid" });
  });

  it("gives no app id when a user is in the list too", () => {
    expect(actor(["Sync", APP, ...objectPairs, "admin@example.invalid"]).appId).toBe("");
    expect(actor([APP, `User_${USER}`, USER, "User", ...objectPairs]).appId).toBe("");
    expect(actor([APP, "User", ...objectPairs]).appId).toBe("");
    expect(actor(["Sync", APP, ...objectPairs], { UserId: `User_${USER}` }).appId).toBe("");
  });
});
