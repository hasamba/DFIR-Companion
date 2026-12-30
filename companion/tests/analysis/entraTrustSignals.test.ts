// Entra and Microsoft 365 changes that stayed Info, so the AI never read them: a domain's federation,
// a user's sync identity, security defaults, cross-tenant access, a device code sign-in and a new
// SharePoint site administrator. Synthetic records, through the public import path. The operation
// names are Microsoft's own (Entra audit activity reference).
import { describe, expect, it } from "vitest";
import { decodeIamChange } from "../../src/analysis/iamChange.js";
import { parseM365Audit } from "../../src/analysis/m365Import.js";

const TENANT = "00000000-0000-4000-8000-0000000000aa";
type Row = Record<string, unknown>;
type Prop = [name: string, oldValue: unknown, newValue: unknown];

const graph = (activity: string, props: Prop[] = [], over: Row = {}): Row => ({
  id: "Directory_00000000-0000-4000-8000-00000000f101",
  activityDateTime: "2026-06-03T07:00:15Z",
  activityDisplayName: activity,
  category: "DirectoryManagement",
  result: "success",
  initiatedBy: {
    user: {
      id: "33333333-0000-4000-8000-000000000001",
      userPrincipalName: "admin@example.com",
      ipAddress: "203.0.113.41",
    },
  },
  targetResources: [
    {
      id: "44444444-0000-4000-8000-000000000002",
      type: "Other",
      displayName: "example.com",
      modifiedProperties: props.map(([displayName, oldValue, newValue]) => ({
        displayName,
        oldValue,
        newValue,
      })),
    },
  ],
  ...over,
});

const ual = (operation: string, props: Prop[] = [], over: Row = {}): Row => ({
  CreationTime: "2026-06-03T07:00:15",
  Id: "00000000-0000-4000-8000-00000000f001",
  Operation: operation,
  OrganizationId: TENANT,
  RecordType: 8,
  ResultStatus: "Success",
  UserType: 0,
  Workload: "AzureActiveDirectory",
  ObjectId: "example.com",
  UserId: "admin@example.com",
  ClientIP: "203.0.113.41",
  ModifiedProperties: props.map(([Name, OldValue, NewValue]) => ({ Name, OldValue, NewValue })),
  ...over,
});

const signIn = (over: Row = {}): Row => ({
  id: "dddddddd-0000-4000-8000-000000000001",
  createdDateTime: "2026-06-03T07:00:15Z",
  userPrincipalName: "alice@example.com",
  appDisplayName: "Microsoft Office",
  ipAddress: "198.51.100.7",
  status: { errorCode: 0 },
  resourceTenantId: TENANT,
  ...over,
});

const events = (...records: Row[]) => parseM365Audit(JSON.stringify(records)).events;
const only = (...records: Row[]) => {
  const all = events(...records);
  expect(all).toHaveLength(1);
  return all[0];
};

describe("domain federation", () => {
  it.each(["Set federation settings on domain", "Set domain authentication"])(
    "grades %s Medium in both logs",
    (operation) => {
      for (const rec of [graph(operation), ual(`${operation}.`)]) {
        const e = only(rec);
        expect(e.severity).toBe("Medium");
        expect(e.mitreTechniques).toContain("T1484.002");
        expect(e.description).toContain("changes how a domain signs in");
      }
    },
  );

  it("shows the new issuer", () => {
    const e = only(
      graph("Set domain authentication", [["IssuerUri", null, '"http://sts.example.com/adfs"']]),
    );
    expect(e.severity).toBe("Medium");
    expect(e.description).toContain("http://sts.example.com/adfs");
  });

  it("is High when the issuer is the any.sts value a known backdoor tool writes", () => {
    for (const rec of [
      graph("Set domain authentication", [["IssuerUri", null, '"http://any.sts/B231A11F"']]),
      ual("Set federation settings on domain.", [["IssuerUri", "", '["http://any.sts/B231A11F"]']]),
    ]) {
      const e = only(rec);
      expect(e.severity).toBe("High");
      expect(e.description).toContain("any.sts");
    }
  });

  it("does not take a longer host name, or the old issuer, for any.sts", () => {
    const longer = graph("Set domain authentication", [
      ["IssuerUri", null, '"http://any.sts.example.com/x"'],
    ]);
    const removed = graph("Set domain authentication", [
      ["IssuerUri", '"http://any.sts/B231A11F"', '"http://sts.example.com/adfs"'],
    ]);
    expect(only(longer).severity).toBe("Medium");
    expect(only(removed).severity).toBe("Medium");
  });

  it("words a refused change as an attempt", () => {
    const e = only(graph("Set domain authentication", [], { result: "failure" }));
    expect(e.severity).toBe("Medium");
    expect(e.description).toContain("attempted to change how a domain signs in");
    expect(e.mitreTechniques ?? []).not.toContain("T1484.002");
  });

  it("names the domain, and keeps two domains apart, when only ObjectId holds it", () => {
    const at = (ObjectId: string) => ual("Set domain authentication.", [], { ObjectId, Id: ObjectId });
    const rows = events(at("a.example.com"), at("b.example.com"));
    expect(rows.map((e) => /[ab]\.example\.com/.exec(e.description)?.[0]).sort()).toEqual([
      "a.example.com",
      "b.example.com",
    ]);
  });

  it("keeps two different issuers as two rows", () => {
    const at = (issuer: string, id: string) =>
      graph("Set domain authentication", [["IssuerUri", null, JSON.stringify(issuer)]], { id });
    expect(events(at("http://a.example.com", "a"), at("http://b.example.com", "b"))).toHaveLength(2);
  });
});

describe("sync identity of a user", () => {
  it.each(["SourceAnchor", "ImmutableId", "OnPremisesImmutableId"])("grades a new %s Medium", (name) => {
    const e = only(graph("Update user", [[name, "[]", '["QUJDREVGRw=="]']]));
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toContain("T1098");
    expect(e.description).toContain("sets the sync identity");
    expect(e.description).toContain("QUJDREVGRw==");
  });

  it("leaves the directory sync account's own work alone", () => {
    const e = only(
      ual("Update user.", [["SourceAnchor", "[]", '["QUJDREVGRw=="]']], {
        UserId: "Sync_ACME-DC01_0a1b2c3d4e5f@acme.onmicrosoft.com",
      }),
    );
    expect(e.severity).toBe("Info");
  });

  it("leaves the newer sync identities alone: Cloud Sync, and Entra Connect as an application", () => {
    const anchor: Prop[] = [["SourceAnchor", "[]", '["QUJDREVGRw=="]']];
    const cloud = ual("Update user.", anchor, {
      UserId: "ADToAADSyncServiceAccount@acme.onmicrosoft.com",
    });
    const asApp = (displayName: string) =>
      graph("Update user", anchor, { initiatedBy: { app: { displayName, servicePrincipalId: TENANT } } });
    expect(only(cloud).severity).toBe("Info");
    expect(only(asApp("ConnectSyncProvisioning_DC01_0a1b2c3d4e5f")).severity).toBe("Info");
    expect(only(asApp("ConnectSyncProvisioning")).severity).toBe("Medium");
  });

  it("reads an all-digit value", () => {
    const e = only(ual("Update user.", [["SourceAnchor", "", "12345"]]));
    expect(e.severity).toBe("Medium");
    expect(e.description).toContain("12345");
  });

  it("does not trust an account that only looks like the sync account", () => {
    for (const UserId of ["Sync_admin@example.com", "Sync_DC01_0a1b2c3d4e5f@example.com"])
      expect(only(ual("Update user.", [["SourceAnchor", "[]", '["QUJD"]']], { UserId })).severity).toBe(
        "Medium",
      );
  });

  it("does not grade an unchanged or a cleared value", () => {
    expect(only(graph("Update user", [["SourceAnchor", '["QUJD"]', '["QUJD"]']])).severity).toBe("Info");
    expect(only(graph("Update user", [["SourceAnchor", '["QUJD"]', "[]"]])).severity).toBe("Info");
  });
});

describe("tenant-wide protection", () => {
  it("grades security defaults Medium, and says so when the record shows them turned off", () => {
    const plain = only(graph("Update security defaults"));
    expect(plain.severity).toBe("Medium");
    expect(plain.description).toContain("changes security defaults");
    const off = only(graph("Update security defaults", [["isEnabled", '"true"', '"false"']]));
    expect(off.severity).toBe("Medium");
    expect(off.description).toContain("turns security defaults off");
    expect(off.mitreTechniques).toContain("T1556.006");
  });

  it("does not grade security defaults turned on", () => {
    expect(only(graph("Update security defaults", [["isEnabled", "false", "true"]])).severity).toBe("Info");
  });

  it.each([
    "Add a partner to cross-tenant access setting",
    "Add a domain-based partner to cross-tenant access setting",
    "Update a partner cross-tenant access setting",
    "Update a domain-based partner to cross-tenant access setting",
    "Update the company default cross-tenant access setting",
    "Reset the cross-tenant access default setting",
    "Create a partner cross-tenant identity sync setting",
    "Update a partner cross-tenant identity sync setting",
  ])("grades %s Medium", (operation) => {
    const e = only(graph(operation));
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toContain("T1484.002");
  });

  it("does not grade a partner setting removed", () => {
    expect(only(graph("Delete partner specific cross-tenant access setting")).severity).toBe("Info");
  });
});

describe("device code sign-in", () => {
  it("grades a successful one Medium and names it", () => {
    const e = only(signIn({ authenticationProtocol: "deviceCode" }));
    expect(e.severity).toBe("Medium");
    expect(e.description).toContain("[device code sign-in]");
  });

  it("keeps a failed one Low", () => {
    const e = only(signIn({ authenticationProtocol: "deviceCode", status: { errorCode: 50199 } }));
    expect(e.severity).toBe("Low");
    expect(e.description).toContain("[device code sign-in]");
  });

  it("labels later sign-ins of the same session without grading them", () => {
    const e = only(signIn({ authenticationProtocol: "oAuth2", originalTransferMethod: "deviceCodeFlow" }));
    expect(e.severity).toBe("Info");
    expect(e.description).toContain("[session started by device code]");
  });

  it("never folds into an ordinary sign-in, whichever came first", () => {
    const device = signIn({ id: "b", authenticationProtocol: "deviceCode" });
    expect(
      events(signIn(), device)
        .map((e) => e.severity)
        .sort(),
    ).toEqual(["Info", "Medium"]);
    expect(events(device, signIn())).toHaveLength(2);
  });

  it("leaves other protocols as they were", () => {
    const e = only(signIn({ authenticationProtocol: "none", originalTransferMethod: "none" }));
    expect(e.severity).toBe("Info");
    expect(e.description).not.toContain("device code");
  });
});

describe("SharePoint site administrator added", () => {
  const added = (site: string, who: string, over: Row = {}): Row => ({
    CreationTime: "2026-06-03T07:00:15",
    Id: `00000000-0000-4000-8000-${who.length.toString().padStart(12, "0")}`,
    Operation: "SiteCollectionAdminAdded",
    Workload: "SharePoint",
    RecordType: 14,
    UserId: "admin@example.com",
    ClientIP: "203.0.113.41",
    ObjectId: `https://files.acme.example/sites/${site}`,
    TargetUserOrGroupName: who,
    ...over,
  });

  it("is Medium and names the site and the new administrator", () => {
    const e = only(added("finance", "bob@example.com"));
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toContain("T1098");
    expect(e.description).toContain("/sites/finance");
    expect(e.description).toContain("[new administrator: bob@example.com]");
  });

  it("keeps each site and each new administrator as its own row", () => {
    expect(
      events(
        added("finance", "bob@example.com"),
        added("hr", "bob@example.com"),
        added("hr", "carol@example.com"),
      ),
    ).toHaveLength(3);
  });

  it("reads the site from a Sentinel export, which has no ObjectId", () => {
    const sentinel = (site: string) =>
      added(site, "bob@example.com", {
        ObjectId: undefined,
        OfficeObjectId: `https://files.acme.example/sites/${site}`,
      });
    const rows = events(sentinel("finance"), sentinel("hr"));
    expect(rows).toHaveLength(2);
    expect(rows.some((e) => e.description.includes("/sites/hr"))).toBe(true);
  });

  it("does not let a name forge another marker", () => {
    expect(only(added("hr", "x] [FAILED")).description).not.toContain("[FAILED");
  });
});

describe("AWS quarantine policy", () => {
  const attach = (policyArn: string, errorCode = "") =>
    decodeIamChange(
      "iam.amazonaws.com",
      "AttachUserPolicy",
      { userName: "alice", policyArn },
      {},
      errorCode,
      "",
      "111122223333",
    )?.summary ?? "";

  it.each(["", "V2", "V3"])("says what AWSCompromisedKeyQuarantine%s means", (version) => {
    expect(attach(`arn:aws:iam::aws:policy/AWSCompromisedKeyQuarantine${version}`)).toContain(
      "AWS attaches this policy when it finds the user's access key exposed",
    );
  });

  it("says nothing for a customer policy with the same name, or a refused call", () => {
    expect(attach("arn:aws:iam::111122223333:policy/AWSCompromisedKeyQuarantineV2")).not.toContain("exposed");
    expect(attach("arn:aws:iam::aws:policy/AWSCompromisedKeyQuarantineV2", "AccessDenied")).not.toContain(
      "exposed",
    );
  });
});
