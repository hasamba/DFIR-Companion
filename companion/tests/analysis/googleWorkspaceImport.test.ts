import { expandFieldProvenance } from "../../src/analysis/canonicalProvenanceCompact.js";
import { describe, it, expect } from "vitest";
import { parseGoogleWorkspaceReport } from "../../src/analysis/googleWorkspaceParse.js";
import { canonicalConformanceIssues } from "../../src/analysis/canonicalEvent.js";

function act(over: Record<string, unknown> = {}): Record<string, unknown> {
  const { events, id, ...rest } = over as {
    events?: unknown;
    id?: Record<string, unknown>;
  } & Record<string, unknown>;
  return {
    kind: "admin#reports#activity",
    id: {
      time: "2026-05-02T10:00:00.000Z",
      uniqueQualifier: "-1",
      applicationName: "login",
      customerId: "C01abc",
      ...(id ?? {}),
    },
    actor: { email: "jdoe@example.invalid", profileId: "1234" },
    ipAddress: "203.0.113.10",
    events: events ?? [{ type: "login", name: "login_success", parameters: [] }],
    ...rest,
  };
}

describe("parseGoogleWorkspaceReport — coverage (#1063)", () => {
  it("tallies applicationName per tenant, over every record whether or not it mapped to a row", () => {
    const r = parseGoogleWorkspaceReport(JSON.stringify([act(), act({ id: { applicationName: "drive" } })]));
    expect(r.coverage).toHaveLength(1);
    expect(r.coverage[0].scope).toEqual({ kind: "tenant", value: "C01abc" });
    const names = r.coverage[0].categories.map((c) => c.name).sort();
    expect(names).toEqual(["drive", "login"]);
  });
});

describe("parseGoogleWorkspaceReport", () => {
  it("reports an empty result for empty input", () => {
    const r = parseGoogleWorkspaceReport("");
    expect(r.total).toBe(0);
    expect(r.format).toBe("empty");
  });

  it("unwraps the API's { items: [...] } envelope as well as a bare array", () => {
    const one = act();
    const wrapped = parseGoogleWorkspaceReport(JSON.stringify({ items: [one] }));
    const bare = parseGoogleWorkspaceReport(JSON.stringify([one]));
    expect(wrapped.events).toHaveLength(1);
    expect(bare.events).toHaveLength(1);
    expect(wrapped.events[0].description).toBe(bare.events[0].description);
  });

  it("maps a successful login to Info and records the actor and source IP", () => {
    const r = parseGoogleWorkspaceReport(JSON.stringify([act()]));
    expect(r.events[0].severity).toBe("Info");
    expect(r.events[0].description).toContain("jdoe@example.invalid");
    expect(r.events[0].description).toContain("203.0.113.10");
    expect(r.iocs.map((i) => i.value)).toContain("203.0.113.10");
    expect(r.events[0].sources).toContain("Google Workspace");
  });

  it("escalates a failed login with the brute-force technique", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([act({ events: [{ type: "login", name: "login_failure" }] })]),
    );
    expect(r.events[0].severity).toBe("Medium");
    expect(r.events[0].mitreTechniques).toContain("T1110");
  });

  it("treats a suspicious login as High", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([act({ events: [{ type: "login", name: "suspicious_login" }] })]),
    );
    expect(r.events[0].severity).toBe("High");
  });

  it("treats turning off 2-step verification as High MFA modification", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        act({
          id: { applicationName: "admin" },
          events: [{ type: "security", name: "UNENROLL_USER_FROM_STRONG_AUTH" }],
        }),
      ]),
    );
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].mitreTechniques).toContain("T1556.006");
  });

  it("treats an email monitor (mail interception) as High", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        act({
          id: { applicationName: "admin" },
          events: [{ type: "EMAIL_MONITOR", name: "CREATE_EMAIL_MONITOR" }],
        }),
      ]),
    );
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].mitreTechniques).toContain("T1114");
  });

  it("treats an admin privilege grant as High", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        act({
          id: { applicationName: "admin" },
          events: [{ type: "DELEGATED_ADMIN_SETTINGS", name: "GRANT_ADMIN_PRIVILEGE" }],
        }),
      ]),
    );
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].mitreTechniques).toContain("T1098.003");
  });

  it("treats an OAuth token authorization as High application-access", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        act({ id: { applicationName: "token" }, events: [{ type: "auth", name: "authorize" }] }),
      ]),
    );
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].mitreTechniques).toContain("T1528");
  });

  it("names the target parameter so the affected user or file is visible", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        act({
          id: { applicationName: "admin" },
          events: [
            {
              type: "USER_SETTINGS",
              name: "CHANGE_PASSWORD",
              parameters: [{ name: "USER_EMAIL", value: "victim@example.invalid" }],
            },
          ],
        }),
      ]),
    );
    expect(r.events[0].description).toContain("victim@example.invalid");
  });

  it("fans one record with two events out into two timeline events", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        act({
          events: [
            { type: "login", name: "login_success" },
            { type: "login", name: "logout" },
          ],
        }),
      ]),
    );
    expect(r.total).toBe(1);
    expect(r.events).toHaveLength(2);
  });

  it("keeps an unknown event name at Info rather than dropping it", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([act({ events: [{ type: "future", name: "SOMETHING_NEW" }] })]),
    );
    expect(r.events).toHaveLength(1);
    expect(r.events[0].severity).toBe("Info");
  });

  it("ignores a record that is not a Workspace activity", () => {
    const r = parseGoogleWorkspaceReport(JSON.stringify([{ hello: "world" }]));
    expect(r.events).toHaveLength(0);
  });

  it("honours a minimum-severity floor", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        act(),
        act({ id: { applicationName: "token" }, events: [{ type: "auth", name: "authorize" }] }),
      ]),
      { minSeverity: "High" },
    );
    expect(r.events).toHaveLength(1);
    expect(r.events[0].severity).toBe("High");
  });
});

// #931 item 10 — the token application's rows say which app, which scopes, what it called.
describe("parseGoogleWorkspaceReport — OAuth token rows", () => {
  const G = "https://www.googleapis.com/auth/";
  const CLIENT = "123456789012-abcdefghijklmnop.apps.googleusercontent.com";
  const clientParams = [
    { name: "client_id", value: CLIENT },
    { name: "app_name", value: "Mail Backup Pro" },
    { name: "client_type", value: "WEB" },
  ];
  const token = (name: string, parameters: unknown[], over: { id?: Record<string, unknown> } = {}) =>
    act({
      ...over,
      id: { applicationName: "token", ...(over.id ?? {}) },
      events: [{ type: "auth", name, parameters }],
    });

  it("an authorize row names the app, client, scopes and the record's limit; the envelope has the user as actor and the client as object", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        token("authorize", [
          ...clientParams,
          { name: "scope", multiValue: [G + "gmail.readonly", "openid"] },
        ]),
      ]),
    );
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1528");
    expect(e.description).toBe(
      `Google Workspace token: authorize by jdoe@example.invalid from 203.0.113.10 authorises Mail Backup Pro (client ${CLIENT}, WEB) for 2 scopes: gmail.readonly, openid — authorization recorded; this record does not evidence API use`,
    );
    expect(canonicalConformanceIssues(e.canonical)).toEqual([]);
    expect(e.canonical?.event).toMatchObject({
      category: "cloud",
      type: "oauth",
      action: "authorize",
      outcome: "success",
    });
    expect(e.canonical?.actor).toEqual({ kind: "account", name: "jdoe@example.invalid", id: "1234" });
    expect(e.canonical?.object).toEqual({ kind: "cloud_principal", id: CLIENT, name: "Mail Backup Pro" });
    expect(e.canonical?.subject).toBeUndefined();
    // The cloud principal follows the actor: the user's profile id, typed as a user; the client is
    // the object, never a "user" principal.
    expect(e.canonical?.cloud).toEqual({
      provider: "google-workspace",
      tenant: "C01abc",
      principalId: "1234",
      principalType: "user",
    });
    expect(expandFieldProvenance(e.canonical)["cloud.principalId"]).toMatchObject({
      rawFields: ["actor.profileId"],
    });
    // No callerType in the record: the type is derived from the fields present, and says so.
    expect(expandFieldProvenance(e.canonical)["cloud.principalType"]).toMatchObject({
      origin: "derived",
      derivation: expect.stringContaining("email/profileId → user"),
    });
    expect(e.canonical?.network?.source?.address).toBe("203.0.113.10");
    expect(e.canonical?.evidence.rawRecords).toEqual([
      { source: "google-workspace", locator: "record:0/event:0", recordId: "-1" },
    ]);
    expect(e.canonical?.evidence.sourceArtifactHash).toMatch(/^sha256:/);
    expect(expandFieldProvenance(e.canonical)["actor.id"]).toMatchObject({
      origin: "raw",
      rawFields: ["actor.profileId"],
    });
    expect(expandFieldProvenance(e.canonical)["object.id"]).toMatchObject({
      origin: "raw",
      rawFields: ["client_id"],
    });
  });

  it("an activity row has the client as actor, the user as subject, and the API method as the resource", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        token("activity", [
          ...clientParams,
          { name: "api_name", value: "drive" },
          { name: "method_name", value: "drive.files.get" },
          { name: "num_response_bytes", intValue: "4096" },
          { name: "product_bucket", multiValue: ["DRIVE"] },
        ]),
      ]),
    );
    const e = r.events[0];
    expect(e.severity).toBe("Info");
    expect(e.description).toContain("API call drive.drive.files.get by Mail Backup Pro");
    expect(e.description).toContain("4096 bytes returned");
    expect(e.description).toMatch(/bytes returned are not proof that file contents were downloaded$/);
    expect(canonicalConformanceIssues(e.canonical)).toEqual([]);
    expect(e.canonical?.actor).toEqual({ kind: "cloud_principal", id: CLIENT, name: "Mail Backup Pro" });
    expect(e.canonical?.subject).toEqual({ kind: "account", name: "jdoe@example.invalid", id: "1234" });
    expect(e.canonical?.object).toBeUndefined();
    expect(e.canonical?.cloud).toMatchObject({
      principalId: CLIENT,
      principalType: "application",
      resource: "drive.drive.files.get",
    });
    expect(expandFieldProvenance(e.canonical)["cloud.principalType"]).toMatchObject({
      origin: "derived",
      derivation: expect.stringContaining("token's client"),
    });
    expect(expandFieldProvenance(e.canonical)["cloud.resource"]).toMatchObject({
      rawFields: ["api_name", "method_name"],
    });
  });

  it("request, deny and revoke rows carry the envelope with the user as actor; no resource is invented", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        token("request", [...clientParams, { name: "scope", multiValue: [G + "drive"] }]),
        token("deny", [...clientParams, { name: "rejection_type", value: "ADMIN_BLOCKED" }]),
        token("revoke", clientParams),
      ]),
      { aggregate: false },
    );
    expect(r.events).toHaveLength(3);
    for (const e of r.events) {
      expect(canonicalConformanceIssues(e.canonical)).toEqual([]);
      expect(e.canonical?.actor?.kind).toBe("account");
      expect(e.canonical?.object?.id).toBe(CLIENT);
      expect(e.canonical?.cloud?.resource).toBeUndefined();
      expect(e.severity).toBe("Low");
    }
    expect(r.events[0].description).toContain("requests access");
    expect(r.events[0].canonical?.subject).toBeUndefined();
    expect(r.events[1].description).toContain("denied access");
    expect(r.events[1].description).toContain("ADMIN_BLOCKED");
    expect(r.events[2].description).toContain("revokes Mail Backup Pro");
  });

  it("two customers' identical rows are two rows — token and Drive alike; one customer's duplicates fold", () => {
    const auth = (customerId: string) =>
      token("authorize", [...clientParams, { name: "scope", multiValue: [G + "drive"] }], {
        id: { customerId },
      });
    const drive = (customerId: string) =>
      act({
        id: { applicationName: "drive", customerId },
        events: [
          {
            type: "access",
            name: "download",
            parameters: [
              { name: "doc_id", value: "doc-1" },
              { name: "doc_title", value: "Q3 plan" },
            ],
          },
        ],
      });
    expect(parseGoogleWorkspaceReport(JSON.stringify([auth("C01abc"), auth("C02xyz")])).events).toHaveLength(
      2,
    );
    expect(parseGoogleWorkspaceReport(JSON.stringify([auth("C01abc"), auth("C01abc")])).events).toHaveLength(
      1,
    );
    expect(
      parseGoogleWorkspaceReport(JSON.stringify([drive("C01abc"), drive("C02xyz")])).events,
    ).toHaveLength(2);
    expect(
      parseGoogleWorkspaceReport(JSON.stringify([drive("C01abc"), drive("C01abc")])).events,
    ).toHaveLength(1);
    // A Drive download row reads its meaning (#931 item 11) — the tenant is in its key, not its words.
    const d = parseGoogleWorkspaceReport(JSON.stringify([drive("C01abc")])).events[0];
    expect(d.description).toBe(
      "Google Workspace drive: download by jdoe@example.invalid from 203.0.113.10 — download recorded — on Q3 plan (doc doc-1)",
    );
    expect(d.canonical?.cloud?.tenant).toBe("C01abc");
  });

  it("an authorize row with no scope reads High with 'scopes not in this record'; a per-file grant reads Low", () => {
    const none = parseGoogleWorkspaceReport(JSON.stringify([token("authorize", clientParams)])).events[0];
    expect(none.severity).toBe("High");
    expect(none.description).toContain("scopes not in this record");
    const file = parseGoogleWorkspaceReport(
      JSON.stringify([
        token("authorize", [...clientParams, { name: "scope", multiValue: [G + "drive.file"] }]),
      ]),
    ).events[0];
    expect(file.severity).toBe("Low");
    expect(file.mitreTechniques ?? []).not.toContain("T1528");
  });

  it("a request that names a requester carries that account as the envelope's subject", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        token("request", [
          ...clientParams,
          { name: "scope", multiValue: [G + "gmail.readonly"] },
          { name: "requester_email", value: "bob@example.invalid" },
        ]),
      ]),
    );
    const e = r.events[0];
    expect(e.description).toContain("requester bob@example.invalid");
    expect(e.canonical?.actor).toEqual({ kind: "account", name: "jdoe@example.invalid", id: "1234" });
    expect(e.canonical?.subject).toEqual({ kind: "account", name: "bob@example.invalid" });
    expect(e.canonical?.fieldProvenance["subject.name"]).toMatchObject({ rawFields: ["requester_email"] });
    expect(canonicalConformanceIssues(e.canonical)).toEqual([]);
  });

  it("two authorizations with no client id never fold, even under one display name", () => {
    const noId = (appName: string, uniqueQualifier: string) =>
      token(
        "authorize",
        [
          { name: "app_name", value: appName },
          { name: "scope", multiValue: [G + "drive"] },
        ],
        { id: { uniqueQualifier } },
      );
    const r = parseGoogleWorkspaceReport(JSON.stringify([noId("App A", "q-1"), noId("App B", "q-2")]));
    expect(r.events).toHaveLength(2);
    const same = parseGoogleWorkspaceReport(JSON.stringify([noId("App A", "q-1"), noId("App A", "q-2")]));
    expect(same.events).toHaveLength(2);
    // With the client id present the display name is a label: one client, two names, one row.
    const withId = (appName: string) =>
      token("authorize", [
        { name: "client_id", value: CLIENT },
        { name: "app_name", value: appName },
        { name: "scope", multiValue: [G + "drive"] },
      ]);
    expect(
      parseGoogleWorkspaceReport(JSON.stringify([withId("App A"), withId("App B")])).events,
    ).toHaveLength(1);
  });

  it("two sibling events of one record with no client id never fold — the event locator keys them", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        act({
          id: { applicationName: "token", uniqueQualifier: "q-shared" },
          events: [
            {
              type: "auth",
              name: "authorize",
              parameters: [
                { name: "app_name", value: "App A" },
                { name: "scope", multiValue: [G + "drive"] },
              ],
            },
            {
              type: "auth",
              name: "authorize",
              parameters: [
                { name: "app_name", value: "App B" },
                { name: "scope", multiValue: [G + "drive"] },
              ],
            },
          ],
        }),
      ]),
    );
    expect(r.events).toHaveLength(2);
    expect(r.events.map((e) => e.count ?? 1)).toEqual([1, 1]);
  });

  it("a KEY actor (service account / 2LO) and an APPLICATION actor are read for what they are", () => {
    const robot = (key: string) =>
      act({
        actor: { callerType: "KEY", key },
        id: { applicationName: "token" },
        events: [
          {
            type: "auth",
            name: "authorize",
            parameters: [...clientParams, { name: "scope", multiValue: [G + "drive"] }],
          },
        ],
      });
    const r = parseGoogleWorkspaceReport(JSON.stringify([robot("robot-a"), robot("robot-b")]));
    // Two keys are two rows, never one empty actor.
    expect(r.events).toHaveLength(2);
    const e = r.events[0];
    expect(e.description).toContain("by robot-a");
    expect(e.canonical?.actor).toEqual({ kind: "cloud_principal", id: "robot-a" });
    expect(e.canonical?.cloud).toMatchObject({ principalId: "robot-a", principalType: "key" });
    expect(e.canonical?.fieldProvenance["actor.id"]).toMatchObject({ rawFields: ["actor.key"] });
    // callerType named the kind: the type is raw from it.
    expect(e.canonical?.fieldProvenance["cloud.principalType"]).toMatchObject({
      origin: "raw",
      rawFields: ["actor.callerType"],
    });
    expect(canonicalConformanceIssues(e.canonical)).toEqual([]);

    const app = parseGoogleWorkspaceReport(
      JSON.stringify([
        act({
          actor: {
            callerType: "APPLICATION",
            applicationInfo: {
              oauthClientId: "777-app.apps.googleusercontent.com",
              applicationName: "Sync Bot",
            },
          },
          id: { applicationName: "token" },
          events: [{ type: "auth", name: "revoke", parameters: clientParams }],
        }),
      ]),
    ).events[0];
    expect(app.description).toContain("by Sync Bot");
    expect(app.canonical?.actor).toEqual({
      kind: "cloud_principal",
      id: "777-app.apps.googleusercontent.com",
      name: "Sync Bot",
    });
    expect(app.canonical?.cloud).toMatchObject({
      principalId: "777-app.apps.googleusercontent.com",
      principalType: "application",
    });
    expect(canonicalConformanceIssues(app.canonical)).toEqual([]);
  });

  it("an APPLICATION actor that impersonates a user keeps both identities: the app is the actor, the user the subject, both in the key", () => {
    const rec = (appId: string, name: string, over: Record<string, unknown> = {}) =>
      act({
        actor: {
          callerType: "APPLICATION",
          email: "victim@example.invalid",
          profileId: "u1",
          applicationInfo: { oauthClientId: appId, applicationName: `App ${appId}`, impersonation: true },
        },
        id: { applicationName: "token" },
        events: [
          { type: "auth", name, parameters: [...clientParams, { name: "scope", multiValue: [G + "drive"] }] },
        ],
        ...over,
      });
    // Two applications impersonating one user are two rows, on token and non-token rows alike.
    expect(
      parseGoogleWorkspaceReport(JSON.stringify([rec("app-a", "authorize"), rec("app-b", "authorize")]))
        .events,
    ).toHaveLength(2);
    const drive = (appId: string) =>
      act({
        actor: {
          callerType: "APPLICATION",
          email: "victim@example.invalid",
          applicationInfo: { oauthClientId: appId },
        },
        id: { applicationName: "drive" },
        events: [{ type: "access", name: "download", parameters: [{ name: "doc_id", value: "doc-1" }] }],
      });
    expect(parseGoogleWorkspaceReport(JSON.stringify([drive("app-a"), drive("app-b")])).events).toHaveLength(
      2,
    );
    // The same application twice folds.
    expect(
      parseGoogleWorkspaceReport(JSON.stringify([rec("app-a", "authorize"), rec("app-a", "authorize")]))
        .events,
    ).toHaveLength(1);
    const e = parseGoogleWorkspaceReport(JSON.stringify([rec("app-a", "authorize")])).events[0];
    expect(e.description).toContain("by App app-a as victim@example.invalid");
    expect(e.canonical?.actor).toEqual({ kind: "cloud_principal", id: "app-a", name: "App app-a" });
    expect(e.canonical?.subject).toEqual({ kind: "account", name: "victim@example.invalid", id: "u1" });
    expect(e.canonical?.object?.id).toBe(CLIENT);
    expect(e.canonical?.cloud).toMatchObject({ principalId: "app-a", principalType: "application" });
    expect(e.canonical?.fieldProvenance["cloud.principalType"]).toMatchObject({
      rawFields: ["actor.callerType"],
    });
    expect(e.canonical?.fieldProvenance["subject.name"]).toMatchObject({ rawFields: ["actor.email"] });
    expect(canonicalConformanceIssues(e.canonical)).toEqual([]);
    // On an activity the impersonated user is the subject and the token's client the actor.
    const a = parseGoogleWorkspaceReport(
      JSON.stringify([
        act({
          actor: {
            callerType: "APPLICATION",
            email: "victim@example.invalid",
            applicationInfo: { oauthClientId: "app-a" },
          },
          id: { applicationName: "token" },
          events: [
            {
              type: "auth",
              name: "activity",
              parameters: [...clientParams, { name: "api_name", value: "drive" }],
            },
          ],
        }),
      ]),
    ).events[0];
    expect(a.canonical?.actor).toEqual({ kind: "cloud_principal", id: CLIENT, name: "Mail Backup Pro" });
    expect(a.canonical?.subject).toEqual({ kind: "account", name: "victim@example.invalid" });
    expect(canonicalConformanceIssues(a.canonical)).toEqual([]);
  });

  it("an application or key actor with no stable id never folds: the event locator keys it", () => {
    const named = (applicationName: string, app = "drive") =>
      act({
        actor: { callerType: "APPLICATION", applicationInfo: { applicationName } },
        id: { applicationName: app },
        events:
          app === "token"
            ? [{ type: "auth", name: "revoke", parameters: clientParams }]
            : [{ type: "access", name: "download", parameters: [{ name: "doc_id", value: "doc-1" }] }],
      });
    expect(
      parseGoogleWorkspaceReport(JSON.stringify([named("Collector A"), named("Collector B")])).events,
    ).toHaveLength(2);
    expect(
      parseGoogleWorkspaceReport(
        JSON.stringify([named("Collector A", "token"), named("Collector B", "token")]),
      ).events,
    ).toHaveLength(2);
    // …and even two records that look identical stay two: without an id nothing says they are one.
    expect(
      parseGoogleWorkspaceReport(JSON.stringify([named("Collector A"), named("Collector A")])).events,
    ).toHaveLength(2);
    const keyless = act({ actor: { callerType: "KEY" } });
    expect(parseGoogleWorkspaceReport(JSON.stringify([keyless, keyless])).events).toHaveLength(2);
  });

  it("a record with no actor claims none: no actor entity, no principal type, and the caller type keys it", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        act({
          actor: { callerType: "SYSTEM" },
          id: { applicationName: "token" },
          events: [{ type: "auth", name: "revoke", parameters: clientParams }],
        }),
      ]),
    );
    const e = r.events[0];
    expect(e.description).toBe(
      `Google Workspace token: revoke from 203.0.113.10 revokes Mail Backup Pro (client ${CLIENT})`,
    );
    expect(e.canonical?.actor).toBeUndefined();
    expect(e.canonical?.cloud?.principalId).toBeUndefined();
    expect(e.canonical?.cloud?.principalType).toBeUndefined();
    expect(canonicalConformanceIssues(e.canonical)).toEqual([]);
    // Other applications' rows key on the same actor identity: two robots are two login rows.
    const logins = parseGoogleWorkspaceReport(
      JSON.stringify([
        act({ actor: { callerType: "KEY", key: "k-1" } }),
        act({ actor: { callerType: "KEY", key: "k-2" } }),
      ]),
    );
    expect(logins.events).toHaveLength(2);
  });

  it("an unquoted byte count beyond 2^53 in the raw JSON is not claimed — JSON.parse already rounded it", () => {
    const raw = `[${JSON.stringify(
      token("activity", [
        ...clientParams,
        { name: "api_name", value: "drive" },
        { name: "method_name", value: "drive.files.get" },
      ]),
    ).replace(
      '"method_name","value":"drive.files.get"}',
      '"method_name","value":"drive.files.get"},{"name":"num_response_bytes","intValue":9007199254740993}',
    )}]`;
    expect(raw).toContain('"intValue":9007199254740993');
    const e = parseGoogleWorkspaceReport(raw).events[0];
    expect(e.description).not.toContain("bytes returned");
    expect(e.description).toContain("API call drive.drive.files.get");
    // The quoted form — what Google emits — keeps every digit.
    const quoted = parseGoogleWorkspaceReport(
      JSON.stringify([
        token("activity", [
          ...clientParams,
          { name: "api_name", value: "drive" },
          { name: "method_name", value: "drive.files.get" },
          { name: "num_response_bytes", intValue: "9007199254740993" },
        ]),
      ]),
    ).events[0];
    expect(quoted.description).toContain("9007199254740993 bytes returned");
  });

  it("a second event in one record gets its own locator", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([
        act({
          id: { applicationName: "token" },
          events: [
            {
              type: "auth",
              name: "authorize",
              parameters: [...clientParams, { name: "scope", multiValue: [G + "drive"] }],
            },
            { type: "auth", name: "revoke", parameters: clientParams },
          ],
        }),
      ]),
      { aggregate: false },
    );
    expect(r.events.map((e) => e.canonical?.evidence.rawRecords[0].locator)).toEqual([
      "record:0/event:0",
      "record:0/event:1",
    ]);
  });
});

describe("activities saved outside the API list (#4200)", () => {
  const suspicious = act({ events: [{ type: "login", name: "suspicious_login" }] });
  const twoEvents = act({
    events: [
      { type: "login", name: "suspicious_login" },
      { type: "login", name: "login_failure" },
    ],
  });
  // The file hash names the text, which differs by design.
  const rowsOf = (text: string) =>
    parseGoogleWorkspaceReport(text, { aggregate: false }).events.map((e) => ({
      timestamp: e.timestamp,
      severity: e.severity,
      description: e.description,
      sources: e.sources,
      mitre: e.mitreTechniques,
      locators: e.canonical?.evidence.rawRecords.map((r) => r.locator),
    }));

  it.each([
    ["on one line", JSON.stringify(suspicious)],
    ["pretty-printed", JSON.stringify(suspicious, null, 2)],
  ])("one activity alone, %s, reads as a list of one", (_form, text) => {
    const rows = rowsOf(text);
    expect(rows).toEqual(rowsOf(JSON.stringify([suspicious])));
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      severity: "High",
      timestamp: "2026-05-02T10:00:00.000Z",
      locators: ["record:0/event:0"],
    });
    const r = parseGoogleWorkspaceReport(text);
    expect(r.total).toBe(1);
    expect(r.iocs.map((i) => i.value)).toContain("203.0.113.10");
  });

  it("one activity alone with two events gives two rows", () => {
    expect(rowsOf(JSON.stringify(twoEvents)).map((r) => r.locators)).toEqual([
      ["record:0/event:0"],
      ["record:0/event:1"],
    ]);
  });

  it("one activity per line reads as the list", () => {
    const all = [suspicious, twoEvents, act()];
    const rows = rowsOf(all.map((a) => JSON.stringify(a)).join("\n"));
    expect(rows).toHaveLength(4);
    expect(rows).toEqual(rowsOf(JSON.stringify(all)));
  });

  it("an events list that is not an activity gives no row", () => {
    const text = JSON.stringify({ id: "batch-1", events: [{ type: "login", name: "suspicious_login" }] });
    expect(parseGoogleWorkspaceReport(text).events).toEqual([]);
  });
});

describe("API pages saved one after another (#4206)", () => {
  const page = (...items: unknown[]) => ({ kind: "admin#reports#activities", etag: "e", items });
  const noItems = { kind: "admin#reports#activities", etag: "e" };
  const login = (minute: number, name = "suspicious_login") =>
    act({
      id: { time: `2026-05-02T10:0${minute}:00.000Z`, uniqueQualifier: `${minute}` },
      events: [{ type: "login", name }],
    });
  const token = (minute: number, name: string) =>
    act({
      id: {
        time: `2026-05-02T10:0${minute}:00.000Z`,
        uniqueQualifier: `${minute}`,
        applicationName: "token",
      },
      actor: { email: "jdoe@example.invalid", profileId: "100000000000000000001" },
      events: [
        {
          type: "auth",
          name,
          parameters: [
            { name: "client_id", value: "client-123456789012" },
            { name: "app_name", value: "Mail Helper" },
            { name: "scope", multiValue: ["https://mail.google.com/"] },
          ],
        },
      ],
    });
  const five = [
    login(0),
    login(1, "login_failure"),
    login(2, "login_success"),
    token(3, "authorize"),
    token(4, "revoke"),
  ];
  const read = (text: string) => {
    const r = parseGoogleWorkspaceReport(text);
    return {
      total: r.total,
      summaries: r.summaries,
      rows: r.events.map((e) => ({
        timestamp: e.timestamp,
        severity: e.severity,
        description: e.description,
        sources: e.sources,
        mitre: e.mitreTechniques,
        locators: e.canonical?.evidence.rawRecords.map((x) => x.locator),
      })),
    };
  };
  const lines = (...values: unknown[]) => values.map((v) => JSON.stringify(v)).join("\n");
  const asList = read(JSON.stringify(page(...five)));
  // The token pair is split over the two pages.
  const pages = [page(...five.slice(0, 4)), page(...five.slice(4))];

  it("the list itself gives a row per activity and one OAuth summary row", () => {
    expect(asList).toMatchObject({ total: 5, summaries: 1 });
    expect(asList.rows).toHaveLength(6);
    expect(asList.rows.flatMap((r) => r.locators)).toContain("record:4/event:0");
  });

  it.each([
    ["one per line", lines(...pages)],
    ["pretty-printed", pages.map((p) => JSON.stringify(p, null, 2)).join("\n")],
    ["run together on one line", pages.map((p) => JSON.stringify(p)).join("")],
    ["without `kind`", lines(...pages.map(({ items }) => ({ items })))],
    ["with an empty last page", lines(...pages, noItems)],
    ["with an empty first page", lines(noItems, ...pages)],
    ["with an empty `items` list first", lines(page(), ...pages)],
    ["mixed with single activities", lines(page(...five.slice(0, 2)), ...five.slice(2))],
  ])("pages %s read as one list", (_form, text) => {
    expect(read(text)).toEqual(asList);
  });

  it("an activity with an `items` field of its own is one record", () => {
    const odd = { ...login(0), items: [login(1)] };
    const r = read(lines(odd, login(2, "login_failure")));
    expect(r.total).toBe(2);
    expect(r.rows.flatMap((x) => x.locators)).toEqual(["record:0/event:0", "record:1/event:0"]);
  });

  it("a record that is neither an activity nor a page is still counted", () => {
    expect(read(lines({ note: "x" }, ...pages)).total).toBe(6);
  });
});
