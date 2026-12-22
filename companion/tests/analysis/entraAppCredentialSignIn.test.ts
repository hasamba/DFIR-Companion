import { withAttackerRaise } from "../../src/analysis/attackerAddressRaise.js";
import { describe, it, expect } from "vitest";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import { raiseAppCredentialSignIns } from "../../src/analysis/entraAppCredentialSignIn.js";
import { mergeLoadAlways, mergeTrigger } from "../../src/analysis/mergeIndex.js";
import { runTimelineChain } from "../../src/analysis/stateMerge.js";
import { canonicalEventEnvelopeSchema } from "../../src/analysis/canonicalEvent.js";
import type { ForensicEvent, IOC } from "../../src/analysis/stateTypes.js";

// #4008: an app sign-in right after a new client secret, from an address new for the app in its
// upload, was Low and the model wrote that no sign-in with the secret appeared.

const SP = "2b7f3c1a-1111-4aaa-8bbb-000000000001";
const APP = "5e0a6f4d-4444-4ddd-beee-000000000004";
const KEY = "7a2c8b6f-6666-4fff-9aaa-000000000007";
const OLD_KEY = "7a2c8b6f-6666-4fff-9aaa-000000000008";
const TENANT = "6f1b7a5e-5555-4eee-8fff-000000000006";
const USUAL = "203.0.113.10";
const NEW = "198.51.100.7";
const ADD_AT = "2024-05-01T10:00:00Z";

const desc = (k: string, name: string) =>
  `[KeyIdentifier=${k},KeyType=Password,KeyUsage=Verify,DisplayName=${name}]`;

const addRecord = (over: Record<string, unknown> = {}) => ({
  id: "audit-1",
  activityDateTime: ADD_AT,
  activityDisplayName: "Add service principal credentials",
  result: "success",
  initiatedBy: {
    user: {
      id: "4d9f5e3c-3333-4ccc-addd-000000000003",
      userPrincipalName: "admin@example.invalid",
      ipAddress: "203.0.113.5",
    },
  },
  targetResources: [
    {
      type: "ServicePrincipal",
      id: SP,
      displayName: "vendor-app",
      modifiedProperties: [
        {
          displayName: "KeyDescription",
          oldValue: JSON.stringify([desc(OLD_KEY, "old")]),
          newValue: JSON.stringify([desc(OLD_KEY, "old"), desc(KEY, "added")]),
        },
      ],
    },
  ],
  tenantId: TENANT,
  ...over,
});

let n = 0;
const signIn = (time: string, ip: string, over: Record<string, unknown> = {}) => ({
  id: `signin-${++n}`,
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
  ...over,
});

const baseline = () => signIn("2024-04-20T09:00:00Z", USUAL, { servicePrincipalCredentialKeyId: OLD_KEY });

let ids = 0;
/** One upload, parsed as the importer parses it, rows as the merge would hold them. */
function upload(records: unknown[]): ForensicEvent[] {
  const parsed = parseM365Audit(JSON.stringify(records), {
    aggregate: false,
  });
  return parsed.events.map((e) => ({
    ...e,
    id: `e${++ids}`,
    mitreTechniques: e.mitreTechniques ?? [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  }));
}

const chain = (events: ForensicEvent[], iocs: IOC[] = []) =>
  raiseAppCredentialSignIns(events, iocs, "2024-06-01T00:00:00Z");
const signInFrom = (events: ForensicEvent[], ip: string) =>
  events.find((e) => e.canonical?.event?.type === "sign-in" && e.canonical.network?.source?.address === ip)!;

const maliciousIoc = (value: string): IOC => ({
  id: "i1",
  type: "ip",
  value,
  firstSeen: ADD_AT,
  enrichments: [{ source: "test-feed", verdict: "malicious", fetchedAt: ADD_AT, status: "live" }],
});

describe("new credential sign-in (#4008)", () => {
  it("raises a flat Log Analytics secret sign-in from a new address after a credential add (#4023)", () => {
    const flat = (id: string, time: string, ip: string, keyId: string) => ({
      Id: id,
      TimeGenerated: time,
      ResultType: "0",
      ServicePrincipalId: SP,
      ServicePrincipalName: "vendor-app",
      AppId: APP,
      IPAddress: ip,
      ClientCredentialType: "clientSecret",
      ServicePrincipalCredentialKeyId: keyId,
      AADTenantId: TENANT,
    });
    const events = upload([
      addRecord(),
      flat("flat-1", "2024-04-20T09:00:00Z", USUAL, OLD_KEY),
      flat("flat-2", "2024-05-01T11:00:00Z", NEW, KEY),
    ]);
    const row = signInFrom(chain(events), NEW);
    expect(row.severity).toBe("Medium");
    expect(row.description).toContain("[new credential sign-in:");
  });

  it("raises a sign-in from a new address 5 minutes after the add to Medium, naming the add", () => {
    const events = chain(upload([addRecord(), baseline(), signIn("2024-05-01T10:05:00Z", NEW)]));
    const row = signInFrom(events, NEW);
    expect(row.severity).toBe("Medium");
    expect(row.description).toContain("[new credential sign-in:");
    expect(row.description).toContain("2024-05-01T10:00:00.000Z");
    expect(row.description).toContain("admin@example.invalid");
    expect(row.description).toContain(KEY.slice(0, 8));
    expect(row.mitreTechniques).toContain("T1078.004");
    for (const e of events) expect(() => canonicalEventEnvelopeSchema.parse(e.canonical)).not.toThrow();
  });

  it("joins the two logs from separate uploads, in either order", () => {
    const audit = upload([addRecord()]);
    const signins = upload([baseline(), signIn("2024-05-01T10:05:00Z", NEW)]);
    expect(signInFrom(signins, NEW).severity).toBe("Low");
    expect(signInFrom(chain([...audit, ...signins]), NEW).severity).toBe("Medium");
    expect(signInFrom(chain([...signins, ...audit]), NEW).severity).toBe("Medium");
  });

  it("runs in the merge chain and is idempotent", () => {
    const events = [...upload([addRecord()]), ...upload([baseline(), signIn("2024-05-01T10:05:00Z", NEW)])];
    const once = runTimelineChain(events, [], "2024-06-01T00:00:00Z");
    const twice = runTimelineChain(once, [], "2024-06-01T00:00:00Z");
    expect(signInFrom(twice, NEW).severity).toBe("Medium");
    expect(signInFrom(twice, NEW).description.match(/\[new credential sign-in:/g)).toHaveLength(1);
  });

  it("keeps both halves loaded for the incremental merge, without forcing a full merge", () => {
    const events = chain(upload([addRecord(), baseline(), signIn("2024-05-01T10:05:00Z", NEW)]));
    const row = signInFrom(events, NEW);
    expect(mergeLoadAlways(row)).toBe(true);
    expect(mergeTrigger(row)).toBeNull();
    expect(events.filter((e) => e.canonical?.entraCredentialAdd).every(mergeLoadAlways)).toBe(true);
  });

  it("is High when intel calls the address malicious; the label raise lies on top of its own Medium (#4029)", () => {
    const records = [addRecord(), baseline(), signIn("2024-05-01T10:05:00Z", NEW)];
    const labelled = withAttackerRaise(signInFrom(chain(upload(records)), NEW), new Set([NEW]));
    expect(labelled).toMatchObject({ severity: "High", attackerRaise: { from: "Medium", address: NEW } });
    expect(signInFrom(chain(upload(records), [maliciousIoc(NEW)]), NEW).severity).toBe("High");
    const later = chain(chain(upload(records)), [maliciousIoc(NEW)]);
    expect(signInFrom(later, NEW).severity).toBe("High");
  });

  it("holds a new-address certificate sign-in as Low until the audit log arrives", () => {
    const cert = { clientCredentialType: "clientAssertion" };
    const signins = upload([baseline(), signIn("2024-05-01T10:05:00Z", NEW, cert)]);
    expect(signInFrom(signins, NEW).severity).toBe("Low");
    expect(signInFrom(chain([...upload([addRecord()]), ...signins]), NEW).severity).toBe("Medium");
  });

  it("leaves a certificate sign-in Info when the upload shows no earlier address for the app", () => {
    const signins = upload([signIn("2024-05-01T10:05:00Z", NEW, { clientCredentialType: "certificate" })]);
    expect(signInFrom(signins, NEW).severity).toBe("Info");
    expect(signInFrom(chain([...upload([addRecord()]), ...signins]), NEW).severity).toBe("Medium");
  });

  it("matches on the application, and says so, when the sign-in names no key id", () => {
    const events = chain(
      upload([
        addRecord(),
        baseline(),
        signIn("2024-05-01T10:05:00Z", NEW, { servicePrincipalCredentialKeyId: "" }),
      ]),
    );
    expect(signInFrom(events, NEW).severity).toBe("Medium");
    expect(signInFrom(events, NEW).description).toContain("names no key id");
  });

  const unchanged: [string, unknown[]][] = [
    ["from the app's usual address", [addRecord(), baseline(), signIn("2024-05-01T10:05:00Z", USUAL)]],
    ["30 days after the add", [addRecord(), baseline(), signIn("2024-05-31T10:05:00Z", NEW)]],
    ["before the add", [addRecord(), baseline(), signIn("2024-05-01T09:55:00Z", NEW)]],
    [
      "with an older key",
      [
        addRecord(),
        baseline(),
        signIn("2024-05-01T10:05:00Z", NEW, { servicePrincipalCredentialKeyId: OLD_KEY }),
      ],
    ],
    [
      "after a failed add",
      [addRecord({ result: "failure" }), baseline(), signIn("2024-05-01T10:05:00Z", NEW)],
    ],
  ];
  it.each(unchanged)("stays Low %s", (_name, records) => {
    const events = chain(upload(records));
    const rows = events.filter((e) => e.canonical?.event?.type === "sign-in");
    expect(rows.every((e) => e.severity === "Low")).toBe(true);
    expect(events.some((e) => e.description.includes("[new credential sign-in:"))).toBe(false);
  });

  it("leaves a failed sign-in and a managed-identity sign-in alone", () => {
    const events = chain(
      upload([
        addRecord(),
        baseline(),
        signIn("2024-05-01T10:05:00Z", NEW, { status: { errorCode: 50053 } }),
        signIn("2024-05-01T10:06:00Z", "192.0.2.9", { clientCredentialType: "managedIdentity" }),
      ]),
    );
    const rows = events.filter((e) => e.canonical?.entraAppSignIn);
    expect(rows.map((e) => e.canonical?.network?.source?.address)).toEqual([USUAL]); // the upload's first sighting
  });

  it("does not let a failed guess make the address usual", () => {
    const events = chain(
      upload([
        addRecord(),
        baseline(),
        signIn("2024-04-25T10:00:00Z", NEW, { status: { errorCode: 7000215 } }),
        signIn("2024-05-01T10:05:00Z", NEW),
      ]),
    );
    expect(
      events.some((e) => e.severity === "Medium" && e.description.includes("new credential sign-in")),
    ).toBe(true);
  });

  it("keeps a new-address sighting out of the familiar rows' aggregate", () => {
    const parsed = parseM365Audit(
      JSON.stringify([signIn("2024-05-01T10:05:00Z", NEW), signIn("2024-05-03T10:05:00Z", NEW)]),
    );
    expect(parsed.events).toHaveLength(2);
  });
});
