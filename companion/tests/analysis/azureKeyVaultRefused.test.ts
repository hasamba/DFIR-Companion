import { describe, it, expect } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { streamProvider } from "../../src/analysis/ingest/cloudStreamProviders.js";

// #4151: a Key Vault call the service refused states it only in the HTTP result. The record's own
// result type still says "Success". Synthetic ids, names and RFC 5737 addresses only.

const VAULT = "/SUBSCRIPTIONS/SUB-1/RESOURCEGROUPS/RG-VAULT/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-SYN-APP";
const APP = "5b5b5b5b-6666-7777-8888-999999999999";
const USUAL = "198.51.100.7";
const OTHER = "203.0.113.50";
const VAULT_ITEM_URL = "https://kv-syn-app.vault.azure.net/secrets/app-db-password/0123abcd";
const REASON =
  "Example policy [synthetic] does not allow this caller.\r\nCaller: name=syn\r\nVault: KV-SYN-APP";

let seq = 0;
function kv(op: string, at: string, ip: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  seq += 1;
  return {
    TimeGenerated: `2026-03-${at}Z`,
    ResourceId: VAULT,
    Category: "AuditEvent",
    ResourceProvider: "MICROSOFT.KEYVAULT",
    OperationName: op,
    ResultType: "Success",
    ResultSignature: "OK",
    httpStatusCode_d: 200,
    CorrelationId: `kv-${seq}`,
    CallerIPAddress: ip,
    id_s: op === "SecretGet" ? VAULT_ITEM_URL : "",
    clientInfo_s: "azsdk-net-Security.KeyVault.Secrets/4.5.0",
    identity_claim_appid_g: APP,
    identity_claim_idtyp_s: "app",
    Type: "AzureDiagnostics",
    ...over,
  };
}
const REFUSED = { httpStatusCode_d: 403, ResultSignature: "Forbidden", ResultDescription: REASON };
const refused = (op: string, at: string, ip: string, over: Record<string, unknown> = {}) =>
  kv(op, at, ip, { ...REFUSED, ...over });

const rowsOf = (records: object[], aggregate = false) =>
  parseCloudActivity(JSON.stringify(records), { aggregate }).events.sort((a, b) =>
    a.timestamp.localeCompare(b.timestamp),
  );
const outcomes = (records: object[]) => rowsOf(records).map((r) => r.canonical?.event.outcome);
const grades = (records: object[]) => rowsOf(records).map((r) => r.severity);

describe("a refused Key Vault call (#4151)", () => {
  it("is its own row beside allowed reads of the same secret, and says refused", () => {
    const rows = rowsOf(
      [
        kv("SecretGet", "05T08:00:00", USUAL),
        kv("SecretGet", "05T09:00:00", USUAL),
        refused("SecretGet", "05T10:00:00", USUAL),
        refused("SecretGet", "05T11:00:00", USUAL),
      ],
      true,
    );
    const denied = rows.filter((r) => /refused/.test(r.description));
    const allowed = rows.filter((r) => !/refused/.test(r.description));
    expect(denied).toHaveLength(1);
    expect(denied[0].count).toBe(2);
    expect(denied[0].canonical?.event.outcome).toBe("failure");
    expect(denied[0].description).toMatch(
      /secret app-db-password — read attempt refused \(403\): Example policy \(synthetic\) does not allow this caller$/,
    );
    expect(allowed.length).toBeGreaterThan(0);
    expect(allowed.every((r) => r.canonical?.event.outcome === "success")).toBe(true);
  });

  it("is Low from the identity's usual address and client", () => {
    const records = [kv("SecretGet", "05T08:00:00", USUAL), refused("SecretGet", "05T09:00:00", USUAL)];
    expect(grades(records)[1]).toBe("Low");
  });

  it("is Medium from an unusual address, and keeps that reason after a long service text", () => {
    const long = { ResultDescription: `${"The caller has no permission here, ".repeat(20)}end.` };
    const row = rowsOf([
      kv("SecretGet", "05T08:00:00", USUAL),
      refused("SecretGet", "05T09:00:00", OTHER, long),
    ])[1];
    expect(row.severity).toBe("Medium");
    expect(row.description).toContain("refused (403): The caller has no permission here");
    expect(row.description).toContain(`${OTHER} is not a usual address for this identity in this upload`);
    expect(row.description.length).toBeLessThanOrEqual(600);
  });

  it("never makes its address usual, on the first record or a day later", () => {
    expect(
      grades([refused("SecretGet", "05T08:00:00", OTHER), kv("SecretGet", "05T09:00:00", OTHER)]),
    ).toEqual(["Medium", "Medium"]);
    const later = [
      kv("SecretGet", "05T08:00:00", USUAL),
      refused("SecretGet", "05T09:00:00", OTHER),
      kv("SecretGet", "07T10:00:00", OTHER),
    ];
    expect(grades(later)[2]).toBe("Medium");
  });

  it("never makes its client program usual", () => {
    const curl = { clientInfo_s: "curl/8.5" };
    const row = rowsOf([
      kv("SecretGet", "05T08:00:00", USUAL),
      refused("SecretGet", "05T09:00:00", USUAL, curl),
      kv("SecretGet", "07T10:00:00", USUAL, curl),
    ])[2];
    expect(row.severity).toBe("Medium");
    expect(row.description).toContain("client curl is new");
  });

  it("stays Low for a person at a new address", () => {
    const person = { identity_claim_idtyp_s: "user", identity_claim_upn_s: "analyst@corp.example" };
    const records = [
      kv("SecretGet", "05T08:00:00", USUAL, person),
      refused("SecretGet", "05T09:00:00", OTHER, person),
    ];
    expect(grades(records)).toEqual(["Low", "Low"]);
    expect(outcomes(records)).toEqual(["success", "failure"]);
  });

  it("another HTTP error is not completed, and is not raised for it", () => {
    const missing = { httpStatusCode_d: 404, ResultSignature: "Not Found", ResultDescription: "" };
    const challenge = { httpStatusCode_d: 401, ResultSignature: "Unauthorized", identity_claim_appid_g: "" };
    const records = [
      kv("SecretGet", "05T08:00:00", USUAL),
      kv("SecretGet", "05T09:00:00", USUAL, missing),
      kv("Authentication", "05T10:00:00", USUAL, challenge),
    ];
    const rows = rowsOf(records);
    expect(outcomes(records)).toEqual(["success", "failure", "failure"]);
    expect(rows.slice(1).map((r) => r.severity)).toEqual(["Low", "Low"]);
    expect(rows[1].description).toContain("read attempt not completed (404): Not Found");
    expect(rows[2].description).toContain("attempt not completed (401)");
  });

  it("is not raised when the record's status word says failed too", () => {
    const records = [
      kv("SecretGet", "05T08:00:00", USUAL),
      refused("SecretGet", "05T09:00:00", USUAL, { ResultType: "Failed" }),
    ];
    const row = rowsOf(records)[1];
    expect(row.severity).toBe("Low");
    expect(row.description).not.toContain("[Failed]");
  });

  it("a record with no HTTP result keeps its reading", () => {
    const none = { httpStatusCode_d: undefined, ResultSignature: undefined };
    expect(outcomes([kv("SecretGet", "05T08:00:00", USUAL, none)])).toEqual(["success"]);
  });

  it.each([
    ["the HTTP code", { resultSignature: "Forbidden" }, { httpStatusCode: 403 }],
    ["only the signature", { resultSignature: "Forbidden" }, {}],
  ])("reads the diagnostic-settings (PT1H.json) shape from %s", (_name, envelope, properties) => {
    const [row] = rowsOf([
      {
        time: "2026-03-05T08:00:00Z",
        resourceId: VAULT,
        operationName: "SecretList",
        category: "AuditEvent",
        resultType: "Success",
        correlationId: "pt-1",
        callerIpAddress: USUAL,
        identity: { claim: { appid: APP, idtyp: "app" } },
        properties: { clientInfo: "azsdk-python/1.0", ...properties },
        ...envelope,
      },
    ]);
    expect(row.canonical?.event.outcome).toBe("failure");
    expect(row.description).toContain("read attempt refused (403): Forbidden");
  });

  it("is no baseline for a later batch of a streamed upload", () => {
    const provider = streamProvider("cloud");
    const batch1 = [refused("SecretGet", "05T08:00:00", OTHER)];
    const batch2 = [kv("SecretGet", "05T09:00:00", OTHER)];
    const learner = provider.preliminary!({});
    learner.add!(batch1);
    learner.add!(batch2);
    const mapped = provider.map(batch2, { base: 1 }, learner.finish()).mapped;
    expect(mapped.map((m) => m.severity)).toEqual(["Medium"]);
  });

  it("names the HTTP fields its outcome came from", () => {
    const [row] = rowsOf([refused("SecretGet", "05T08:00:00", USUAL)]);
    expect(row.canonical?.producer.mappingVersion).toBe("azure-activity-v2");
    expect(row.canonical?.fieldProvenance["event.outcome"].rawFields).toContain("httpStatusCode_d");
  });

  it("the service's reason adds no indicator of its own", () => {
    const text = "Caller 192.0.2.99 of https://login.example.com/t is not allowed.";
    const r = parseCloudActivity(
      JSON.stringify([refused("SecretGet", "05T08:00:00", USUAL, { ResultDescription: text })]),
      {},
    );
    expect(r.iocs.map((i) => i.value)).toEqual([USUAL]);
  });
});
