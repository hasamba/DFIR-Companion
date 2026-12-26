import { describe, it, expect, vi } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { streamProvider } from "../../src/analysis/ingest/cloudStreamProviders.js";

// Synthetic first-party id: no documented one is listed in the product yet (#3836), so the test
// wires one in by replacing the constant.
const FIRST_PARTY = "0f0f0f0f-aaaa-bbbb-cccc-111111111111";
vi.mock("../../src/analysis/azureCallerNetwork.js", async (orig) => {
  const real = await orig<typeof import("../../src/analysis/azureCallerNetwork.js")>();
  return {
    ...real,
    isFirstPartySecurityCaller: (c: string) =>
      real.isFirstPartySecurityCaller(c, new Set(["0f0f0f0f-aaaa-bbbb-cccc-111111111111"])),
  };
});

// #3827: where an Azure identity usually calls from, per upload. Synthetic ids, names and RFC 5737
// addresses only.

const APP = "0a0a0a0a-1111-2222-3333-444444444444";
const VM = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-syn-01";
const USUAL = "198.51.100.7";
const OTHER = "203.0.113.50";

function activity(op: string, at: string, ip: string, correlationId: string, over: object = {}): object {
  return {
    eventTimestamp: at,
    operationName: { value: op, localizedValue: op },
    status: { value: "Succeeded" },
    caller: APP,
    resourceId: VM,
    httpRequest: { clientIpAddress: ip },
    correlationId,
    ...over,
  };
}
const EXT = "Microsoft.Compute/virtualMachines/extensions/write";
const RUN = "Microsoft.Compute/virtualMachines/runCommand/action";
const extWrite = (at: string, ip: string, id: string) =>
  activity(EXT, at, ip, id, { resourceId: `${VM}/extensions/CustomScriptExtension` });
const extRows = (records: object[]) =>
  parseCloudActivity(JSON.stringify(records), { aggregate: false }).events.filter((e) =>
    /extensions\/write/i.test(e.description),
  );

describe("VM extension write: the caller's usual address (#3827)", () => {
  it("is Medium from an address the caller only used for a few hours of the same session", () => {
    const rows = extRows([
      activity(RUN, "2023-07-05T08:00:00Z", USUAL, "c-1"),
      activity(RUN, "2023-07-05T09:00:00Z", OTHER, "c-2"),
      activity(RUN, "2023-07-05T10:00:00Z", OTHER, "c-3"),
      extWrite("2023-07-05T13:00:00Z", OTHER, "c-4"),
    ]);
    expect(rows).toHaveLength(1);
    expect(rows[0].severity).toBe("Medium");
    expect(rows[0].description).toContain(`${OTHER} is not this caller's usual address`);
  });

  it("stays Low from the address the caller started the upload on", () => {
    const rows = extRows([
      activity(RUN, "2023-07-05T08:00:00Z", USUAL, "c-1"),
      extWrite("2023-07-05T13:00:00Z", USUAL, "c-2"),
    ]);
    expect(rows[0].severity).toBe("Low");
  });

  it("stays Low from an address the caller used a day or more earlier", () => {
    const rows = extRows([
      activity(RUN, "2023-07-03T08:00:00Z", USUAL, "c-1"),
      activity(RUN, "2023-07-04T09:00:00Z", OTHER, "c-2"),
      extWrite("2023-07-05T10:00:00Z", OTHER, "c-3"),
    ]);
    expect(rows[0].severity).toBe("Low");
  });

  it("a second push from the address of an earlier push stays Low", () => {
    const rows = extRows([
      activity(RUN, "2023-07-05T08:00:00Z", USUAL, "c-1"),
      extWrite("2023-07-05T13:00:00Z", OTHER, "c-2"),
      extWrite("2023-07-05T13:02:00Z", OTHER, "c-3"),
    ]);
    expect(rows.map((r) => r.severity)).toEqual(["Medium", "Low"]);
  });
});

// Log Analytics AzureDiagnostics, Category AuditEvent, the flattened identity_claim_* columns.
const VAULT = "/SUBSCRIPTIONS/SUB-1/RESOURCEGROUPS/RG-VAULT/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-SYN-APP";
const MI = "5b5b5b5b-6666-7777-8888-999999999999";
let seq = 0;
function kv(op: string, at: string, ip: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  seq += 1;
  return {
    TimeGenerated: at,
    ResourceId: VAULT,
    Category: "AuditEvent",
    ResourceProvider: "MICROSOFT.KEYVAULT",
    Resource: "KV-SYN-APP",
    OperationName: op,
    ResultType: "Success",
    CorrelationId: `kv-${seq}`,
    CallerIPAddress: ip,
    id_s: op === "SecretGet" ? "https://kv-syn-app.vault.azure.net/secrets/app-db-password/0123abcd" : "",
    clientInfo_s: "azsdk-net-Security.KeyVault.Secrets/4.5.0",
    identity_claim_appid_g: MI,
    identity_claim_idtyp_s: "app",
    identity_claim_xms_mirid_s: `${VM}`,
    Type: "AzureDiagnostics",
    ...over,
  };
}
const kvRows = (records: object[]) =>
  parseCloudActivity(JSON.stringify(records), { aggregate: false })
    .events.filter((e) => /Secret(Get|List)/.test(e.description))
    .sort((a, b) => a.timestamp.localeCompare(b.timestamp));

describe("Key Vault secret reads by a workload identity (#3827)", () => {
  it("names the identity, the vault and the secret", () => {
    const [row] = kvRows([kv("SecretGet", "2023-07-05T10:00:00Z", USUAL)]);
    expect(row.description).toContain(`${MI} (managed identity of vm-syn-01)`);
    expect(row.description).toContain("vault KV-SYN-APP, secret app-db-password");
  });

  it("a read from a network the identity has not used is Medium", () => {
    const rows = kvRows([
      kv("SecretGet", "2023-07-05T08:00:00Z", USUAL),
      kv("SecretList", "2023-07-05T19:20:00Z", OTHER),
    ]);
    expect(rows[1].severity).toBe("Medium");
    expect(rows[1].mitreTechniques).toContain("T1555.006");
    expect(rows[1].description).toContain(`${OTHER} is not a usual address for this identity`);
  });

  it("the same identity from its usual address and client stays Low", () => {
    const rows = kvRows([
      kv("SecretGet", "2023-07-05T08:00:00Z", USUAL),
      kv("SecretGet", "2023-07-05T12:00:00Z", "198.51.100.9"), // same /24
    ]);
    expect(rows[1].severity).toBe("Low");
  });

  it("a read from the usual address with a client the identity never used is Medium", () => {
    const rows = kvRows([
      kv("SecretGet", "2023-07-05T08:00:00Z", USUAL),
      kv("SecretGet", "2023-07-05T12:00:00Z", USUAL, { clientInfo_s: "curl/8.5" }),
    ]);
    expect(rows[1].severity).toBe("Medium");
    expect(rows[1].description).toContain("client curl is new for this identity");
  });

  it("a person's read from a new address is left alone", () => {
    const user = {
      identity_claim_idtyp_s: "user",
      identity_claim_upn_s: "analyst@corp.example",
      identity_claim_xms_mirid_s: "",
    };
    const rows = kvRows([
      kv("SecretGet", "2023-07-05T08:00:00Z", USUAL, user),
      kv("SecretGet", "2023-07-05T12:00:00Z", OTHER, user),
    ]);
    expect(rows.map((r) => r.severity)).toEqual(["Low", "Low"]);
  });

  it("two identities on one address, or two secrets, stay apart", () => {
    const other = { identity_claim_appid_g: "7c7c7c7c-0000-0000-0000-000000000001" };
    const secret2 = { id_s: "https://kv-syn-app.vault.azure.net/secrets/storage-key/0456" };
    const records = [
      kv("VaultGet", "2023-07-05T07:00:00Z", USUAL), // where each identity starts: usual from here
      kv("VaultGet", "2023-07-05T07:00:00Z", USUAL, other),
      kv("SecretGet", "2023-07-05T08:00:00Z", USUAL),
      kv("SecretGet", "2023-07-05T08:00:05Z", USUAL),
      kv("SecretGet", "2023-07-05T08:00:06Z", USUAL, other),
      kv("SecretGet", "2023-07-05T08:00:07Z", USUAL, secret2),
    ];
    const rows = parseCloudActivity(JSON.stringify(records)).events.filter((e) =>
      /SecretGet/.test(e.description),
    );
    expect(rows).toHaveLength(3);
    expect(rows.every((r) => r.severity === "Low")).toBe(true);
  });

  it("a new-client read is not folded into an earlier new-address read of the same secret", () => {
    const records = [
      kv("SecretGet", "2023-07-05T08:00:00Z", USUAL, { clientInfo_s: "Mozilla/5.0" }),
      kv("SecretGet", "2023-07-05T12:00:00Z", USUAL, { clientInfo_s: "curl/8.5" }),
    ];
    const rows = parseCloudActivity(JSON.stringify(records)).events.filter((e) =>
      /SecretGet/.test(e.description),
    );
    expect(rows).toHaveLength(2);
    expect(rows.every((r) => r.severity === "Medium")).toBe(true);
  });

  it("reads the diagnostic-settings (PT1H.json) shape too", () => {
    const pt1h = (at: string, ip: string, client: string) => ({
      time: at,
      resourceId: VAULT,
      operationName: "SecretGet",
      category: "AuditEvent",
      resultType: "Success",
      correlationId: `pt-${at}`,
      callerIpAddress: ip,
      identity: { claim: { appid: MI, idtyp: "app" } },
      properties: { id: "https://kv-syn-app.vault.azure.net/secrets/app-db-password/1", clientInfo: client },
    });
    const rows = kvRows([
      pt1h("2023-07-05T08:00:00Z", USUAL, "azsdk-python/1.0"),
      pt1h("2023-07-05T09:00:00Z", USUAL, "azsdk-python/1.0"),
      pt1h("2023-07-05T10:00:00Z", OTHER, "azsdk-python/1.0"),
    ]);
    expect(rows.map((r) => r.severity)).toEqual(["Medium", "Low", "Medium"]);
    expect(rows[2].description).toContain("secret app-db-password");
  });
});

describe("Key Vault diagnostic-settings shape with URI-named claims (#3827)", () => {
  it("a person named by the upn URI claim is not graded as a workload", () => {
    const rec = (at: string, ip: string) => ({
      time: at,
      resourceId: VAULT,
      operationName: "SecretGet",
      category: "AuditEvent",
      resultType: "Success",
      correlationId: `uri-${at}`,
      callerIpAddress: ip,
      identity: {
        claim: {
          "http://schemas.microsoft.com/identity/claims/objectidentifier":
            "1d1d1d1d-0000-0000-0000-000000000002",
          "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "admin@corp.example",
          appid: "2e2e2e2e-0000-0000-0000-000000000003",
        },
      },
      properties: {
        id: "https://kv-syn-app.vault.azure.net/secrets/app-db-password/1",
        clientInfo: "azure-cli/2.0",
      },
    });
    const rows = kvRows([rec("2023-07-05T08:00:00Z", USUAL), rec("2023-07-05T09:00:00Z", OTHER)]);
    expect(rows.map((r) => r.severity)).toEqual(["Low", "Low"]);
    expect(rows[0].description).toContain("by admin@corp.example");
  });
});

describe("a streamed upload judges novelty over the whole file (#3827)", () => {
  it("history from an earlier batch keeps a later read Low", () => {
    const provider = streamProvider("cloud");
    const batch1 = [kv("SecretGet", "2023-07-05T08:00:00Z", USUAL)];
    const batch2 = [kv("SecretGet", "2023-07-05T12:00:00Z", USUAL)];
    const learner = provider.preliminary!({});
    learner.add!(batch1);
    learner.add!(batch2);
    const pre = learner.finish();
    const mapped = provider.map(batch2, { base: 1 }, pre).mapped;
    expect(mapped.map((m) => m.severity)).toEqual(["Low"]);
  });
});

describe("VM extension rollout from a rotating address pool (#3836)", () => {
  const pool = ["192.0.2.10", "192.0.2.11", "192.0.2.12", "198.51.100.20", "198.51.100.21"];
  const rollout = (caller: string) =>
    Array.from({ length: 10 }, (_, i) =>
      activity(EXT, `2023-07-05T10:00:${String(i).padStart(2, "0")}Z`, pool[i % 5], `r-${i}`, {
        caller,
        resourceId: `${VM.replace("vm-syn-01", `vm-syn-${i}`)}/extensions/SecAgent`,
      }),
    );

  it("keeps every write by the first-party security app Low, and prints the raw address", () => {
    const rows = extRows(rollout(FIRST_PARTY));
    expect(rows).toHaveLength(10);
    expect(rows.every((r) => r.severity === "Low")).toBe(true);
    expect(rows.some((r) => r.description.includes("is not this caller's usual address"))).toBe(false);
  });

  it("still grades a tenant app Medium when it arrives from a new network", () => {
    const rows = extRows([
      activity(RUN, "2023-07-05T08:00:00Z", "192.0.2.10", "t-1"),
      extWrite("2023-07-05T13:00:00Z", "198.51.100.20", "t-2"),
    ]);
    expect(rows[0].severity).toBe("Medium");
    expect(rows[0].description).toContain("198.51.100.20");
  });

  it("reads a second address in the caller's known /24 as familiar", () => {
    const rows = extRows([
      activity(RUN, "2023-07-05T08:00:00Z", "192.0.2.10", "n-1"),
      extWrite("2023-07-05T13:00:00Z", "192.0.2.77", "n-2"),
    ]);
    expect(rows[0].severity).toBe("Low");
  });
});

// #4014: a completion record has no caller address. It takes the grade of its own call's start.
describe("VM extension write: the completion record (#4014)", () => {
  const TARGET = `${VM}/extensions/Agent`;
  const SCOPE = { resourceId: TARGET };
  const start = (day: string, id: string, ip = USUAL, over: object = {}) =>
    activity(EXT, `2026-04-${day}T10:00:00Z`, ip, id, { ...SCOPE, status: { value: "Started" }, ...over });
  const done = (day: string, id: string, over: object = {}, time = "10:05") =>
    activity(EXT, `2026-04-${day}T${time}:00Z`, "", id, { ...SCOPE, httpRequest: undefined, ...over });
  /** The completion rows, unaggregated, in time order. */
  const completions = (records: object[]) =>
    parseCloudActivity(JSON.stringify(records), { aggregate: false })
      .events.filter((e) => !e.canonical?.network?.source?.address)
      .sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  const grades = (records: object[]) => completions(records).map((e) => e.severity);
  const issue = [start("01", "c-1"), done("01", "c-1"), start("03", "c-2"), done("03", "c-2")];

  it("takes the grade of its own start, in either record order, in four rows", () => {
    for (const records of [issue, [...issue].reverse()]) {
      const rows = parseCloudActivity(JSON.stringify(records)).events.sort((a, b) =>
        a.timestamp.localeCompare(b.timestamp),
      );
      expect(rows.map((r) => r.severity)).toEqual(["Medium", "Medium", "Low", "Low"]);
      expect(rows[3].description).toContain(`call started from ${USUAL}`);
      expect(rows[3].description).not.toContain("no caller IP");
    }
  });

  it("keeps repeated routine completions on one row with a count", () => {
    const records = [...issue, start("05", "c-3"), done("05", "c-3")];
    const rows = parseCloudActivity(JSON.stringify(records)).events;
    expect(rows.map((r) => [r.severity, r.count ?? 1]).sort()).toEqual([
      ["Low", 2],
      ["Low", 2],
      ["Medium", 1],
      ["Medium", 1],
    ]);
  });

  it("never merges a suspicious call with the routine ones on the same extension", () => {
    const records = [
      ...issue,
      start("04", "c-bad", OTHER),
      done("04", "c-bad"),
      start("05", "c-3"),
      done("05", "c-3"),
      start("07", "c-4"),
      done("07", "c-4"),
    ];
    for (const list of [records, [...records].reverse()]) {
      const rows = parseCloudActivity(JSON.stringify(list)).events.filter(
        (e) => !e.canonical?.network?.source?.address,
      );
      const seen = rows.map((r) => [r.severity, r.count ?? 1, r.description.includes(OTHER)]).sort();
      expect(seen).toEqual([
        ["Low", 3, false],
        ["Medium", 1, false],
        ["Medium", 1, true],
      ]);
    }
  });

  it.each([
    ["no start in the upload", [done("03", "c-2")]],
    ["no correlation id", [start("03", ""), done("03", "")]],
    ["another correlation id", [start("03", "c-9"), done("03", "c-2")]],
    [
      "another VM",
      [start("03", "c-2", USUAL, { resourceId: TARGET.replace("syn-01", "syn-02") }), done("03", "c-2")],
    ],
    ["another extension", [start("03", "c-2", USUAL, { resourceId: `${TARGET}2` }), done("03", "c-2")]],
    ["another caller", [start("03", "c-2", USUAL, { caller: "other-app" }), done("03", "c-2")]],
    ["a start more than two hours before", [start("03", "c-2"), done("03", "c-2", {}, "12:01")]],
    ["a start after the completion", [start("03", "c-2"), done("03", "c-2", {}, "09:59")]],
  ])("stays Medium with %s", (_name, records) => {
    const [row] = completions([start("01", "c-1"), ...records]);
    expect(row.severity).toBe("Medium");
    expect(row.description).toContain("no caller IP to compare");
  });

  it("stays Medium and on its own row when it failed", () => {
    const failed = done("05", "c-3", { status: { value: "Failed" } });
    const records = [...issue, start("05", "c-3"), failed];
    const rows = parseCloudActivity(JSON.stringify(records)).events.filter((e) =>
      /\[Failed\]/.test(e.description),
    );
    expect(rows.map((r) => [r.severity, r.count ?? 1])).toEqual([["Medium", 1]]);
    expect(rows[0].description).toContain(`call started from ${USUAL}`);
  });

  it.each([
    ["from a new network", start("03", "c-2", OTHER)],
    ["that failed", start("03", "c-2", USUAL, { status: { value: "Failed" } })],
  ])("is not lowered when one of the call's starts is %s", (_name, bad) => {
    const good = start("03", "c-2");
    for (const pair of [
      [good, bad],
      [bad, good],
    ]) {
      const rows = completions([start("01", "c-1"), ...pair, done("03", "c-2")]);
      expect(rows.map((r) => r.severity)).toEqual(["Medium"]);
    }
  });

  it("reads the diagnostic-settings shape", () => {
    const pt1h = (day: string, minute: string, type: string, ip?: string) => ({
      time: `2026-04-${day}T10:${minute}:00Z`,
      resourceId: TARGET.toUpperCase(),
      operationName: EXT.toUpperCase(),
      category: "Administrative",
      resultType: type,
      correlationId: `pt-${day}`,
      ...(ip ? { callerIpAddress: ip } : {}),
      identity: { claims: { appid: APP } },
    });
    const records = [
      pt1h("01", "00", "Start", USUAL),
      pt1h("01", "05", "Success"),
      pt1h("03", "00", "Start", USUAL),
      pt1h("03", "05", "Success"),
    ];
    expect(grades(records)).toEqual(["Medium", "Low"]);
  });

  it("finds its start in another batch of a streamed import, in either order", () => {
    const provider = streamProvider("cloud");
    for (const batches of [
      [issue.slice(0, 3), issue.slice(3)],
      [issue.slice(3), issue.slice(0, 3)],
    ]) {
      const learner = provider.preliminary!({});
      for (const batch of batches) learner.add!(batch as Record<string, unknown>[]);
      const pre = learner.finish();
      const mapped = provider.map([done("03", "c-2") as Record<string, unknown>], { base: 1 }, pre).mapped;
      expect(mapped.map((m) => m.severity)).toEqual(["Low"]);
    }
  });
});

// #4014: the correlation id covers a whole "uber action". A completion inherits only from a start of
// its own call: correlation id, operation, full resource id, caller and, where both state one, the
// operation id.
describe("VM extension write: what proves the completion's own call (#4014)", () => {
  const TARGET = `${VM}/extensions/Agent`;
  const AT = "2026-04-03T10:00:00Z";
  const op = (operationId: string) => (operationId ? { operationId } : {});
  const start = (operationId = "", over: object = {}, ip = USUAL) =>
    activity(EXT, AT, ip, "c-2", {
      resourceId: TARGET,
      status: { value: "Started" },
      ...op(operationId),
      ...over,
    });
  const done = (operationId = "", over: object = {}) =>
    activity(EXT, "2026-04-03T10:05:00Z", "", "c-2", {
      resourceId: TARGET,
      httpRequest: undefined,
      ...op(operationId),
      ...over,
    });
  // Makes USUAL the caller's usual address before the call under test.
  const earlier = activity(RUN, "2026-04-01T08:00:00Z", USUAL, "c-1");

  /** The completion's grade: whole file in both record orders, and streamed in both batch orders. */
  function gradesOf(records: object[]): string[] {
    const whole = [records, [...records].reverse()].map((list) => {
      const rows = parseCloudActivity(JSON.stringify([earlier, ...list]), { aggregate: false }).events;
      return rows.find((e) => e.timestamp.includes("10:05"))!.severity;
    });
    const streamed = [records, [...records].reverse()].map((list) => {
      const provider = streamProvider("cloud");
      const learner = provider.preliminary!({});
      for (const record of [earlier, ...list]) learner.add!([record as Record<string, unknown>]);
      const completion = records.find((r) => !(r as { httpRequest?: object }).httpRequest);
      const pre = learner.finish();
      return provider.map([completion as Record<string, unknown>], { base: 1 }, pre).mapped[0].severity;
    });
    return [...whole, ...streamed];
  }
  const all = (grade: string) => [grade, grade, grade, grade];
  const groupOnly = { resourceId: undefined, resourceGroupName: "rg" };

  it.each([
    ["the operation ids differ", [start("op-a"), done("op-b")]],
    ["both name only a resource group", [start("", groupOnly), done("", groupOnly)]],
    ["both have an empty resource", [start("", { resourceId: "" }), done("", { resourceId: "" })]],
    ["both name only the VM", [start("", { resourceId: VM }), done("", { resourceId: VM })]],
    [
      "they share an operation id but no correlation id",
      [start("op-a", { correlationId: undefined }), done("op-a", { correlationId: undefined })],
    ],
    ["one of two fitting starts is from a new network", [start("op-a"), start("op-b", {}, OTHER), done()]],
  ])("stays Medium when %s", (_name, records) => {
    expect(gradesOf(records)).toEqual(all("Medium"));
  });

  it.each([
    ["the operation ids agree, in any case", [start("OP-A"), done("op-a")]],
    ["only the start has an operation id", [start("op-a"), done()]],
    ["only the completion has an operation id", [start(), done("op-a")]],
    ["every fitting start is usual", [start("op-a"), start("op-b"), done()]],
    ["another operation id's start is unusual", [start("op-a"), start("op-b", {}, OTHER), done("op-a")]],
  ])("takes the start's grade when %s", (_name, records) => {
    expect(gradesOf(records)).toEqual(all("Low"));
  });

  it("takes the start's grade on a scale set instance", () => {
    const resourceId = TARGET.replace(
      "virtualMachines/vm-syn-01",
      "virtualMachineScaleSets/set/virtualMachines/0",
    );
    expect(gradesOf([start("op-a", { resourceId }), done("op-a", { resourceId })])).toEqual(all("Low"));
  });

  it("reads the Log Analytics table shape", () => {
    const row = (minute: string, status: string, operationId: string, ip = "") => ({
      TimeGenerated: `2026-04-03T10:${minute}:00Z`,
      OperationNameValue: EXT.toUpperCase(),
      ActivityStatusValue: status,
      Caller: APP,
      ResourceId: TARGET,
      CorrelationId: "c-2",
      OperationId: operationId,
      CallerIpAddress: ip,
    });
    const grade = (operationId: string) => {
      const records = [earlier, row("00", "Start", "op-a", USUAL), row("05", "Success", operationId)];
      const rows = parseCloudActivity(JSON.stringify(records), { aggregate: false }).events;
      return rows.find((e) => e.timestamp.includes("10:05"))!.severity;
    };
    expect([grade("op-a"), grade("op-b")]).toEqual(["Low", "Medium"]);
  });

  it("reads the operation id of the diagnostic-settings shape", () => {
    const pt1h = (minute: string, type: string, operationId: string, ip?: string) => ({
      time: `2026-04-03T10:${minute}:00Z`,
      resourceId: TARGET.toUpperCase(),
      operationName: EXT.toUpperCase(),
      category: "Administrative",
      resultType: type,
      correlationId: "c-2",
      properties: { operationId },
      ...(ip ? { callerIpAddress: ip } : {}),
      identity: { claims: { appid: APP } },
    });
    const grade = (operationId: string) => {
      const records = [earlier, pt1h("00", "Start", "op-a", USUAL), pt1h("05", "Success", operationId)];
      const rows = parseCloudActivity(JSON.stringify(records), { aggregate: false }).events;
      return rows.find((e) => e.timestamp.includes("10:05"))!.severity;
    };
    expect([grade("op-a"), grade("op-b")]).toEqual(["Low", "Medium"]);
  });
});

// #4173: a call that failed does not make its address usual for a later extension write. The outcome
// is on another record of the call than the address is, so the call is judged as a whole.
describe("VM extension write after a failed call (#4173)", () => {
  type Rec = Record<string, unknown>;
  const WRITE_AT = "2026-05-06T13:00:00Z";
  const status = (value: string) => ({ status: { value } });
  const noIp = { httpRequest: undefined };
  const run = (at: string, ip: string, id: string, value: string, over: object = {}) =>
    activity(RUN, at, ip, id, { ...status(value), ...over }) as Rec;
  const ext = (at: string, ip: string, id: string, value: string, over: object = {}) =>
    ({ ...extWrite(at, ip, id), ...status(value), ...over }) as Rec;
  const write = ext(WRITE_AT, OTHER, "w-1", "Succeeded");
  const usualFirst = run("2026-05-04T08:00:00Z", USUAL, "u-1", "Succeeded");
  const hourBefore = "2026-05-06T12:00:00Z";
  const dayBefore = "2026-05-05T12:00:00Z";

  /** The write's row: whole file and streamed one record per batch, each in both record orders. */
  function writeRows(records: Rec[], target: Rec = write) {
    const all = [...records, target];
    return [all, [...all].reverse()].flatMap((list) => {
      const whole = parseCloudActivity(JSON.stringify(list), { aggregate: false }).events.find(
        (e) => Date.parse(e.timestamp) === Date.parse(WRITE_AT),
      )!;
      const provider = streamProvider("cloud");
      const learner = provider.preliminary!({});
      for (const record of list) learner.add!([record]);
      const [streamed] = provider.map([target], { base: 1 }, learner.finish()).mapped;
      return [whole, streamed].map(({ severity, description }) => ({ severity, description }));
    });
  }
  const grades = (records: Rec[], target?: Rec) => writeRows(records, target).map((r) => r.severity);
  const all = (grade: string) => [grade, grade, grade, grade];

  it.each<[string, Rec[]]>([
    ["a lone Failed record", [run(hourBefore, OTHER, "f-1", "Failed")]],
    [
      "Started and Failed, both with the address",
      [run(hourBefore, OTHER, "f-1", "Started"), run("2026-05-06T12:00:09Z", OTHER, "f-1", "Failed")],
    ],
    [
      "Started, Accepted and Failed, the address on Started only",
      [
        run(hourBefore, OTHER, "f-1", "Started"),
        run("2026-05-06T12:00:04Z", "", "f-1", "Accepted", noIp),
        run("2026-05-06T12:00:09Z", "", "f-1", "Failed", noIp),
      ],
    ],
    [
      "Started and Failed with different operation ids",
      [
        run(hourBefore, OTHER, "f-1", "Started", { operationId: "op-a" }),
        run("2026-05-06T12:00:09Z", OTHER, "f-1", "Failed", { operationId: "op-b" }),
      ],
    ],
    [
      "the usual address, then a failed call from the new one a day before",
      [
        usualFirst,
        run(dayBefore, OTHER, "f-1", "Started"),
        run("2026-05-05T12:00:09Z", OTHER, "f-1", "Failed"),
      ],
    ],
    [
      // The first address stays the first, so leaving out its failed call never lowers a grade.
      "a failed call from the caller's first address, then a success from the new one",
      [run(dayBefore, USUAL, "f-1", "Failed"), run(hourBefore, OTHER, "s-1", "Succeeded")],
    ],
    ["a Failed record with no call id", [run(hourBefore, OTHER, "", "Failed", { correlationId: undefined })]],
  ])("is Medium after %s", (_name, records) => {
    expect(grades(records)).toEqual(all("Medium"));
  });

  it("is Medium on the retry of a failed extension write, and says none succeeded before", () => {
    const rows = writeRows([
      usualFirst,
      ext(hourBefore, OTHER, "f-1", "Started"),
      ext("2026-05-06T12:00:09Z", "", "f-1", "Failed", noIp),
    ]);
    expect(rows.map((r) => r.severity)).toEqual(all("Medium"));
    for (const { description } of rows) {
      expect(description).toContain(
        `${OTHER} is not this caller's usual address in this upload (no earlier extension write from it succeeded)`,
      );
      expect(description).not.toContain("first");
    }
  });

  it.each<[string, Rec[]]>([
    ["a call with no result in the upload", [run(hourBefore, OTHER, "s-1", "Started")]],
    [
      "a call that failed and then succeeded under one id",
      [
        run(hourBefore, OTHER, "s-1", "Started"),
        run("2026-05-06T12:00:09Z", OTHER, "s-1", "Failed"),
        run("2026-05-06T12:01:00Z", OTHER, "s-1", "Succeeded"),
      ],
    ],
    [
      "a success whose address is on the Started record only",
      [run(hourBefore, OTHER, "s-1", "Started"), run("2026-05-06T12:00:09Z", "", "s-1", "Succeeded", noIp)],
    ],
    [
      "a deployment where another step failed",
      [
        run(hourBefore, OTHER, "s-1", "Started"),
        run("2026-05-06T12:00:09Z", OTHER, "s-1", "Failed", { resourceId: `${VM}-b` }),
      ],
    ],
    [
      "a success and a failure from the address",
      [
        run("2026-05-04T08:00:00Z", OTHER, "s-1", "Succeeded"),
        run(hourBefore, OTHER, "f-1", "Started"),
        run("2026-05-06T12:00:09Z", OTHER, "f-1", "Failed"),
      ],
    ],
  ])("is Low after %s", (_name, records) => {
    expect(grades(records)).toEqual(all("Low"));
  });

  it("keeps the earliest dated use of a call that has an undated record", () => {
    const undated = run("", OTHER, "s-1", "Accepted", { eventTimestamp: undefined });
    expect(grades([run(hourBefore, OTHER, "s-1", "Started"), undated])).toEqual(all("Low"));
  });

  it("reads the Log Analytics and the diagnostic-settings words", () => {
    const table = (at: string, id: string, value: string, op = RUN): Rec => ({
      TimeGenerated: at,
      OperationNameValue: op.toUpperCase(),
      ActivityStatusValue: value,
      Caller: APP,
      ResourceId: `${VM}/extensions/Agent`,
      CorrelationId: id,
      CallerIpAddress: OTHER,
    });
    const pt1h = (at: string, id: string, value: string, op = RUN): Rec => ({
      time: at,
      resourceId: `${VM}/extensions/Agent`.toUpperCase(),
      operationName: op.toUpperCase(),
      category: "Administrative",
      resultType: value,
      correlationId: id,
      callerIpAddress: OTHER,
      identity: { claims: { appid: APP } },
    });
    for (const shape of [table, pt1h]) {
      const target = shape(WRITE_AT, "w-1", "Success", EXT);
      const call = (result: string) => [
        shape(hourBefore, "f-1", "Start"),
        shape("2026-05-06T12:00:09Z", "f-1", result),
      ];
      expect(grades(call("Failure"), target)).toEqual(all("Medium"));
      expect(grades(call("Success"), target)).toEqual(all("Low"));
      expect(grades([...call("Failure"), ...call("Success")], target)).toEqual(all("Low"));
    }
  });
});
