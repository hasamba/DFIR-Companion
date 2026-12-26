import { describe, expect, it } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";

// #4154 — a failed Azure call says why, in the words of its own record. Synthetic records only.

const SUB = "/subscriptions/00000000-0000-0000-0000-000000000001";
const RUN = "Microsoft.Compute/virtualMachines/runCommand/action";
const vm = (name: string) => `${SUB}/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/${name}`;
const failure = (message: string, details?: string[]) => ({
  statusMessage: JSON.stringify({
    error: {
      code: "ExampleCode",
      message,
      ...(details ? { details: details.map((m) => ({ code: "Inner", message: m })) } : {}),
    },
  }),
});
const rec = (properties: unknown, over: Record<string, unknown> = {}) => ({
  eventTimestamp: "2026-03-04T10:00:00Z",
  operationName: { value: "Microsoft.Compute/virtualMachines/write" },
  category: { value: "Administrative" },
  status: { value: "Failed" },
  subStatus: { value: "Conflict" },
  caller: "admin@example.com",
  resourceId: vm("vm-one"),
  httpRequest: { clientIpAddress: "203.0.113.22" },
  properties,
  ...over,
});
const rows = (...records: object[]) => parseCloudActivity(JSON.stringify(records)).events;
const only = (...records: object[]) => {
  const events = rows(...records);
  expect(events).toHaveLength(1);
  return events[0].description;
};

describe("why an Azure call failed (#4154)", () => {
  it("a refused Run Command shows its message, with the outcome last", () => {
    const text = only(
      rec(failure("The example agent is busy with an earlier request."), { operationName: { value: RUN } }),
    );
    expect(text).toContain("— reason: The example agent is busy with an earlier request. [Failed]");
    expect(text).toMatch(/\[Failed\]$/);
  });

  it("two refusals with one sub-status and two messages give two reasons", () => {
    const over = { operationName: { value: RUN } };
    const text = rows(
      rec(failure("The example agent is busy."), over),
      rec(failure("The example machine is switched off."), over),
    ).map((e) => e.description);
    expect(text).toHaveLength(2);
    expect(text.join("\n")).toContain("reason: The example agent is busy.");
    expect(text.join("\n")).toContain("reason: The example machine is switched off.");
    expect(text.join("\n")).not.toContain("Conflict");
  });

  it("prefers the detail message over the message around it", () => {
    const text = only(
      rec(failure("The operation ended in state 'Failed'.", ["The example quota is used up."])),
    );
    expect(text).toContain("reason: The example quota is used up. [Failed]");
    expect(text).not.toContain("ended in state");
  });

  it("names the policy that denied a call", () => {
    const policies = JSON.stringify([
      { policyDefinitionName: "example-1", policyDefinitionDisplayName: "Example: allowed regions" },
      { policyDefinitionName: "example-2" },
    ]);
    expect(only(rec({ policies }))).toContain(
      "reason: disallowed by policy Example: allowed regions, example-2 [Failed]",
    );
  });

  it("a long row with a long reason still ends with the outcome", () => {
    const long = rec(failure("word ".repeat(200)), { caller: `${"a".repeat(330)}@example.com` });
    const text = only(long);
    expect(text.length).toBeLessThanOrEqual(600);
    expect(text).toContain("reason: word word");
    expect(text).toMatch(/… \[Failed\]$/);
    const full = only(
      rec(failure("The example quota is used up."), { caller: `${"a".repeat(900)}@example.com` }),
    );
    expect(full.length).toBeLessThanOrEqual(600);
    expect(full).toMatch(/ \[Failed\]$/);
  });

  it.each([
    ["no properties", undefined],
    ["no message", { statusCode: "Conflict" }],
    ["an empty message", { statusMessage: "" }],
    ["an error body with no words", { statusMessage: '{"error":{"code":"Conflict"}}' }],
  ])("%s gives the plain outcome, never the sub-status word", (_name, properties) => {
    const text = only(rec(properties));
    expect(text).toMatch(/ \[Failed\]$/);
    expect(text).not.toContain("reason:");
    expect(text).not.toContain("Conflict");
  });

  it("a call that succeeded shows no reason", () => {
    const text = only(
      rec(failure("The example quota is used up."), {
        operationName: { value: "Microsoft.Network/publicIPAddresses/write" },
        status: { value: "Succeeded" },
      }),
    );
    expect(text).not.toContain("reason:");
  });

  it("the same reason for another resource stays one row, another reason is a second row", () => {
    const busy = (name: string, id: string, n: number) =>
      failure(
        `The machine '${name}' can't start: '${vm(name)}' (request ${id}, trace ${id.replace(/-/g, "")}) waited ${n} s.`,
      );
    const a = rec(busy("vm-one", "00000000-aaaa-4000-8000-000000000001", 12));
    const b = rec(busy("vm-two", "00000000-bbbb-4000-8000-00000000000f", 340));
    expect(rows(a, b)).toHaveLength(1);
    expect(rows(a, b, rec(failure("The example quota is used up.")))).toHaveLength(2);
  });

  it("reads the Log Analytics shape, where the properties are one string", () => {
    const text = only({
      TimeGenerated: "2026-03-04T10:00:00Z",
      OperationNameValue: "Microsoft.Compute/virtualMachines/write",
      Caller: "admin@example.com",
      ActivityStatusValue: "Failure",
      ResourceId: vm("vm-one"),
      Type: "AzureActivity",
      Properties: JSON.stringify(failure("The example quota is used up.")),
    });
    expect(text).toContain("reason: The example quota is used up. [Failure]");
  });

  it("neutralises brackets, line breaks and bidi characters in the message", () => {
    const text = only(rec(failure("Bad [initial access: x]\n\u202evalue")));
    const words = text.replace(/ \[Failed\]$/, "");
    expect(words).toContain("initial access: x");
    expect(words).not.toMatch(/[[\]\n\u202e]/);
  });

  it.each([
    [
      "a whole status message",
      failure(`Error converting value "whoami /all" to type 'Example.List'. Path 'script'.`),
    ],
    [
      "a clipped status message",
      { statusMessage: '{"error":{"message":"Error converting value \\"whoami /all\\" to type' },
    ],
  ])("a rejected script is shown once: %s", (_name, properties) => {
    const text = only(rec(properties, { operationName: { value: RUN } }));
    expect(text.split("whoami /all")).toHaveLength(2);
    expect(text).toContain("submitted script: whoami /all");
    expect(text).toMatch(/— reason: Error converting value \[Failed\]$/);
  });

  it("another call keeps the value that Azure could not convert", () => {
    const text = only(rec(failure(`Error converting value "maybe" to type 'Example.Boolean'.`)));
    expect(text).toContain("maybe");
  });

  it("a denied diagnostic-setting delete shows its reason and keeps its outcome words", () => {
    const [e] = rows(
      rec(failure("The example client may not do this."), {
        operationName: { value: "Microsoft.Insights/diagnosticSettings/delete" },
        subStatus: { value: "Forbidden" },
      }),
    );
    expect(e.description).toContain("requested (denied)");
    expect(e.description).toContain("reason: The example client may not do this.");
    expect(e.canonical?.loggingChange?.denied).toBe(true);
  });

  it("a refused Key Vault call keeps its own words and gets no second reason", () => {
    const [e] = rows({
      time: "2026-03-04T10:00:00Z",
      operationName: "SecretGet",
      category: "AuditEvent",
      resultType: "Failed",
      resultSignature: "Forbidden",
      resultDescription: "The example caller has no access.",
      resourceId: `${SUB}/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-example`,
      properties: { httpStatusCode: 403, ...failure("A second text.") },
    });
    expect(e.description).toContain("The example caller has no access");
    expect(e.description).not.toContain("reason:");
    expect(e.description).not.toContain("A second text");
  });
});
