import { describe, it, expect } from "vitest";
import { ServiceNowApiError, ServiceNowClient } from "../../src/integrations/servicenow/servicenowClient.js";
import type { FetchFn } from "../../src/enrichment/provider.js";

// Client-level coverage over a mocked fetch, using the reply shapes ServiceNow's Table API sends.

function jsonFetch(json: unknown, status = 200): FetchFn {
  return async () =>
    new Response(JSON.stringify(json), { status, headers: { "content-type": "application/json" } });
}

function htmlFetch(): FetchFn {
  return async () =>
    new Response("<html><body>maintenance window</body></html>", {
      status: 200,
      headers: { "content-type": "text/html" },
    });
}

function client(fetchFn: FetchFn): ServiceNowClient {
  return new ServiceNowClient({
    baseUrl: "https://snow.example.com",
    user: "admin",
    password: "pw",
    fetchFn,
  });
}

const body = { shortDescription: "Suspicious PowerShell" };

describe("ServiceNowClient incidents", () => {
  it("builds the ref from a created incident", async () => {
    const ref = await client(
      jsonFetch({ result: { sys_id: "abc123", number: "INC0010001" } }),
    ).createIncident(body);

    expect(ref).toEqual({
      id: "abc123",
      number: "INC0010001",
      url: "https://snow.example.com/incident.do?sys_id=abc123",
    });
  });

  it("updates an incident from a normal JSON reply", async () => {
    const ref = await client(
      jsonFetch({ result: { sys_id: "abc123", number: "INC0010001" } }),
    ).updateIncident("abc123", body);

    expect(ref.id).toBe("abc123");
    expect(ref.number).toBe("INC0010001");
  });
});

describe("ServiceNowClient on a 200 reply that is not an incident (#3885)", () => {
  it("rejects a create answered with an HTML page, without quoting the page", async () => {
    const err = await client(htmlFetch())
      .createIncident(body)
      .catch((e: unknown) => e);

    expect(err).toBeInstanceOf(ServiceNowApiError);
    expect((err as ServiceNowApiError).kind).toBe("http");
    expect((err as ServiceNowApiError).message).toContain("invalid JSON from ServiceNow");
    expect((err as ServiceNowApiError).message).not.toContain("maintenance");
  });

  it("rejects a create answered with JSON that names no incident", async () => {
    const err = await client(jsonFetch({}))
      .createIncident(body)
      .catch((e: unknown) => e);

    expect(err).toBeInstanceOf(ServiceNowApiError);
    expect((err as ServiceNowApiError).kind).toBe("http");
  });
});
