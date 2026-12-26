import { describe, expect, it } from "vitest";
import { azureSighting, createAzureUploadHistory } from "../../src/analysis/azureUploadHistory.js";

// #4224 — which key listings of an upload were refused, read from the begin and end records of a call.

const RG = "/subscriptions/s/resourceGroups/rg/providers";
const listing = (status: string, over: Record<string, unknown> = {}) => ({
  operationName: "Microsoft.Storage/storageAccounts/listKeys/action",
  resourceId: `${RG}/Microsoft.Storage/storageAccounts/stsample01`,
  caller: "ops@example.test",
  callerIpAddress: "198.51.100.4",
  eventTimestamp: "2026-11-02T09:00:00Z",
  correlationId: "call-1",
  status,
  ...over,
});
const started = listing("Started");

describe("createAzureUploadHistory: refused key listings (#4224)", () => {
  it("is refused when the call failed and never succeeded, in any record order", () => {
    expect(createAzureUploadHistory([started, listing("Failed")]).refusedListing(started)).toBe(true);
    expect(createAzureUploadHistory([listing("Failed"), started]).refusedListing(started)).toBe(true);
    const upper = listing("Failed", {
      caller: "OPS@example.test",
      resourceId: started.resourceId.toUpperCase(),
    });
    expect(createAzureUploadHistory([started, upper]).refusedListing(started)).toBe(true);
  });

  it("is not refused with a success, with no result, or with another call's failure", () => {
    const refused = (...rows: Record<string, unknown>[]) =>
      createAzureUploadHistory([started, ...rows]).refusedListing(started);
    expect(refused()).toBe(false);
    expect(refused(listing("Succeeded"))).toBe(false);
    expect(refused(listing("Failed"), listing("Succeeded"))).toBe(false);
    expect(refused(listing("Failed", { correlationId: "call-2" }))).toBe(false);
    expect(refused(listing("Failed", { caller: "backup@example.test" }))).toBe(false);
    expect(refused(listing("Failed", { resourceId: `${started.resourceId}2` }))).toBe(false);
  });

  it("joins no records without a call id", () => {
    const [begin, end] = ["Started", "Failed"].map((s) => listing(s, { correlationId: undefined }));
    expect(createAzureUploadHistory([begin, end]).refusedListing(begin)).toBe(false);
  });

  it("answers the same after an extension-write question", () => {
    const history = createAzureUploadHistory([started, listing("Failed")]);
    const write = listing("Started", {
      operationName: "Microsoft.Compute/virtualMachines/extensions/write",
      resourceId: `${RG}/Microsoft.Compute/virtualMachines/vm-1/extensions/agent`,
    });
    history.callers.familiar(azureSighting(write));
    expect(history.refusedListing(started)).toBe(true);
  });
});
