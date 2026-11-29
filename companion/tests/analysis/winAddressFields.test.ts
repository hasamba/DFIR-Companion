import { describe, it, expect } from "vitest";
import { windowsAddressKeys, eventDataFields } from "../../src/analysis/winAddressFields.js";

describe("windowsAddressKeys (#3096)", () => {
  it("reads a 4648's IpAddress as the destination and gives it no source key", () => {
    const k = windowsAddressKeys(4648);
    expect(k.source).toEqual([]);
    expect(k.destination).toContain("IpAddress");
  });

  it("keeps a 4624's IpAddress as the source, as before", () => {
    expect(windowsAddressKeys(4624)).toEqual({
      source: ["IpAddress", "SourceIp"],
      destination: ["DestinationIp"],
      port: "DestinationPort",
    });
  });

  it("keeps the WFP 5156 spellings (#1211)", () => {
    expect(windowsAddressKeys(5156)).toEqual({
      source: ["SourceAddress"],
      destination: ["DestAddress"],
      port: "DestPort",
    });
  });

  it("never lists IpAddress on both sides for any event ID", () => {
    for (const eid of [1, 3, 4624, 4625, 4648, 4688, 5140, 5156]) {
      const k = windowsAddressKeys(eid);
      expect(k.source.filter((s) => k.destination.includes(s))).toEqual([]);
    }
  });

  it("prefixes citation names with EventData", () => {
    expect(eventDataFields(["IpAddress", "SourceIp"])).toEqual(["EventData.IpAddress", "EventData.SourceIp"]);
  });
});
