import { describe, it, expect } from "vitest";
import {
  windowsAddressKeys,
  eventDataFields,
  windowsDestinationHost,
  windowsNetworkBlock,
  windowsNetworkProvenance,
  windowsSourceAddress,
} from "../../src/analysis/winAddressFields.js";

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
      destinationHost: [],
      port: "DestinationPort",
    });
  });

  it("keeps the WFP 5156 spellings (#1211)", () => {
    expect(windowsAddressKeys(5156)).toEqual({
      source: ["SourceAddress"],
      destination: ["DestAddress"],
      destinationHost: [],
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

// #3091: a 4648 names the server the credentials were used against in TargetServerName.
describe("windowsDestinationHost (#3091)", () => {
  const read = (v: Record<string, string>) => (k: string) => v[k] ?? "";
  const host = (eid: number, v: Record<string, string>, self = "HOST-SRC") =>
    windowsDestinationHost(windowsAddressKeys(eid), read(v), self);

  it("reads a 4648's TargetServerName as the destination host", () => {
    expect(windowsAddressKeys(4648).destinationHost).toEqual(["TargetServerName"]);
    expect(host(4648, { TargetServerName: "HOST-DST" })).toBe("HOST-DST");
    expect(host(4648, { TargetServerName: "  \\\\host-dst.corp.example " })).toBe("host-dst.corp.example");
  });

  it("strips an SPN-style service prefix and a port", () => {
    expect(host(4648, { TargetServerName: "cifs/HOST-DST.corp.example" })).toBe("HOST-DST.corp.example");
    expect(host(4648, { TargetServerName: "HOST/host-dst:445" })).toBe("host-dst");
  });

  it("gives every other event ID no destination host key", () => {
    for (const eid of [3, 4624, 4625, 5156]) expect(windowsAddressKeys(eid).destinationHost).toEqual([]);
    expect(host(4624, { TargetServerName: "HOST-DST" })).toBeUndefined();
  });

  it("drops placeholders, loopback names, IP literals and the recording host itself", () => {
    for (const v of ["", "-", "localhost", "LOCALHOST", "127.0.0.1", "10.0.0.9", "::1", "fe80::1"]) {
      expect(host(4648, { TargetServerName: v })).toBeUndefined();
    }
    expect(host(4648, { TargetServerName: "host-src" })).toBeUndefined();
    expect(host(4648, { TargetServerName: "HOST-SRC" }, "host-src.corp.example")).toBeUndefined();
    expect(host(4648, { TargetServerName: "host-src.corp.example" }, "HOST-SRC")).toBeUndefined();
  });

  it("keeps a same-short-name server in another domain", () => {
    expect(host(4648, { TargetServerName: "srv.west.example" }, "srv.east.example")).toBe("srv.west.example");
  });
});

describe("windowsNetworkBlock / windowsNetworkProvenance (#3091)", () => {
  it("builds no block when nothing is known", () => {
    expect(windowsNetworkBlock({})).toEqual({});
    expect(windowsNetworkProvenance(windowsAddressKeys(4624), {})).toEqual({});
  });

  it("puts the destination host next to the destination address and cites TargetServerName", () => {
    const parts = { destinationIp: "10.0.0.9", destinationHost: "HOST-DST" };
    expect(windowsNetworkBlock(parts)).toEqual({
      network: { destination: { address: "10.0.0.9", hostname: "HOST-DST" } },
    });
    expect(windowsNetworkProvenance(windowsAddressKeys(4648), parts)).toEqual({
      "network.destination.address": ["EventData.IpAddress", "EventData.DestinationIp"],
      "network.destination.hostname": ["EventData.TargetServerName"],
    });
  });

  it("keeps the edge-observed source, port and protocol shape", () => {
    const source = { address: "10.0.0.5", provenance: "edge-observed" as const };
    expect(
      windowsNetworkBlock({ sourceIp: "10.0.0.5", source, destinationPort: 445, protocol: "6" }),
    ).toEqual({
      network: {
        source: { address: "10.0.0.5", provenance: "edge-observed" },
        destination: { port: 445 },
        protocol: "6",
      },
    });
    expect(windowsNetworkBlock({ destinationPort: 0 })).toEqual({});
  });

  it("carries only the stamped source the importer built, never a bare sourceIp (#1265 write site)", () => {
    expect(windowsNetworkBlock({ sourceIp: "10.0.0.5" })).toEqual({});
  });
});

describe("windowsSourceAddress (#3091)", () => {
  const clean = (v: string) => (v.startsWith("127.") || v === "::1" || v.startsWith("::ffff:127.") ? "" : v);
  it("keeps a loopback source the IOC filter drops, and passes others through the filter", () => {
    expect(windowsSourceAddress("127.0.0.1", clean)).toBe("127.0.0.1");
    expect(windowsSourceAddress("::1", clean)).toBe("::1");
    expect(windowsSourceAddress("::ffff:127.0.0.1", clean)).toBe("127.0.0.1");
    expect(windowsSourceAddress("192.0.2.5", clean)).toBe("192.0.2.5");
    expect(windowsSourceAddress("-", () => "")).toBe("");
  });
});
