import { describe, it, expect } from "vitest";
import { machineKeyer, sameMachine } from "../../src/analysis/correlateHost.js";

// Synthetic hosts only: two machines named ws01 in two domains, and a ws02 control (#3245).
const EAST = "ws01.east.example.test";
const WEST = "ws01.west.example.test";
const WS02 = "ws02.west.example.test";

describe("sameMachine (#3245)", () => {
  it("joins two spellings of one FQDN", () => {
    expect(sameMachine(EAST, "WS01.East.Example.Test.")).toBe(true);
  });
  it("keeps two FQDNs with one short name apart", () => {
    expect(sameMachine(EAST, WEST)).toBe(false);
  });
  it("still pairs a bare name with an FQDN of its short name", () => {
    expect(sameMachine("WS01", EAST)).toBe(true);
    expect(sameMachine(WEST, "ws01")).toBe(true);
  });
  it("pairs two bare names by name", () => {
    expect(sameMachine("ws01", "WS01")).toBe(true);
    expect(sameMachine("ws01", "ws02")).toBe(false);
  });
  it("never pairs different short names", () => {
    expect(sameMachine(EAST, WS02)).toBe(false);
  });
  it("compares IP literals whole", () => {
    expect(sameMachine("198.51.100.7", "198.51.100.7")).toBe(true);
    expect(sameMachine("198.51.100.7", "198.51.100.8")).toBe(false);
  });
  it("treats an empty host as its own value", () => {
    expect(sameMachine(undefined, "")).toBe(true);
    expect(sameMachine(undefined, EAST)).toBe(false);
  });
});

describe("machineKeyer (#3245)", () => {
  it("maps a bare name onto the one FQDN that has its short name", () => {
    const key = machineKeyer(["ws01", EAST]);
    expect(key("WS01")).toBe(EAST);
    expect(key(EAST)).toBe(EAST);
  });
  it("leaves a bare name unresolved when two FQDNs share it", () => {
    const key = machineKeyer(["ws01", EAST, WEST]);
    expect(key("ws01")).toBe("ws01");
    expect(key(EAST)).not.toBe(key(WEST));
  });
  it("keys by the bare name when no FQDN is present (unchanged behaviour)", () => {
    expect(machineKeyer(["WS01", "ws02"])("WS01")).toBe("ws01");
  });
  it("folds case and a trailing dot", () => {
    const key = machineKeyer(["WS01.EAST.example.test."]);
    expect(key("ws01.east.example.test")).toBe(EAST);
    expect(key("ws01")).toBe(EAST);
  });
  it("keys an IP literal whole and an empty host as empty", () => {
    const key = machineKeyer(["198.51.100.7", EAST]);
    expect(key("198.51.100.7")).toBe("198.51.100.7");
    expect(key(undefined)).toBe("");
  });
  it("agrees with sameMachine on unambiguous input", () => {
    const hosts = ["ws01", EAST, WS02, "ws02"];
    const key = machineKeyer(hosts);
    for (const a of hosts) for (const b of hosts) expect(key(a) === key(b)).toBe(sameMachine(a, b));
  });
});
