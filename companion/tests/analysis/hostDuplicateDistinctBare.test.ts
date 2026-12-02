import { describe, it, expect } from "vitest";
import {
  distinctBareHostsFrom,
  type HostDuplicateDismissal,
} from "../../src/analysis/hostDuplicateDismissals.js";

// The bare names correlation keeps apart from an FQDN of that name (#3248).
const d = (canonical: string, other: string): HostDuplicateDismissal => ({
  canonical,
  other,
  dismissedAt: "2026-08-15T10:00:00Z",
  dismissedBy: "alice",
});

describe("distinctBareHostsFrom (#3248)", () => {
  it("counts a bare name dismissed against an FQDN with its first label, either side", () => {
    expect([...distinctBareHostsFrom([d("ws01.east.example.test", "ws01")])]).toEqual(["ws01"]);
    expect([...distinctBareHostsFrom([d("WS02", "ws02.west.example.test")])]).toEqual(["ws02"]);
  });
  it("folds case and a trailing dot", () => {
    expect([...distinctBareHostsFrom([d("WS01.East.Example.Test.", "WS01")])]).toEqual(["ws01"]);
  });
  it("ignores an IP/name pair, a different-label pair and an FQDN/FQDN pair", () => {
    expect(distinctBareHostsFrom([d("ws01.east.example.test", "198.51.100.7")]).size).toBe(0);
    expect(distinctBareHostsFrom([d("198.51.100.7", "ws01")]).size).toBe(0);
    expect(distinctBareHostsFrom([d("ws01.east.example.test", "ws02")]).size).toBe(0);
    expect(distinctBareHostsFrom([d("ws01.east.example.test", "ws01.west.example.test")]).size).toBe(0);
  });
  it("is empty for no dismissals", () => {
    expect(distinctBareHostsFrom([]).size).toBe(0);
  });
});
