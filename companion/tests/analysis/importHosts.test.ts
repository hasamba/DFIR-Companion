import { describe, expect, it } from "vitest";
import { hostNames, hostNote, hostSummary, joinHosts } from "../../src/analysis/importHosts.js";

// #4374: an import line named the busiest host as if the whole file came from it.
const tally = (...names: string[]) => {
  const t = new Map<string, number>();
  for (const n of names) t.set(n, (t.get(n) ?? 0) + 1);
  return t;
};
const note = (...names: string[]) => hostNote(hostSummary(tally(...names)));

describe("hostNote", () => {
  it.each([
    ["no host", [], ""],
    ["one host", ["ACME-WS01", "ACME-WS01"], " (host ACME-WS01)"],
    ["two hosts", ["ACME-WS01", "ACME-WS01", "ACME-DC01"], " (2 hosts)"],
    ["one host in two cases", ["ACME-WS01", "acme-ws01", "ACME-WS01"], " (host ACME-WS01)"],
    ["a bare name and its only FQDN", ["ACME-WS01", "acme-ws01.acme.example"], " (host ACME-WS01)"],
    ["one short name in two domains", ["ws01.east.acme.example", "ws01.west.acme.example"], " (2 hosts)"],
    ["two addresses on one network", ["203.0.113.8", "203.0.113.77"], " (2 hosts)"],
  ])("%s", (_name, names, expected) => {
    expect(note(...names)).toBe(expected);
  });
});

describe("hostSummary", () => {
  it("keeps the most frequent host as the hostname, the first on a tie", () => {
    expect(hostSummary(tally("ACME-WS01", "ACME-DC01", "ACME-DC01")).hostname).toBe("ACME-DC01");
    expect(hostSummary(tally("ACME-WS01", "ACME-DC01")).hostname).toBe("ACME-WS01");
  });

  it("adds no host list for a single host, so such a result keeps its shape", () => {
    expect(hostSummary(tally("ACME-WS01"))).toEqual({ hostname: "ACME-WS01" });
    expect(hostSummary(tally())).toEqual({ hostname: "" });
    expect(hostNames(["ACME-WS01", "ACME-WS01", ""])).toEqual({});
  });
});

describe("joinHosts", () => {
  it("counts the hosts of both parts", () => {
    const hosts = joinHosts({ hostname: "ACME-WS01" }, { hostname: "ACME-DC01" });
    expect(hostNote({ hostname: "ACME-WS01", ...hosts })).toBe(" (2 hosts)");
  });

  it("matches a bare name in one part with its FQDN in the other", () => {
    const hosts = joinHosts({ hostname: "ws01" }, { hostname: "ws01.acme.example" });
    expect(hostNote({ hostname: "ws01", ...hosts })).toBe(" (host ws01)");
  });

  // As correlation treats it: a bare name beside two FQDNs of that name joins neither.
  it("sees two domains when each part knows only one of them", () => {
    const hosts = joinHosts(
      hostSummary(tally("ws01", "ws01.east.acme.example")),
      hostSummary(tally("ws01.west.acme.example")),
    );
    expect(hostNote({ hostname: "ws01", ...hosts })).toBe(" (3 hosts)");
  });

  it("an empty part adds nothing", () => {
    expect(joinHosts({ hostname: "ACME-WS01" }, { hostname: "" })).toEqual({});
  });
});
