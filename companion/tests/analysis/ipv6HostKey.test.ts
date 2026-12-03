// #3316: the shared host rule (iocAnchors.hostPart / shortHost) cut an IPv6 literal at its first
// colon, so `2001:db8::1` keyed to `2001` and `::1` to "". A host the case records by an IPv6 address
// then made every IPv6 IOC sharing the first group "own infrastructure", a Second Look restricted to
// `::1` dropped its restriction, and two IPv6 hosts sharing a first group collapsed in collection
// satisfaction and the handoff brief. Documentation-range addresses (2001:db8::/32) throughout.
import { describe, it, expect } from "vitest";
import type { ForensicEvent, IOC, InvestigationState } from "../../src/analysis/stateTypes.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { classifyVerdict, hostPart, isKnownHostAsset, shortHost } from "../../src/analysis/iocAnchors.js";
import { buildSecondLookRequests, resolveSecondLookRequests } from "../../src/analysis/secondLook.js";
import { collectSatisfiedBy, type OpenCollectTarget } from "../../src/analysis/collectSatisfaction.js";
import { unsatisfiedCollections, type CollectRowReader } from "../../src/analysis/handoffCollections.js";

function ev(id: string, asset: string, over: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: "2026-01-02T10:00:00.000Z",
    description: "4624 logon",
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset,
    sources: ["Security.evtx"],
    ...over,
  };
}

function suspiciousIp(id: string, value: string): IOC {
  return {
    id,
    type: "ip",
    value,
    firstSeen: "",
    enrichments: [
      { source: "OpenCTI", verdict: "suspicious", fetchedAt: "2026-01-01T00:00:00Z", status: "live" },
    ],
  };
}

describe("the shared host rule keeps an IPv6 literal whole (#3316)", () => {
  it("keeps a bare, bracketed, URL or port-qualified address whole", () => {
    expect(hostPart("2001:db8::1")).toBe("2001:db8::1");
    expect(hostPart("::1")).toBe("::1");
    expect(hostPart("[2001:db8::1]:443")).toBe("2001:db8::1");
    expect(hostPart("[2001:DB8::1]")).toBe("2001:db8::1");
    expect(hostPart("https://[2001:db8::1]:8443/login?x=1")).toBe("2001:db8::1");
    expect(shortHost("2001:db8::1")).toBe("2001:db8::1");
    expect(shortHost("http://[::1]/")).toBe("::1");
  });

  it("matches the compressed and expanded spellings of one address", () => {
    expect(hostPart("2001:0db8:0000:0000:0000:0000:0000:0001")).toBe("2001:db8::1");
    expect(hostPart("0:0:0:0:0:0:0:1")).toBe("::1");
  });

  it("folds an IPv4-mapped address onto the IPv4 address it carries", () => {
    // Windows Security 4624 records IpAddress this way on a dual-stack host.
    expect(hostPart("::ffff:203.0.113.8")).toBe("203.0.113.8");
    expect(hostPart("::FFFF:cb00:7108")).toBe("203.0.113.8");
    expect(shortHost("::ffff:203.0.113.8")).toBe("203.0.113.8");
  });

  it("keeps a scoped address's zone, so two interfaces' peers stay apart", () => {
    expect(hostPart("fe80::1%eth0")).toBe("fe80::1%eth0");
    expect(hostPart("[fe80::1%25eth0]:22")).toBe("fe80::1%eth0");
    expect(hostPart("fe80::1%eth1")).not.toBe(hostPart("fe80::1%eth0"));
    // A bare `%25` inside brackets is the numeric zone 25, not an empty encoded zone (#3316 review).
    expect(hostPart("[fe80::1%25]:443")).toBe("fe80::1%25");
    expect(hostPart("[fe80::2%25]:443")).toBe("fe80::2%25");
    expect(hostPart("fe80::1%25")).toBe("fe80::1%25");
  });

  it("never lets a MAC address or a malformed literal pass as IPv6", () => {
    expect(hostPart("aa:bb:cc:dd:ee:ff")).toBe("aa");
    expect(hostPart("2001:db8:::1")).not.toBe("2001:db8::1");
    expect(hostPart(":1:2:3:4:5:6:7:8")).not.toBe("1:2:3:4:5:6:7:8");
    expect(hostPart("[::1]extra")).not.toBe("::1");
  });

  it("leaves names and IPv4 as they were", () => {
    expect(hostPart("db-01:443")).toBe("db-01");
    expect(hostPart("https://evil.example/x")).toBe("evil.example");
    expect(shortHost("DC01.corp.example")).toBe("dc01");
    expect(shortHost("http://203.0.113.8:8080/x")).toBe("203.0.113.8");
  });
});

describe("own infrastructure with an IPv6-named host (#3316)", () => {
  it("marks only that exact address, in any spelling, as the case's own", () => {
    const hosts = new Set([shortHost("2001:db8::1")]);
    expect(isKnownHostAsset("2001:db8::1", hosts)).toBe(true);
    expect(isKnownHostAsset("2001:0db8::0001", hosts)).toBe(true);
    expect(isKnownHostAsset("2001:db8::99", hosts)).toBe(false);
    const opts = { hasBehavioralEvent: false, hostNames: hosts };
    expect(classifyVerdict(suspiciousIp("a", "2001:db8::1"), opts)).toBe("conflicted");
    expect(classifyVerdict(suspiciousIp("b", "2001:db8::99"), opts)).toBe("lone-intel");
    // A URL IOC with user information still names the host (#3316 review).
    expect(classifyVerdict({ ...suspiciousIp("c", "https://analyst@[2001:db8::1]/status") }, opts)).toBe(
      "conflicted",
    );
    expect(hostPart("https://analyst@evil.example/x")).toBe("evil.example");
  });
});

describe("Second Look restricted to an IPv6 host (#3316)", () => {
  it("keeps only the rows on that address", () => {
    const requests = buildSecondLookRequests({
      modelRequests: [{ host: "::1", keywords: ["mimikatz"], reason: "local credential dump" }],
    });
    expect(requests).toHaveLength(1);
    expect(requests[0].host).toBe("::1");
    const rows = [
      ev("s1", "::1", { description: "mimikatz sekurlsa" }),
      ev("s2", "::2", { description: "mimikatz sekurlsa" }),
    ];
    const [res] = resolveSecondLookRequests(requests, rows, new Set());
    expect(res.matchedEventIds).toEqual(["s1"]);
  });
});

describe("collections on IPv6 hosts sharing a first group (#3316)", () => {
  const target: OpenCollectTarget = {
    key: "2001:db8::1|security.evtx",
    host: "2001:db8::1",
    source: "Security.evtx",
    from: "nextStep",
    refId: "n1",
    summary: "Collect 2001:db8::1 Security.evtx",
    issuedAfterImportSeq: 1,
  };

  it("a neighbour host's row never satisfies the request", () => {
    expect(collectSatisfiedBy(target, [ev("2e1", "2001:db8::99")])).toEqual([]);
    expect(collectSatisfiedBy(target, [ev("2e1", "2001:db8::1")])).toEqual(["2e1"]);
  });

  it("the handoff brief never reads the neighbour host", async () => {
    const state = {
      ...emptyState("c1"),
      nextSteps: [
        {
          id: "n1",
          priority: "high",
          action: "Collect Security log",
          pointer: "",
          collect: { host: "2001:db8::1", logSource: "Security.evtx", issuedAfterImportSeq: 1 },
        },
      ],
    } as unknown as InvestigationState;
    const read: string[] = [];
    const rowsByHost: Record<string, ForensicEvent[]> = {
      "2001:db8::1": [ev("1e1", "2001:db8::1")],
      "2001:db8::99": [ev("9e1", "2001:db8::99")],
    };
    const reader: CollectRowReader = {
      hosts: async () => Object.keys(rowsByHost),
      rows: async function* (host) {
        read.push(host);
        yield rowsByHost[host] ?? [];
      },
    };
    const open = await unsatisfiedCollections(state, reader);
    expect(read).toEqual(["2001:db8::1"]);
    expect(open).toEqual([expect.objectContaining({ seenSeq: 1 })]);
  });
});
