import { describe, it, expect } from "vitest";
import { emptyState, type InvestigationState } from "../../src/analysis/stateTypes.js";
import {
  buildCustomerExposureTargets,
  extractCaseDomains,
  hasExposureFinding,
  summarizeExposure,
  type CustomerExposureProvider,
} from "../../src/analysis/customerExposure.js";
import type { CustomerTargets } from "../../src/analysis/customerStore.js";

function stateWith(descs: string[], iocs: string[] = []): InvestigationState {
  return {
    ...emptyState("c1"),
    forensicTimeline: descs.map((description, n) => ({
      id: `e${n + 1}`,
      timestamp: `2026-06-0${n + 1}T00:00:00Z`,
      description,
      severity: "Medium",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    })),
    iocs: iocs.map((value, n) => ({
      id: `i${n + 1}`,
      type: "domain",
      value,
      firstSeen: "2026-06-01T00:00:00Z",
    })),
  };
}

describe("buildCustomerExposureTargets", () => {
  it("checks only manually entered customer domains, never IOC domains found in the case", () => {
    const state = stateWith(
      [
        "User alice@example.com clicked a phishing link at evil-c2.test",
        "Remote domain payload.bad was contacted by host DC01",
      ],
      ["evil-c2.test", "payload.bad"],
    );
    const targets: CustomerTargets = { domains: ["example.com"], emails: [] };

    const built = buildCustomerExposureTargets(state, targets);

    expect(built.domains).toEqual(["example.com"]);
    expect(built.emails).toEqual(["alice@example.com"]);
    expect(built.emails).not.toContain("payload.bad");
  });

  it("checks manually entered emails even when their domain is not in the domain list", () => {
    const built = buildCustomerExposureTargets(stateWith(["No emails in evidence"]), {
      domains: [],
      emails: [" VIP@Example.org "],
    });

    expect(built.domains).toEqual([]);
    expect(built.emails).toEqual(["vip@example.org"]);
  });

  it("auto-discovers a customer domain from a case FQDN host, and checks emails under it", () => {
    const state = stateWith(["alice@example.com logged into DC01"]);
    state.forensicTimeline[0].asset = "web01.example.com";

    const built = buildCustomerExposureTargets(state, { domains: [], emails: [] });

    expect(built.domains).toEqual(["example.com"]);
    expect(built.emails).toEqual(["alice@example.com"]);
  });

  it("never auto-discovers a domain that is itself a case IOC", () => {
    const state = stateWith(["beacon seen"], ["evil-c2.test"]);
    state.forensicTimeline[0].asset = "srv1.evil-c2.test";

    const built = buildCustomerExposureTargets(state, { domains: [], emails: [] });

    expect(built.domains).toEqual([]);
  });

  it("does not auto-check case emails outside customer domains or emails recorded as IOCs", () => {
    const state = stateWith(
      ["alice@example.com received mail from attacker@phish.test and bob@other.test"],
      ["attacker@phish.test"],
    );
    state.iocs = [
      { id: "i1", type: "other", value: "attacker@phish.test", firstSeen: "2026-06-01T00:00:00Z" },
    ];

    const built = buildCustomerExposureTargets(state, { domains: ["example.com"], emails: [] });

    expect(built.emails).toEqual(["alice@example.com"]);
  });

  it("OPSEC: never sends a bare public-suffix TLD to a breach-check provider (#30)", () => {
    // A 2-label host like "evil.com" derives domain = "com" — that must NOT reach HIBP/LeakCheck.
    const state = emptyState("c1");
    state.forensicTimeline = [
      {
        id: "e1",
        timestamp: "2026-06-01T00:00:00Z",
        description: "inbound attack from evil.com",
        severity: "Medium",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "evil.com",
      },
    ];
    const built = buildCustomerExposureTargets(state, { domains: [], emails: [] });
    expect(built.domains).not.toContain("com");
    expect(built.domains).not.toContain("org");
    expect(built.domains).toEqual([]);
  });

  it("OPSEC: excludes an adversary domain that appears as a URL IOC, not just exact IOC values (#30)", () => {
    // A URL IOC value is a full URL (https://c2.evil.com/beacon); the derived parent domain
    // evil.com never exact-matches the IOC value, so the old filter leaked it to HIBP.
    const state = emptyState("c1");
    state.forensicTimeline = [
      {
        id: "e1",
        timestamp: "2026-06-01T00:00:00Z",
        description: "host connected to c2.evil.com",
        severity: "Medium",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "c2.evil.com",
      },
    ];
    state.iocs = [
      {
        id: "i1",
        type: "url",
        value: "https://c2.evil.com/beacon",
        firstSeen: "2026-06-01T00:00:00Z",
      },
    ];
    const built = buildCustomerExposureTargets(state, { domains: [], emails: [] });
    expect(built.domains).not.toContain("evil.com");
    expect(built.domains).toEqual([]);
  });

  it("OPSEC: excludes a deeper adversary subdomain whose derived domain is neither the IOC nor its parent (#30)", () => {
    // Asset "a.b.evil.com" derives the domain "b.evil.com" — not equal to the IOC "evil.com" nor
    // to its registrable parent, so an exact-set check let it through to HIBP. Anything at or
    // under an adversary name is adversary.
    const state = emptyState("c1");
    state.forensicTimeline = [
      {
        id: "e1",
        timestamp: "2026-06-01T00:00:00Z",
        description: "beacon",
        severity: "Medium",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "a.b.evil.com",
      },
    ];
    state.iocs = [{ id: "i1", type: "domain", value: "evil.com", firstSeen: "2026-06-01T00:00:00Z" }];
    const built = buildCustomerExposureTargets(state, { domains: [], emails: [] });
    expect(built.domains).toEqual([]);
  });

  it("OPSEC: keeps a genuine victim subdomain whose parent is NOT an IOC", () => {
    const state = emptyState("c1");
    state.forensicTimeline = [
      {
        id: "e1",
        timestamp: "2026-06-01T00:00:00Z",
        description: "logon",
        severity: "Medium",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "fs01.victim.org",
      },
    ];
    const built = buildCustomerExposureTargets(state, { domains: [], emails: [] });
    expect(built.domains).toEqual(["victim.org"]);
  });
});

describe("hasExposureFinding", () => {
  it("keeps rows with a breach, exposed data, or credential material", () => {
    expect(hasExposureFinding({ breach: "Adobe" })).toBe(true);
    expect(hasExposureFinding({ exposedData: ["8080/tcp"] })).toBe(true);
    expect(hasExposureFinding({ secretPresent: true })).toBe(true);
  });

  it("drops clean rows with no finding (checked, nothing found)", () => {
    expect(hasExposureFinding({})).toBe(false);
    expect(hasExposureFinding({ breach: "   ", exposedData: [], secretPresent: false })).toBe(false);
  });
});

describe("summarizeExposure", () => {
  it("runs all providers and strips raw secrets from stored findings", async () => {
    const providers: CustomerExposureProvider[] = [
      {
        name: "MockLeaks",
        lookupEmail: async (email) => [
          {
            provider: "MockLeaks",
            targetType: "email",
            target: email,
            email,
            breach: "ExampleBreach",
            exposedData: ["email", "password"],
            secretPresent: true,
            raw: { password: "cleartext-secret" },
          },
        ],
        lookupDomain: async (domain) => [
          {
            provider: "MockLeaks",
            targetType: "domain",
            target: domain,
            email: `alice@${domain}`,
            breach: "DomainBreach",
            raw: { password: "another-secret" },
          },
        ],
      },
    ];

    const summary = await summarizeExposure(
      stateWith(["alice@example.com logged in"]),
      { domains: ["example.com"], emails: [] },
      providers,
      { now: () => "2026-06-08T12:00:00Z", sleep: async () => {} },
    );

    expect(summary.targets).toEqual({ domains: ["example.com"], emails: ["alice@example.com"] });
    expect(summary.results).toHaveLength(2);
    expect(summary.results.map((r) => r.provider)).toEqual(["MockLeaks", "MockLeaks"]);
    expect(JSON.stringify(summary.results)).not.toContain("cleartext-secret");
    expect(summary.results.find((r) => r.targetType === "email")).toMatchObject({ secretPresent: true });
  });

  it("records provider errors without aborting other lookups", async () => {
    const providers: CustomerExposureProvider[] = [
      {
        name: "Bad",
        lookupEmail: async () => {
          throw new Error("rate limited");
        },
        lookupDomain: async () => [],
      },
      {
        name: "Good",
        lookupEmail: async (email) => [
          { provider: "Good", targetType: "email", target: email, breach: "B1" },
        ],
        lookupDomain: async () => [],
      },
    ];

    const summary = await summarizeExposure(
      stateWith(["alice@example.com"]),
      { domains: ["example.com"], emails: [] },
      providers,
      { now: () => "2026-06-08T12:00:00Z", sleep: async () => {} },
    );

    expect(summary.results).toHaveLength(1);
    expect(summary.errors).toEqual([
      { provider: "Bad", targetType: "email", target: "alice@example.com", error: "rate limited" },
    ]);
  });

  it("redacts a URL secret from a provider error before it is stored (#2208)", async () => {
    const providers: CustomerExposureProvider[] = [
      {
        name: "Leaky",
        lookupEmail: async () => [],
        lookupDomain: async () => {
          throw new TypeError(
            "Failed to parse URL from https://x.example.com/search?key=fakekey-example&query=a",
          );
        },
      },
    ];

    const summary = await summarizeExposure(
      stateWith([]),
      { domains: ["example.com"], emails: [] },
      providers,
      { now: () => "2026-06-08T12:00:00Z", sleep: async () => {} },
    );

    expect(summary.errors).toHaveLength(1);
    expect(summary.errors[0].error).toContain("key=[redacted]");
    expect(summary.errors[0].error).not.toContain("fakekey-example");
  });

  // #4030: the message fetch throws for an address with a sign-in, with the address in mid-text.
  it("redacts the sign-in of an address in mid-text before the error is stored", async () => {
    const secret = ["fake", "pass", "example"].join("-");
    const providers: CustomerExposureProvider[] = [
      {
        name: "Leaky",
        lookupEmail: async () => [],
        lookupDomain: async () => {
          await fetch(["https://svc", `${secret}@breach.example.test/search`].join(":"));
          return [];
        },
      },
    ];

    const summary = await summarizeExposure(
      stateWith([]),
      { domains: ["example.com"], emails: [] },
      providers,
      { now: () => "2026-06-08T12:00:00Z", sleep: async () => {} },
    );

    expect(summary.errors[0].error).toContain("https://svc:[redacted]@breach.example.test/search");
    expect(summary.errors[0].error).not.toContain(secret);
  });
});

// #3619: every event was checked against every IOC host and parent, so the domain scan grew with
// events × IOCs and held the server for seconds on a case open. The decision depends only on the
// asset, so it is now made once per distinct asset. Output equivalence: caseOpenCpuEquivalence.test.ts.
describe("extractCaseDomains — at scale (#3619)", () => {
  it("scans 100k events over 1,000 assets against 2,000 domain IOCs quickly", () => {
    const state: InvestigationState = {
      ...emptyState("c1"),
      forensicTimeline: Array.from({ length: 100_000 }, (_, n) => ({
        id: `e${n}`,
        timestamp: "2026-06-01T00:00:00Z",
        description: "synthetic",
        severity: "Medium" as const,
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: `ws${n % 1000}.site${n % 50}.corp-example.test`,
      })),
      iocs: Array.from({ length: 2000 }, (_, n) => ({
        id: `i${n}`,
        type: "domain" as const,
        value: `c2-${n}.bad${n}.example.net`,
        firstSeen: "2026-06-01T00:00:00Z",
      })),
    };
    const t = performance.now();
    const domains = extractCaseDomains(state);
    const ms = performance.now() - t;
    expect(domains).toHaveLength(50);
    // Generous for a slow CI runner; the per-asset decision is far under it.
    expect(ms).toBeLessThan(1500);
  });
});

// #3650: the domain was everything after an asset's first dot, with no IP check, so an IP asset
// such as "10.1.2.3" gave the fake customer domain "1.2.3", which the breach check then sent to
// third-party providers. No real top-level domain starts with a digit, and a reverse-DNS zone is
// never a customer domain.
describe("extractCaseDomains — IP and reverse-DNS assets give no domain (#3650)", () => {
  function assetState(assets: string[]): InvestigationState {
    return {
      ...emptyState("c3650"),
      forensicTimeline: assets.map((asset, n) => ({
        id: `e${n}`,
        timestamp: "2026-06-01T00:00:00Z",
        description: "synthetic",
        severity: "Medium" as const,
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset,
      })),
    };
  }

  it.each([
    ["IPv4", "10.1.2.3"],
    ["IPv4 (RFC 5737)", "203.0.113.9"],
    ["IPv4 with a port", "192.0.2.5:445"],
    ["IPv4 CIDR", "192.0.2.5/24"],
    ["IPv4-mapped IPv6", "::ffff:192.0.2.7"],
    ["bracketed IPv4-mapped IPv6", "[::ffff:192.0.2.7]"],
    ["bare IPv6", "2001:db8::1"],
    ["a name with an IP after it", "host1.198.51.100.5"],
    ["an IPv4 reverse-DNS name", "9.113.0.203.in-addr.arpa"],
    ["the IPv4 reverse-DNS zone", "x.in-addr.arpa"],
    ["an IPv6 reverse-DNS name", "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"],
    ["a reverse-DNS name, trailing dot, mixed case", "5.2.0.192.IN-ADDR.ARPA."],
  ])("drops %s (%s)", (_label, asset) => {
    expect(extractCaseDomains(assetState([asset]))).toEqual([]);
  });

  it("keeps real names, including a label with a digit further in", () => {
    expect(
      extractCaseDomains(assetState(["ws01.corp.example", "x.3com.example", "db.trail-example.test."])),
    ).toEqual(["corp.example", "3com.example", "trail-example.test."]);
  });

  it("sends no IP fragment or reverse-DNS zone to the breach check", () => {
    const state = assetState(["10.1.2.3", "192.0.2.5:445", "9.113.0.203.in-addr.arpa", "ws01.corp.example"]);
    expect(buildCustomerExposureTargets(state, { domains: [], emails: [] }).domains).toEqual([
      "corp.example",
    ]);
  });
});
