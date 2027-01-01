import { describe, it, expect, vi } from "vitest";
import { buildAssetGraph } from "../../src/analysis/assetGraph.js";
import { SubstringIndex } from "../../src/analysis/substringIndex.js";
import { emptyState } from "../../src/analysis/stateTypes.js";

const HASH = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

describe("buildAssetGraph", () => {
  it("derives host assets from events and links IoCs by hash field, description, and findings", () => {
    const s = emptyState("c1");
    s.iocs.push(
      { id: "i1", type: "hash", value: HASH, firstSeen: "" },
      { id: "i2", type: "ip", value: "10.0.0.5", firstSeen: "" },
      { id: "i3", type: "domain", value: "evil.example.com", firstSeen: "" }, // never referenced
    );
    s.findings.push({
      id: "f1",
      severity: "Critical",
      title: "Ransomware",
      description: "",
      relatedIocs: ["i1"],
      sourceScreenshots: [],
      mitreTechniques: [],
      firstSeen: "",
      lastUpdated: "",
      status: "confirmed",
    });
    s.forensicTimeline.push(
      {
        id: "e1",
        timestamp: "2026-05-20T09:00:00Z",
        description: "encryptor executed",
        severity: "Critical",
        mitreTechniques: [],
        relatedFindingIds: ["f1"],
        sourceScreenshots: [],
        asset: "WIN-01",
        sha256: HASH,
      },
      {
        id: "e2",
        timestamp: "2026-05-20T09:05:00Z",
        description: "beacon to 10.0.0.5",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "WIN-01",
      },
    );

    const g = buildAssetGraph(s);
    const win = g.assets.find((a) => a.name === "WIN-01")!;
    expect(win.type).toBe("host");
    expect(win.compromised).toBe(true); // finding + Critical event
    expect(new Set(win.iocIds)).toEqual(new Set(["i1", "i2"])); // hash (field/finding) + ip (description)
    expect(g.iocs.find((i) => i.id === "i3")).toBeUndefined(); // unconnected IoC excluded
    expect(g.edges).toEqual(
      expect.arrayContaining([
        { asset: win.id, ioc: "i1" },
        { asset: win.id, ioc: "i2" },
      ]),
    );
  });

  it("extracts account assets (DOMAIN\\user, UPN) but not file-path segments", () => {
    const s = emptyState("c1");
    s.iocs.push({ id: "i1", type: "ip", value: "10.0.0.9", firstSeen: "" });
    s.forensicTimeline.push(
      {
        id: "e1",
        timestamp: "",
        description: "logon by ADATUMLAB\\jdoe from 10.0.0.9; file C:\\Users\\srv\\x.exe",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "DC01",
      },
      {
        id: "e2",
        timestamp: "",
        description: "token for admin@adatumlab.local observed",
        severity: "Medium",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
      },
    );

    const g = buildAssetGraph(s);
    const names = g.assets.map((a) => a.name);
    expect(names).toContain("ADATUMLAB\\jdoe");
    expect(names).toContain("admin@adatumlab.local");
    expect(names).toContain("DC01");
    expect(names.some((n) => /users\\srv/i.test(n))).toBe(false); // path segment must not become an account

    // Regression: a relative file path like Zip\7z.exe matches DOMAIN\user but is a FILE, not a user.
    s.forensicTimeline.push({
      id: "e3",
      description: "process execution from archive Zip\\7z.exe extracted Mimikatz",
      timestamp: "",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    });
    const g2 = buildAssetGraph(s);
    const names2 = g2.assets.map((a) => a.name);
    expect(names2.some((n) => /7z\.exe/i.test(n))).toBe(false); // file path must not become an account
    // ...but a real username that happens to contain a dot is still extracted.
    s.forensicTimeline.push({
      id: "e4",
      description: "logon by CORP\\first.last succeeded",
      timestamp: "",
      severity: "Low",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    });
    expect(buildAssetGraph(s).assets.map((a) => a.name)).toContain("CORP\\first.last");

    const acct = g.assets.find((a) => a.name === "ADATUMLAB\\jdoe")!;
    expect(acct.type).toBe("account");
    expect(acct.iocIds).toContain("i1"); // account linked to the IP in its event
  });

  it("links an IP IoC referenced only in the description, with boundary-aware matching", () => {
    const s = emptyState("c1");
    s.iocs.push(
      { id: "i1", type: "ip", value: "192.168.1.1", firstSeen: "" }, // the gateway
      { id: "i2", type: "ip", value: "1.1.1.1", firstSeen: "" }, // shorter prefix of a longer IP
    );
    s.forensicTimeline.push(
      // i1 appears ONLY in free text (no structured field, no finding) → must still link.
      {
        id: "e1",
        timestamp: "",
        description: "outbound beacon to 192.168.1.1 observed",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "HOST-A",
      },
      // Mentions 192.168.1.10 / 11.1.1.10 only — must NOT link i1 (192.168.1.1) or i2 (1.1.1.1).
      {
        id: "e2",
        timestamp: "",
        description: "scan from 192.168.1.10 and 11.1.1.10",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "HOST-B",
      },
    );

    const g = buildAssetGraph(s);
    const a = g.assets.find((x) => x.name === "HOST-A")!;
    const b = g.assets.find((x) => x.name === "HOST-B")!;
    expect(a.iocIds).toContain("i1"); // (1) IP-only-in-description is linked
    expect(b.iocIds).not.toContain("i1"); // (2) 192.168.1.1 NOT inside 192.168.1.10
    expect(b.iocIds).not.toContain("i2"); //     1.1.1.1 NOT inside 11.1.1.10
  });

  it("connects one IoC to multiple assets", () => {
    const s = emptyState("c1");
    s.iocs.push({ id: "i1", type: "ip", value: "8.8.8.8", firstSeen: "" });
    s.forensicTimeline.push(
      {
        id: "e1",
        timestamp: "",
        description: "conn to 8.8.8.8",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "HOST-A",
      },
      {
        id: "e2",
        timestamp: "",
        description: "conn to 8.8.8.8",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "HOST-B",
      },
    );
    const g = buildAssetGraph(s);
    expect(g.iocs.find((i) => i.id === "i1")!.assetIds.length).toBe(2);
  });

  it("returns an empty graph for an empty case", () => {
    const g = buildAssetGraph(emptyState("c1"));
    expect(g).toEqual({ assets: [], iocs: [], edges: [] });
  });
});

describe("buildAssetGraph — time window (#83)", () => {
  function seeded() {
    const s = emptyState("c1");
    s.iocs.push(
      { id: "i1", type: "ip", value: "10.0.0.5", firstSeen: "" },
      { id: "i2", type: "ip", value: "10.0.0.9", firstSeen: "" },
    );
    s.forensicTimeline.push(
      {
        id: "e1",
        timestamp: "2026-05-20T09:00:00Z",
        description: "beacon to 10.0.0.5",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "WIN-01",
      },
      {
        id: "e2",
        timestamp: "2026-05-20T12:00:00Z",
        description: "beacon to 10.0.0.9",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "WIN-02",
      },
    );
    return s;
  }

  it("keeps only assets/IoCs whose events fall inside the window", () => {
    const g = buildAssetGraph(seeded(), { from: "2026-05-20T08:00:00Z", until: "2026-05-20T10:00:00Z" });
    expect(g.assets.map((a) => a.name)).toEqual(["WIN-01"]); // WIN-02's event is out of range
    expect(g.iocs.map((i) => i.id)).toEqual(["i1"]); // only the in-range IoC links
    expect(g.edges).toEqual([{ asset: "host:win-01", ioc: "i1" }]);
  });

  it("honors an open-ended (from-only / until-only) window", () => {
    const fromOnly = buildAssetGraph(seeded(), { from: "2026-05-20T11:00:00Z" });
    expect(fromOnly.assets.map((a) => a.name)).toEqual(["WIN-02"]);
    const untilOnly = buildAssetGraph(seeded(), { until: "2026-05-20T11:00:00Z" });
    expect(untilOnly.assets.map((a) => a.name)).toEqual(["WIN-01"]);
  });

  it("an empty/absent window is identical to no window (full graph)", () => {
    const full = buildAssetGraph(seeded());
    expect(buildAssetGraph(seeded(), {})).toEqual(full);
    expect(buildAssetGraph(seeded(), { from: "", until: "" })).toEqual(full);
    expect(full.assets).toHaveLength(2);
  });

  it("keeps events with an unparseable/absent timestamp (mirrors the client filter)", () => {
    const s = emptyState("c1");
    s.iocs.push({ id: "i1", type: "ip", value: "10.0.0.5", firstSeen: "" });
    s.forensicTimeline.push({
      id: "e1",
      timestamp: "",
      description: "beacon to 10.0.0.5",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset: "WIN-01",
    });
    const g = buildAssetGraph(s, { from: "2026-05-20T08:00:00Z", until: "2026-05-20T10:00:00Z" });
    expect(g.assets.map((a) => a.name)).toEqual(["WIN-01"]); // undated → can't prove out of range → kept
  });
});

// #1461: a loader was TOLD an address on its command line. The graph still links it to the host
// that ran the loader — "seen in an event on this asset" holds — but the IoC node and the edge say
// `referenced`, so no renderer draws it as a connection the host made.
describe("#1461 -- a mentioned network IoC links as a reference, not a connection", () => {
  function graphWith(events: Array<{ id: string; description: string; dstIp?: string }>) {
    const s = emptyState("c1");
    s.iocs.push(
      { id: "i-plain", type: "ip", value: "203.0.113.5", firstSeen: "" },
      { id: "i-ment", type: "ip", value: "91.191.209.46", firstSeen: "", provenance: "mentioned" },
    );
    for (const e of events) {
      s.forensicTimeline.push({
        id: e.id,
        timestamp: "2026-05-20T09:00:00Z",
        description: e.description,
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "WIN-01",
        ...(e.dstIp ? { dstIp: e.dstIp } : {}),
      });
    }
    return buildAssetGraph(s);
  }

  it("flags the IoC node and its edge, and leaves the plain IoC untouched", () => {
    const g = graphWith([
      { id: "e1", description: "Sysmon EID 3 to 203.0.113.5:443", dstIp: "203.0.113.5" },
      { id: "e2", description: "loader.exe --reported-meterpreter-stage 91.191.209.46:12385" },
    ]);
    const byId = Object.fromEntries(g.iocs.map((i) => [i.id, i]));
    expect(byId["i-ment"].mentioned).toBe(true);
    expect(byId["i-plain"].mentioned).toBeUndefined();
    const edgeFor = (ioc: string) => g.edges.find((e) => e.ioc === ioc);
    expect(edgeFor("i-ment")?.referenced).toBe(true);
    expect(edgeFor("i-plain")?.referenced).toBeUndefined();
    // Both still reach the host — the reference is a lead on WIN-01, not nothing.
    expect(byId["i-ment"].assetIds).toEqual(["host:win-01"]);
    expect(byId["i-plain"].assetIds).toEqual(["host:win-01"]);
  });
});

describe("buildAssetGraph — repeated descriptions", () => {
  it("searches each distinct text once and still links every event's own asset", () => {
    const event = (id: string, asset: string, description: string) => ({
      ...{ id, asset, description, timestamp: "2026-06-01T00:00:00Z", severity: "Low" as const },
      ...{ mitreTechniques: [], relatedFindingIds: [], sourceScreenshots: [] },
    });
    const text = "connection to 10.0.0.5 and Files.Example";
    const search = vi.spyOn(SubstringIndex.prototype, "forEachMatch");
    try {
      const graph = buildAssetGraph({
        ...emptyState("c"),
        iocs: [
          { id: "i1", type: "ip", value: "10.0.0.5", firstSeen: "" },
          { id: "i2", type: "domain", value: "files.example", firstSeen: "" },
        ],
        forensicTimeline: [
          event("e1", "ACME-WS01", text),
          event("e2", "ACME-WS02", text),
          event("e3", "ACME-WS01", text),
          event("e4", "ACME-WS02", "connection to 10.0.0.55"),
        ],
      });
      expect(search).toHaveBeenCalledTimes(2);
      expect(graph.edges.map((e) => `${e.asset}>${e.ioc}`)).toEqual([
        "host:acme-ws01>i1",
        "host:acme-ws01>i2",
        "host:acme-ws02>i1",
        "host:acme-ws02>i2",
      ]);
      expect(graph.assets.map((a) => a.eventCount)).toEqual([2, 2]);
    } finally {
      search.mockRestore();
    }
  });
});
