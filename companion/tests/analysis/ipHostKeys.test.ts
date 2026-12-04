// #3317: host keys outside correlateHost took the text before the first dot of a host, so a host
// the case records by its IPv4 address (a log that names the machine only by IP) shared one key with
// every host in its first octet: `203.0.113.8` and `203.0.113.77` both became `203`. Each key now
// reuses the shared rule correlateHost uses: an address is kept whole, a name keys by its first label.
// Documentation-range addresses throughout.
import { describe, it, expect } from "vitest";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { shortHostKey } from "../../src/analysis/hostShortKey.js";
import { shortHost } from "../../src/analysis/correlateHost.js";
import { computeChainSignature, legacyChainSignature } from "../../src/analysis/chainSignature.js";
import { withSignature } from "../../src/analysis/correlate.js";
import { assetKey } from "../../src/analysis/gapEdgeClass.js";
import { shortHostName as identityShortName } from "../../src/analysis/hostIdentity.js";
import { shortHostName as huntShortName } from "../../src/analysis/huntHostKey.js";
import { mergeHostRenameRecords, type HostRenameRecord } from "../../src/analysis/hostRenameRecord.js";
import { hostBuildMarkers, splitHostHistory } from "../../src/analysis/gapHostHistory.js";
import { windowsAddressKeys, windowsDestinationHost } from "../../src/analysis/winAddressFields.js";
import { HuntAggregation } from "../../src/analysis/huntQueryAggregation.js";
import { withSilentEndpoints } from "../../src/integrations/velociraptor/aiAgentRuns.js";
import { realmCompatible } from "../../src/analysis/kerberoastChain.js";
import { heldBuildWindows, heldEngineContext } from "../../src/analysis/ai/watson/heldWindows.js";

const A = "203.0.113.8";
const B = "203.0.113.77";

function ev(id: string, asset: string, over: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: "2026-01-02T10:00:00.000Z",
    description: "Process Create",
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset,
    sources: ["Sysmon"],
    ...over,
  };
}

describe("the shared short-host rule (#3317)", () => {
  it("keeps an IPv4 or IPv6 address whole and keys a name by its first label", () => {
    expect(shortHostKey(A)).toBe(A);
    expect(shortHostKey(" ::ffff:10.1.2.3 ")).toBe("::ffff:10.1.2.3");
    expect(shortHostKey("2001:db8::1")).toBe("2001:db8::1");
    expect(shortHostKey("WS-01.corp.example")).toBe("ws-01");
    expect(shortHostKey("")).toBe("");
  });

  it("is the rule correlateHost buckets on", () => {
    for (const v of [A, "WS-01.corp.example", "::ffff:10.1.2.3", "  DC01  "]) {
      expect(shortHost(v)).toBe(shortHostKey(v));
    }
  });
});

describe("keys that cut an IP-named host at its first dot (#3317)", () => {
  it("chain signature: one command line on two IP-named hosts gives two signatures", () => {
    const cmd = { pid: 4242, processName: "powershell.exe", commandLine: "powershell -enc SQBFAFgA" };
    expect(computeChainSignature(ev("a", A, cmd))).not.toBe(computeChainSignature(ev("b", B, cmd)));
    expect(computeChainSignature(ev("c", "WS-01", cmd))).toBe(
      computeChainSignature(ev("d", "ws-01.corp.example", cmd)),
    );
  });

  it("asset key: two IP-named hosts are two assets in a wave", () => {
    expect(assetKey(ev("a", A))).not.toBe(assetKey(ev("b", B)));
    expect(assetKey(ev("c", "ws-01.corp.example"))).toBe("WS-01");
  });

  it("host identity and hunt host keys keep an address whole", () => {
    for (const short of [identityShortName, huntShortName]) {
      expect(short(A)).toBe(A);
      expect(short(A)).not.toBe(short(B));
      expect(short("::ffff:10.1.2.3")).not.toBe(short("::ffff:10.9.9.9"));
      expect(short("ws-01.corp.example")).toBe("WS-01");
    }
  });

  it("rename ledger: two IP-named former hosts stay two records", () => {
    const rec = (formerName: string): HostRenameRecord => ({
      formerName,
      currentName: "WS-NEW",
      until: "2026-01-01T00:00:00Z",
      basis: "collector",
    });
    expect(mergeHostRenameRecords([rec(A)], [rec(B)])).toHaveLength(2);
    expect(mergeHostRenameRecords([rec("WS-OLD")], [rec("ws-old.corp.example")])).toHaveLength(1);
  });

  it("host history: an IP-named former host sets aside only its own rows", () => {
    const markers = hostBuildMarkers([
      { formerName: A, currentName: "WS-NEW", until: "2026-01-03T00:00:00Z", basis: "collector" },
    ]);
    expect(markers[0].names).toEqual([A, "WS-NEW"].sort());
    const { history } = splitHostHistory([ev("a", A), ev("b", B)], markers);
    expect(history.flatMap((h) => h.events.map((e) => e.id))).toEqual(["a"]);
  });

  it("4648 destination: a bare name is not the recording host just because an IP starts with it", () => {
    const read = (k: string) => (k === "TargetServerName" ? "203" : "");
    expect(windowsDestinationHost(windowsAddressKeys(4648), read, A)).toBe("203");
    const self = (k: string) => (k === "TargetServerName" ? "host-src.corp.example" : "");
    expect(windowsDestinationHost(windowsAddressKeys(4648), self, "HOST-SRC")).toBeUndefined();
  });
});

describe("store lookups keyed by the same rule (#3317)", () => {
  const ENGINE = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe";
  const RTP = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring";
  const boot = (id: string, asset: string): ForensicEvent =>
    ev(id, asset, {
      timestamp: "2026-01-02T09:59:00.000Z",
      description: `Windows System Event log service started (EID 6005) @ ${asset}`,
      canonical: { event: { category: "other", type: "boot" } } as ForensicEvent["canonical"],
    });

  function store(rows: ForensicEvent[], hostRenames: HostRenameRecord[] = []) {
    const read: string[] = [];
    const hosts = [...new Set(rows.map((r) => r.asset ?? ""))];
    return {
      read,
      s: {
        loadOverview: async () => ({ hostRenames }),
        loadOverviewWithoutIocs: async () => ({ hostRenames }),
        forensicHosts: async () => hosts,
        forensicTimelineBatches: async function* (_c: string, o: { host?: string }) {
          read.push(o.host ?? "");
          yield rows.filter((r) => r.asset === o.host);
        },
      } as unknown as Parameters<typeof heldEngineContext>[0],
    };
  }

  it("the Defender start-up context reads only the engine write's own IP-named host", async () => {
    const write = ev("w", A, {
      description: `Sysmon Registry value set (EID 13) - Image=${ENGINE} - TargetObject=${RTP}`,
      path: ENGINE,
      canonical: {
        event: { category: "registry", type: "event" },
        registry: { key: RTP },
      } as ForensicEvent["canonical"],
    });
    const { s, read } = store([boot("bA", A), boot("bB", B)]);
    const out = await heldEngineContext(s, "c1", [write], [write]);
    expect(read).toEqual([A]);
    expect(out.map((e) => e.id).sort()).toEqual(["bA", "w"]);
  });

  it("build-time windows read only the rename chain's IP-named host", async () => {
    const renames: HostRenameRecord[] = [
      { formerName: A, currentName: "WS-NEW", until: "2026-01-03T00:00:00Z", basis: "collector" },
    ];
    const { s, read } = store([ev("a", A), ev("b", B)], renames);
    await heldBuildWindows(s, "c1", []);
    expect(read.sort()).toEqual([A]);
  });
});

describe("Kerberos realm match never treats an address as a NetBIOS realm (#3317)", () => {
  it("matches NetBIOS to DNS by first label, but never an address", () => {
    expect(realmCompatible("CORP", "corp.example")).toBe(true);
    expect(realmCompatible("corp.example", "corp.example")).toBe(true);
    expect(realmCompatible("corp.example", "corp.other")).toBe(false);
    expect(realmCompatible("203", A)).toBe(false);
    expect(realmCompatible(A, A)).toBe(true);
  });
});

describe("a chain signature stored by the old rule heals (#3317)", () => {
  const cmd = { pid: 4242, processName: "powershell.exe", commandLine: "powershell -enc SQBFAFgA" };
  it("replaces a first-dot signature on an IP-named host, keeps every other stored one", () => {
    const old = ev("a", A, cmd);
    const stale = { ...old, chainSignature: legacyChainSignature(old) };
    expect(withSignature(stale).chainSignature).toBe(computeChainSignature(old));
    const named = ev("b", "WS-01.corp.example", { ...cmd, chainSignature: "importer-set-value" });
    expect(withSignature(named).chainSignature).toBe("importer-set-value");
    const custom = { ...old, chainSignature: "importer-set-value" };
    expect(withSignature(custom).chainSignature).toBe("importer-set-value");
  });
});

describe("the last private first-dot host keys (#3332)", () => {
  const prevalence = (assets: string[]) => {
    const agg = new HuntAggregation([{ kind: "prevalence", field: "description", limit: 10 }], 100);
    assets.forEach((asset, i) => agg.add(ev(`p${i}`, asset)));
    return agg.finish().rows;
  };

  it("hunt prevalence counts two IP-named hosts as two hosts", () => {
    expect(prevalence([A, B])).toEqual([{ description: "Process Create", hosts: 2, of_hosts: 2, events: 2 }]);
  });

  it("hunt prevalence still meets a short name and its FQDN as one host", () => {
    expect(prevalence(["ws-01.corp.example", "WS-01"])[0]).toMatchObject({ hosts: 1, of_hosts: 1 });
  });

  const reportOn = (host: string) => ({
    builtAt: "2026-01-02T10:00:00.000Z",
    ruleSetVersion: "v",
    endpoints: [{ host, tools: [], mcpServers: [], credentialStores: 0, hits: 0, coverage: [] }],
    hits: [],
    notRun: [],
    unreadableRows: 0,
    provisionalGrades: true as const,
  });

  it("AI agent run: an IP-named endpoint that returned nothing is not hidden by a sibling address", () => {
    const out = withSilentEndpoints(reportOn(B), [
      { clientId: "C.ip8", hostname: A },
      { clientId: "C.ip77", hostname: B },
    ]);
    expect(out.endpoints.map((e) => e.host)).toEqual([B, A]);
  });

  it("AI agent run: a name still matches its FQDN in a report with no client id", () => {
    const out = withSilentEndpoints(reportOn("ws-01.corp.example"), [
      { clientId: "C.w1", hostname: "WS-01" },
    ]);
    expect(out.endpoints.map((e) => e.host)).toEqual(["ws-01.corp.example"]);
  });
});
