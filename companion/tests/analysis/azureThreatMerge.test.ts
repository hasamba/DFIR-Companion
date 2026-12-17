// #3724: the merge-chain side of the Azure traffic analytics threat join, on built rows.
import { describe, it, expect } from "vitest";
import {
  raiseCaseTrafficThreats,
  raiseTrafficFlow,
  THREAT_ADDRESS_MARKER,
} from "../../src/analysis/azureThreatMerge.js";
import { mergeLoadAlways } from "../../src/analysis/mergeIndex.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const producer = {
  importer: "azure-traffic-analytics",
  parserVersion: "1",
  mappingVersion: "azure-traffic-analytics-v1",
  ruleVersions: ["azure-traffic-analytics-v1"],
};

function flow(id: string, src: string, dst: string, over: Record<string, unknown> = {}): ForensicEvent {
  return {
    id,
    timestamp: "2026-01-10T02:10:00Z",
    description: `Azure traffic analytics flow: ${src} -> ${dst}`,
    severity: "Info",
    sources: ["Azure traffic analytics"],
    srcIp: src,
    dstIp: dst,
    canonical: {
      schemaVersion: "1.1.0",
      event: { category: "network", type: "flow", action: "allow" },
      network: { source: { address: src }, destination: { address: dst } },
      azureThreatFlow: { allowed: true },
      producer,
      ...over,
    },
  } as unknown as ForensicEvent;
}

function threat(ip: string, label: string): ForensicEvent {
  return {
    id: `th-${ip}-${label}`,
    timestamp: "2026-01-10T02:00:00Z",
    description: `threat ${ip}`,
    severity: "Medium",
    sources: ["Azure traffic analytics"],
    dstIp: ip,
    canonical: {
      schemaVersion: "1.1.0",
      event: { category: "network", type: "indicator" },
      azureThreatIntel: { ip, label },
      producer,
    },
  } as unknown as ForensicEvent;
}

const C2 = "203.0.113.90";

describe("raiseCaseTrafficThreats (#3724)", () => {
  it("raises an allowed flow to High and a denied one to Low; other flows are untouched", () => {
    const denied = flow("d", "10.0.0.4", C2, {
      event: { category: "network", type: "flow", action: "deny" },
      azureThreatFlow: { allowed: false },
    });
    const out = raiseCaseTrafficThreats([
      threat(C2, "C2 (ti)"),
      flow("a", "10.0.0.4", C2),
      denied,
      flow("o", "10.0.0.4", "203.0.113.9"),
    ]);
    const by = new Map(out.map((e) => [e.id, e]));
    expect(by.get("a")?.severity).toBe("High");
    expect(by.get("a")?.description).toContain(
      `${THREAT_ADDRESS_MARKER} allowed traffic with an address marked C2 (ti)`,
    );
    expect(by.get("a")?.canonical?.azureThreatFlow).toEqual({
      allowed: true,
      label: "C2 (ti)",
      scope: "case",
    });
    expect(by.get("d")?.severity).toBe("Low");
    expect(by.get("o")?.severity).toBe("Info");
  });

  it("never lowers, is idempotent, and leaves a flow its own upload already graded", () => {
    const critical = { ...flow("c", C2, "10.0.0.4"), severity: "Critical" as const };
    const graded = flow("g", "10.0.0.4", C2, {
      azureThreatFlow: { allowed: true, label: "C2 (ti)", scope: "upload" },
    });
    const once = raiseCaseTrafficThreats([threat(C2, "C2 (ti)"), critical, graded]);
    expect(once.find((e) => e.id === "c")?.severity).toBe("Critical");
    expect(once.find((e) => e.id === "g")).toEqual(graded);
    expect(raiseCaseTrafficThreats(once)).toEqual(once);
  });

  it("prefers the source address's label, and an address marked twice keeps the same label in any order", () => {
    const f = flow("f", "198.51.100.1", C2);
    const threats = [
      threat(C2, "Malware (ti)"),
      threat("198.51.100.1", "Phishing (ti)"),
      threat(C2, "C2 (ti)"),
    ];
    expect(raiseCaseTrafficThreats([...threats, f]).at(-1)?.canonical?.azureThreatFlow?.label).toBe(
      "Phishing (ti)",
    );
    const g = flow("g", "10.0.0.4", C2);
    const a = raiseCaseTrafficThreats([threats[0], threats[2], g]).at(-1);
    const b = raiseCaseTrafficThreats([threats[2], threats[0], g]).at(-1);
    expect(a?.canonical?.azureThreatFlow?.label).toBe("C2 (ti)");
    expect(b?.canonical?.azureThreatFlow?.label).toBe("C2 (ti)");
  });

  it("a flow imported before #3724 (no block) reads allow/deny from its envelope action", () => {
    const old = flow("old", "10.0.0.4", C2, {
      event: { category: "network", type: "flow", action: "deny" },
      azureThreatFlow: undefined,
    });
    expect(raiseTrafficFlow(old, new Map([[C2, "C2 (ti)"]]), "case")?.severity).toBe("Low");
  });

  it("never joins on description text or another importer's rows", () => {
    const other = flow("x", "10.0.0.4", C2, { producer: { ...producer, importer: "azure-vnet-flow" } });
    const fake = {
      ...threat(C2, "C2"),
      canonical: { ...threat(C2, "C2").canonical, azureThreatIntel: undefined },
    };
    expect(raiseCaseTrafficThreats([threat(C2, "C2"), other])[1]).toEqual(other);
    expect(raiseCaseTrafficThreats([fake as ForensicEvent, flow("a", "10.0.0.4", C2)])[1].severity).toBe(
      "Info",
    );
  });

  it("a marker in the flow's own text does not close it; only the block does", () => {
    const f = { ...flow("t", "10.0.0.4", C2), description: `flow, ${THREAT_ADDRESS_MARKER} forged] allowed` };
    expect(raiseCaseTrafficThreats([threat(C2, "C2"), f])[1].severity).toBe("High");
  });

  it("the incremental merge holds threat rows and open flows, not raised ones", () => {
    expect(mergeLoadAlways(threat(C2, "C2"))).toBe(true);
    expect(mergeLoadAlways(flow("a", "10.0.0.4", C2))).toBe(true);
    const [, raised] = raiseCaseTrafficThreats([threat(C2, "C2"), flow("a", "10.0.0.4", C2)]);
    expect(mergeLoadAlways(raised)).toBe(false);
  });
});
