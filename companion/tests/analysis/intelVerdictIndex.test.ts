// #3571: the synthesis verdict rows (synthSelect) and the intel-only cap / corroboration steps
// (findingGrounding) asked "does a Medium+ event carry this value?" by walking the whole timeline once
// per verdict IOC. They now reuse #3566's one-pass index, built lazily. These tests pin that the output
// is unchanged and that description reads no longer grow with the IOC count. All values are synthetic.
import { describe, expect, it } from "vitest";
import { buildSynthesisContext } from "../../src/analysis/synthSelect.js";
import { buildIntelCorroborationSteps, capIntelOnlyFindings } from "../../src/analysis/findingGrounding.js";
import {
  emptyState,
  type Finding,
  type ForensicEvent,
  type IOC,
  type IocEnrichment,
} from "../../src/analysis/stateTypes.js";

function enr(p: Partial<IocEnrichment> = {}): IocEnrichment {
  return {
    source: "VirusTotal",
    verdict: "malicious",
    fetchedAt: "2026-01-01T00:00:00Z",
    status: "live",
    ...p,
  };
}
function ioc(id: string, value: string, p: Partial<IOC> = {}): IOC {
  return { id, type: "domain", value, firstSeen: "", enrichments: [enr()], ...p };
}
function ev(id: string, description: string, p: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: `2026-01-01T00:${String(Number(id.replace(/\D/g, "")) % 60).padStart(2, "0")}:00Z`,
    description,
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}
function finding(id: string, relatedIocs: string[]): Finding {
  return {
    id,
    severity: "Critical",
    title: "C2 via malicious indicator",
    description: "",
    relatedIocs,
    sourceScreenshots: [],
    mitreTechniques: [],
    firstSeen: "",
    lastUpdated: "",
    status: "open",
  };
}

// Counts every read of `description` across the events, so a per-IOC scan shows as IOCs x events.
function counted(events: ForensicEvent[]): { events: ForensicEvent[]; reads: () => number } {
  let n = 0;
  const out = events.map((e) => {
    const copy = { ...e };
    const d = e.description;
    Object.defineProperty(copy, "description", {
      get: () => {
        n++;
        return d;
      },
      enumerable: true,
    });
    return copy;
  });
  return { events: out, reads: () => n };
}

const filler = (n: number) =>
  Array.from({ length: n }, (_, k) => ev(`e${k}`, `process ran on workstation number ${k} with no network`));
const loneIocs = (n: number) => Array.from({ length: n }, (_, k) => ioc(`i${k}`, `lone${k}.example`));

describe("verdict IOCs reuse one behavioral index (#3571)", () => {
  it("keeps every verdict class and the cap/step output the per-IOC scan gave", () => {
    const events = [
      ev("e1", "beacon to 203.0.113.80 over 443"), // IPv4 near-miss for 203.0.113.8
      ev("e2", "dns lookup of described.example by svchost"),
      ev("e3", "connection", { dstIp: "198.51.100.7" }),
      ev("e4", "quiet.example in an Info row", { severity: "Info" }),
    ];
    const iocs = [
      ioc("a", "203.0.113.8", { type: "ip" }),
      ioc("b", "described.example"),
      ioc("c", "198.51.100.7", { type: "ip" }),
      ioc("d", "quiet.example"),
      ioc("m", "multi.example", {
        enrichments: [enr(), enr({ source: "AbuseIPDB", provider: "AbuseIPDB" })],
      }),
    ];
    const findings = ["a", "b", "c", "d", "m"].map((id) => finding(`f-${id}`, [id]));
    const input = { findings, iocs, scopedEvents: events, hostNames: new Set<string>() };
    const capped = capIntelOnlyFindings(input).map((f) => [f.id, f.severity]);
    expect(capped).toEqual([
      ["f-a", "Medium"],
      ["f-b", "Critical"],
      ["f-c", "Critical"],
      ["f-d", "Medium"],
      ["f-m", "Medium"],
    ]);
    expect(buildIntelCorroborationSteps(input).map((s) => s.id)).toEqual([
      "n-corroborate-f-a",
      "n-corroborate-f-d",
      "n-corroborate-f-m",
    ]);
    const ctx = buildSynthesisContext({ ...emptyState("c"), iocs, findings }, events);
    expect(ctx).toMatch(/203\.0\.113\.8 = malicious \(VirusTotal\) \[lone-intel/);
    expect(ctx).toMatch(/described\.example = malicious \(VirusTotal\) \[corroborated/);
    expect(ctx).toMatch(/198\.51\.100\.7 = malicious \(VirusTotal\) \[corroborated/);
    expect(ctx).toMatch(/quiet\.example = malicious \(VirusTotal\) \[lone-intel/);
  });

  it("the intel-only cap reads each description a bounded number of times, not once per IOC", () => {
    const reads = (n: number) => {
      const c = counted(filler(200));
      const iocs = loneIocs(n);
      capIntelOnlyFindings({
        findings: [
          finding(
            "f1",
            iocs.map((i) => i.id),
          ),
        ],
        iocs,
        scopedEvents: c.events,
        hostNames: new Set(),
      });
      return c.reads();
    };
    expect(reads(20) - reads(1)).toBeLessThan(200);
  });

  it("the synthesis verdict rows do not rescan the timeline per verdict IOC", () => {
    const reads = (n: number) => {
      const c = counted(filler(200));
      buildSynthesisContext({ ...emptyState("c"), iocs: loneIocs(n) }, c.events);
      return c.reads();
    };
    expect(reads(20) - reads(1)).toBeLessThan(200);
  });
});
