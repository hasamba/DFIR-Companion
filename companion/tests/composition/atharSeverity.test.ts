import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import {
  emptyState,
  type ForensicEvent,
  type IOC,
  type IocEnrichment,
} from "../../src/analysis/stateTypes.js";
import type { AIProvider, AnalyzeResult } from "../../src/providers/provider.js";
import { createAtharSeverityStep } from "../../src/composition/atharSeverity.js";
import type { AppOptions } from "../../src/composition/appOptions.js";
import type { ServiceFingerprint } from "../../src/analysis/serviceFingerprintTypes.js";

// #3169: a new suspicious Athar verdict raises the forensic events linked to the IP and promotes its
// linked raw rows — with real stores, the way an enrichment run calls it.

const IP = "203.0.113.8";
const c2: ServiceFingerprint = {
  ruleId: "r-sliver",
  ruleTitle: "C2 - Sliver multiplayer certificate",
  author: "Rule Author",
  rulePath: "c2/sliver_cert_nov26.yml",
  family: "sliver",
  category: "c2",
  confidence: "high",
  port: 31337,
};
const athar = (verdict: IocEnrichment["verdict"] = "suspicious", fps = [c2]): IocEnrichment => ({
  source: "Athar (via Shodan)",
  provider: "Shodan",
  verdict,
  fetchedAt: "2026-12-01T00:00:00Z",
  status: "live",
  fingerprints: fps,
});

const ev = (
  id: string,
  severity: ForensicEvent["severity"],
  over: Partial<ForensicEvent> = {},
): ForensicEvent => ({
  id,
  timestamp: "2026-11-02T00:00:00Z",
  description: `event ${id}`,
  severity,
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  sources: ["Zeek"],
  ...over,
});

class NoAi implements AIProvider {
  name = "none";
  model = "none";
  analyze = vi.fn(async (): Promise<AnalyzeResult> => ({ rawText: "{}" }));
}

async function harness(opts: { forensic: ForensicEvent[]; raw?: ForensicEvent[]; ioc: Partial<IOC> }) {
  const root = await mkdtemp(join(tmpdir(), "dfir-athar-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  if (opts.raw?.length) await superTimelineStore.append("c1", opts.raw);
  const ioc: IOC = { id: "ioc-1", type: "ip", value: IP, firstSeen: "2026-11-01T00:00:00Z", ...opts.ioc };
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: opts.forensic, iocs: [ioc] });
  const provider = new NoAi();
  const pipeline = new AnalysisPipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    superTimelineStore,
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  const marks: string[] = [];
  const synth = vi.spyOn(pipeline, "synthesize");
  const options = { stateStore, superTimelineStore, pipeline } as unknown as AppOptions;
  const step = createAtharSeverityStep({
    options,
    runStateExclusive: (_c, fn) => fn(),
    markOutOfDate: async (_c, reason) => {
      marks.push(reason);
    },
    now: () => "2026-12-03T00:00:00.000Z",
  });
  return { step, stateStore, marks, synth, provider };
}

describe("Athar severity step (#3169)", () => {
  it("raises the linked Low/Medium forensic events to High with the reason (AC1)", async () => {
    const h = await harness({
      forensic: [ev("e1", "Low"), ev("e2", "Medium"), ev("e3", "Low", { dstIp: IP }), ev("e4", "Low")],
      ioc: { extractedFrom: ["e1", "e2"], enrichments: [athar()] },
    });
    const [o] = await h.step("c1");
    expect(o).toMatchObject({ raised: 3, promoted: 0 });
    const s = await h.stateStore.load("c1");
    const by = Object.fromEntries(s.forensicTimeline.map((e) => [e.id, e]));
    for (const id of ["e1", "e2", "e3"]) {
      expect(by[id].severity).toBe("High");
      expect(by[id].provenance).toEqual([
        "[Athar: sliver (C2 - Sliver multiplayer certificate, by Rule Author)]",
      ]);
    }
    expect(by.e4.severity).toBe("Low");
  });

  it("promotes the 50 newest of 80 linked Info rows at Medium and records 50 of 80 (AC2, AC8)", async () => {
    const raw = Array.from({ length: 80 }, (_, i) =>
      ev(`s${String(i).padStart(2, "0")}`, "Info", {
        timestamp: `2026-11-01T00:${String(i).padStart(2, "0")}:00Z`,
      }),
    );
    const h = await harness({
      forensic: [],
      raw,
      ioc: { extractedFrom: raw.map((r) => r.id), enrichments: [athar()] },
    });
    const [o] = await h.step("c1");
    expect(o).toMatchObject({ promoted: 50, total: 80 });
    const s = await h.stateStore.load("c1");
    // The forensic timeline — what synthesis reads — now holds the 50 newest, at Medium.
    const promoted = s.forensicTimeline.filter((e) => e.id.startsWith("s"));
    expect(promoted).toHaveLength(50);
    expect(promoted.every((e) => e.severity === "Medium")).toBe(true);
    expect(promoted.map((e) => e.id)).toContain("s79");
    expect(promoted.map((e) => e.id)).not.toContain("s29");
    expect(s.iocs[0].atharEvents).toMatchObject({ promoted: 50, total: 80 });
  });

  it("finds raw rows linked by srcIp/dstIp, not by description text", async () => {
    const raw = [ev("r1", "Info", { srcIp: IP }), ev("r2", "Info", { description: `saw ${IP} in a note` })];
    const h = await harness({ forensic: [], raw, ioc: { enrichments: [athar()] } });
    await h.step("c1");
    const ids = (await h.stateStore.load("c1")).forensicTimeline.map((e) => e.id);
    expect(ids).toEqual(["r1"]);
  });

  it("leaves a Critical event Critical (AC3)", async () => {
    const h = await harness({
      forensic: [ev("e1", "Critical")],
      ioc: { extractedFrom: ["e1"], enrichments: [athar()] },
    });
    await h.step("c1");
    expect((await h.stateStore.load("c1")).forensicTimeline[0].severity).toBe("Critical");
  });

  it("changes nothing on a context-only Athar match (AC4)", async () => {
    const h = await harness({
      forensic: [ev("e1", "Low")],
      ioc: {
        extractedFrom: ["e1"],
        enrichments: [athar("unknown", [{ ...c2, category: "offensive-tool" }])],
      },
    });
    expect(await h.step("c1")).toEqual([]);
    expect((await h.stateStore.load("c1")).forensicTimeline[0].severity).toBe("Low");
  });

  it("changes nothing for the case's own infrastructure (AC5)", async () => {
    const h = await harness({
      forensic: [ev("e1", "Low")],
      ioc: { value: "10.0.0.5", extractedFrom: ["e1"], enrichments: [athar()] },
    });
    expect(await h.step("c1")).toEqual([]);
  });

  // #3316: a host recorded by an IPv6 address is the case's own, in any spelling — and only that address.
  it("treats an IPv6-named host as own infrastructure, in either spelling, but not its neighbour", async () => {
    const hostEv = ev("e0", "Low", { asset: "2001:0db8:0000:0000:0000:0000:0000:0001" });
    for (const value of ["2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"]) {
      const h = await harness({
        forensic: [hostEv, ev("e1", "Low")],
        ioc: { value, extractedFrom: ["e1"], enrichments: [athar()] },
      });
      expect(await h.step("c1")).toEqual([]);
    }
    const h = await harness({
      forensic: [hostEv, ev("e1", "Low")],
      ioc: { value: "2001:db8::99", extractedFrom: ["e1"], enrichments: [athar()] },
    });
    expect(await h.step("c1")).toEqual([expect.objectContaining({ raised: 1 })]);
  });

  it("raises and promotes nothing the second time (AC6)", async () => {
    const raw = [ev("s1", "Info")];
    const h = await harness({
      forensic: [ev("e1", "Low")],
      raw,
      ioc: { extractedFrom: ["e1", "s1"], enrichments: [athar()] },
    });
    await h.step("c1");
    const before = await h.stateStore.load("c1");
    const marked = h.marks.length;
    expect(marked).toBeGreaterThan(0);
    expect(await h.step("c1")).toEqual([]);
    const after = await h.stateStore.load("c1");
    expect(after.forensicTimeline).toEqual(before.forensicTimeline);
    expect(h.marks).toHaveLength(marked);
  });

  it("marks the conclusions out of date and starts no synthesis (AC7)", async () => {
    const h = await harness({
      forensic: [ev("e1", "Low")],
      ioc: { extractedFrom: ["e1"], enrichments: [athar()] },
    });
    await h.step("c1");
    expect(new Set(h.marks)).toEqual(new Set(["an Athar match raised or promoted events"]));
    expect(h.synth).not.toHaveBeenCalled();
    expect(h.provider.analyze).not.toHaveBeenCalled();
  });

  it("keeps the 50-per-IP allowance across a changed verdict", async () => {
    const raw = Array.from({ length: 80 }, (_, i) => ev(`s${String(i).padStart(2, "0")}`, "Info"));
    const h = await harness({
      forensic: [],
      raw,
      ioc: { extractedFrom: raw.map((r) => r.id), enrichments: [athar()] },
    });
    await h.step("c1");
    const s = await h.stateStore.load("c1");
    await h.stateStore.save({
      ...s,
      iocs: s.iocs.map((i) => ({
        ...i,
        enrichments: [athar("suspicious", [c2, { ...c2, ruleId: "r-2", port: 443 }])],
      })),
    });
    const [o] = await h.step("c1");
    expect(o.promoted).toBe(50);
    const after = await h.stateStore.load("c1");
    expect(after.forensicTimeline).toHaveLength(50);
    // The rows the first trigger promoted at Medium are not raised by the second.
    expect(after.forensicTimeline.every((e) => e.severity === "Medium")).toBe(true);
  });

  it("never spends the per-IP allowance twice when a run's record was lost", async () => {
    const raw = Array.from({ length: 80 }, (_, i) => ev(`s${String(i).padStart(2, "0")}`, "Info"));
    const h = await harness({
      forensic: [],
      raw,
      ioc: { extractedFrom: raw.map((r) => r.id), enrichments: [athar()] },
    });
    await h.step("c1");
    // The record write failed: the IOC holds no record, so the next enrichment retries.
    const s = await h.stateStore.load("c1");
    await h.stateStore.save({ ...s, iocs: s.iocs.map(({ atharEvents: _gone, ...i }) => i) });
    const [o] = await h.step("c1");
    expect(o).toMatchObject({ promoted: 50, total: 80 });
    expect((await h.stateStore.load("c1")).forensicTimeline).toHaveLength(50);
  });

  it("leaves rows the import seam is still grading, and finishes on a later run", async () => {
    const pending = ev("e1", "Info", { gradePending: true });
    const h = await harness({ forensic: [pending], ioc: { extractedFrom: ["e1"], enrichments: [athar()] } });
    const [o] = await h.step("c1");
    expect(o.raised).toBe(0);
    const s = await h.stateStore.load("c1");
    expect(s.forensicTimeline[0].severity).toBe("Info");
    expect(s.iocs[0].atharEvents).toBeUndefined();
  });

  it("reads the newest window when the IP matches more raw rows than the scan cap", async () => {
    const many = Array.from({ length: 5_050 }, (_, i) =>
      ev(`d${String(i).padStart(5, "0")}`, "Info", {
        dstIp: IP,
        timestamp: new Date(Date.UTC(2026, 9, 1) + i * 60_000).toISOString(),
      }),
    );
    const h = await harness({ forensic: [], raw: many, ioc: { enrichments: [athar()] } });
    const [o] = await h.step("c1");
    expect(o).toMatchObject({ promoted: 50, totalIsLowerBound: true });
    const ids = (await h.stateStore.load("c1")).forensicTimeline.map((e) => e.id);
    expect(ids).toContain("d05049");
    expect(ids).not.toContain("d00000");
  }, 60_000);

  it("acts only on the IOCs an analyst selected", async () => {
    const h = await harness({
      forensic: [ev("e1", "Low")],
      ioc: { extractedFrom: ["e1"], enrichments: [athar()] },
    });
    expect(await h.step("c1", ["some-other-ioc"])).toEqual([]);
    expect((await h.stateStore.load("c1")).forensicTimeline[0].severity).toBe("Low");
    expect(await h.step("c1", ["ioc-1"])).toHaveLength(1);
  });
});
