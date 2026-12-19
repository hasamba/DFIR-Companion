import { describe, it, expect, beforeEach, vi } from "vitest";
import { access, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent, type IOC } from "../../src/analysis/stateTypes.js";
import { buildAssetGraph } from "../../src/analysis/assetGraph.js";
import { applyFalsePositive, type FalsePositiveMarker } from "../../src/analysis/falsePositive.js";
import { renderMarkdownReport } from "../../src/reports/markdown.js";
import { ReadOnlyScopeWriteError, runReadOnly } from "../../src/storage/readOnlyScope.js";
import {
  CANONICAL_EVENT_SCHEMA_VERSION,
  canonicalConformanceIssues,
  upgradeForensicEvent,
} from "../../src/analysis/canonicalEvent.js";
import {
  expandFieldProvenance,
  withExpandedFieldProvenance,
} from "../../src/analysis/canonicalProvenanceCompact.js";

let caseStore: CaseStore;
let stateStore: StateStore;

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-state-"));
  caseStore = new CaseStore(root);
  await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(caseStore);
});

describe("StateStore", () => {
  it("a load whose caller already gave up never reads (#2121)", async () => {
    const reads = vi.spyOn(stateStore as unknown as { loadState: () => Promise<unknown> }, "loadState");
    await expect(stateStore.load("c1", { signal: AbortSignal.abort() })).rejects.toMatchObject({
      name: "AbortError",
    });
    expect(reads).not.toHaveBeenCalled();
  });

  // #3867: a fresh case (no database, no legacy JSON) loads empty inside a preview's read-only
  // scope instead of posting a migration write the scope refuses.
  it("a read-only load of a fresh case returns empty state and creates no database (#3867)", async () => {
    expect(await runReadOnly(() => stateStore.load("c1"))).toEqual(emptyState("c1"));
    await expect(access(stateStore.databasePath("c1"))).rejects.toThrow();
  });

  it("a read-only load with a pending legacy upgrade is still refused (#3867)", async () => {
    await writeFile(join(caseStore.stateDir("c1"), "investigation.json"), JSON.stringify(emptyState("c1")));
    await expect(runReadOnly(() => stateStore.load("c1"))).rejects.toBeInstanceOf(ReadOnlyScopeWriteError);
    await expect(access(stateStore.databasePath("c1"))).rejects.toThrow();
  });

  it("a stored IOC with a non-string value loads as a string and readers do not throw (#2178)", async () => {
    const state = emptyState("c1");
    state.iocs = [
      { id: "ioc-1", type: "ip", value: "10.0.0.5", firstSeen: "2026-01-01T00:00:00Z" },
      { id: "ioc-2", type: "other", value: 12345 as unknown as string, firstSeen: "2026-01-01T00:00:00Z" },
    ] as IOC[];
    await stateStore.save(state);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const loaded = await stateStore.load("c1");
      expect(loaded.iocs.map((i) => i.id)).toEqual(["ioc-1", "ioc-2"]);
      expect(loaded.iocs.every((i) => typeof i.value === "string")).toBe(true);
      expect(loaded.iocs[1].value).toBe("12345");
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0][0])).toContain("c1");
      expect(String(warn.mock.calls[0][0])).not.toContain("12345");
      const marker = { kind: "ioc", ref: "10.0.0.5" } as FalsePositiveMarker;
      expect(() => buildAssetGraph(loaded)).not.toThrow();
      expect(() => applyFalsePositive(loaded, [marker])).not.toThrow();
      expect(() => renderMarkdownReport(loaded)).not.toThrow();
    } finally {
      warn.mockRestore();
    }
  });

  it("returns empty state when none saved", async () => {
    const state = await stateStore.load("c1");
    expect(state.findings).toEqual([]);
    expect(state.caseId).toBe("c1");
  });

  it("round-trips a saved state", async () => {
    const state = emptyState("c1");
    state.lastSummary = "initial recon of host WIN-01";
    await stateStore.save(state);

    const loaded = await stateStore.load("c1");
    expect(loaded.lastSummary).toBe("initial recon of host WIN-01");
  });

  it("migrates every complete entity payload from JSON with deep equality", async () => {
    const state = emptyState("c1");
    state.updatedAt = "2026-07-30T12:00:00.000Z";
    state.lastSummary = "complete";
    state.findings = [
      {
        id: "f1",
        severity: "High",
        confidence: 87,
        confidenceReason: "two tools",
        title: "PowerShell",
        description: "Encoded command",
        relatedIocs: ["i1"],
        sourceScreenshots: ["one.png"],
        mitreTechniques: ["T1059.001"],
        relatedEventIds: ["e1"],
        firstSeen: "2026-07-30T10:00:00Z",
        lastUpdated: "2026-07-30T11:00:00Z",
        status: "dismissed",
        corroboration: {
          distinctTools: 2,
          distinctHosts: 1,
          intelSources: 1,
          graphLinked: true,
          verdictFirst: true,
        },
      },
    ];
    state.iocs = [
      {
        id: "i1",
        type: "domain",
        value: "example.invalid",
        firstSeen: "2026-07-30T10:00:00Z",
        aliasValues: ["www.example.invalid"],
        extractedFrom: ["e1"],
        note: "sinkholed",
        enrichments: [
          { source: "test", verdict: "suspicious", fetchedAt: "2026-07-30T11:00:00Z", tags: ["c2"] },
        ],
      },
    ];
    state.forensicTimeline = [
      upgradeForensicEvent({
        id: "e1",
        timestamp: "2026-07-30T10:00:00Z",
        endTimestamp: "2026-07-30T10:01:00Z",
        description: "PowerShell connected",
        message: "full event message",
        severity: "High",
        mitreTechniques: ["T1059.001"],
        relatedFindingIds: ["f1"],
        sourceScreenshots: ["one.png"],
        asset: "HOST-1",
        sources: ["EDR"],
        artifactName: "Windows.Events",
        processName: "powershell.exe",
        parentName: "winword.exe",
        pid: 42,
        commandLine: "powershell -enc AAAA",
        dstIp: "192.0.2.1",
        port: 443,
        provenance: ["second-look"],
      }),
    ];
    state.openThreads = [{ id: "t1", description: "scope", status: "closed", openedAt: "a", closedAt: "b" }];
    state.timeline = [
      {
        timestamp: "2026-07-30T10:00:00Z",
        windowSequence: 1,
        description: "reviewed",
        sourceScreenshots: ["one.png"],
      },
    ];
    state.mitreTechniques = [{ id: "T1059.001", name: "PowerShell", findingIds: ["f1"] }];
    state.keyQuestions = [
      { id: "q1", question: "How?", status: "partial", answer: "PowerShell", pointer: "e1", pinned: true },
    ];
    state.nextSteps = [
      {
        id: "n1",
        priority: "high",
        action: "Collect",
        rationale: "Confirm",
        pointer: "HOST-1",
        collect: { host: "HOST-1" },
      },
    ];
    state.uncertainties = [{ topic: "entry", status: "inferred", basis: "e1", gap: "email" }];
    state.iocExcludeRules = [
      { id: "x1", type: "domain", pattern: "*.example.org", addedAt: "2026-07-30T12:00:00Z" } as never,
    ];

    const legacyPath = join(caseStore.stateDir("c1"), "investigation.json");
    const original = JSON.stringify(state);
    await writeFile(legacyPath, original);

    expect(await stateStore.load("c1")).toEqual(state);
    expect(await readFile(legacyPath, "utf8")).toBe(original);
    await access(join(caseStore.stateDir("c1"), "investigation.sqlite"));
  });

  it("persists entity deletion, IOC merging, and finding dismissal across reload", async () => {
    const first = emptyState("c1");
    first.findings = [
      {
        id: "f1",
        severity: "High",
        title: "one",
        description: "one",
        relatedIocs: [],
        sourceScreenshots: [],
        mitreTechniques: [],
        firstSeen: "a",
        lastUpdated: "a",
        status: "open",
      },
      {
        id: "f2",
        severity: "Low",
        title: "two",
        description: "two",
        relatedIocs: [],
        sourceScreenshots: [],
        mitreTechniques: [],
        firstSeen: "b",
        lastUpdated: "b",
        status: "open",
      },
    ];
    first.iocs = [
      { id: "i1", type: "domain", value: "example.invalid", firstSeen: "a" },
      { id: "i2", type: "domain", value: "www.example.invalid", firstSeen: "b" },
    ];
    await stateStore.save(first);

    const next = {
      ...first,
      findings: [{ ...first.findings[0], status: "dismissed" as const }],
      iocs: [{ ...first.iocs[0], aliasValues: [first.iocs[1].value] }],
    };
    await stateStore.save(next);

    expect(await new StateStore(caseStore).load("c1")).toEqual(next);
  });

  it("upgrades legacy timeline rows on load while preserving their display and legacy fields", async () => {
    const state = emptyState("c1");
    state.forensicTimeline = [
      {
        id: "legacy-auth",
        timestamp: "2026-07-30T10:00:00Z",
        description: "Windows Security Successful logon (EID 4624) - CORP\\jdoe - LogonType=3 @ SRV-01",
        severity: "Low",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: ["auth.png"],
        asset: "SRV-01",
      },
    ];
    await stateStore.save(state);

    const [loaded] = (await stateStore.load("c1")).forensicTimeline;
    expect(loaded.description).toBe(state.forensicTimeline[0].description);
    expect(loaded.sourceScreenshots).toEqual(["auth.png"]);
    expect(loaded.asset).toBe("SRV-01");
    expect(loaded.canonical).toMatchObject({
      event: { category: "authentication", type: "logon", outcome: "success" },
      actor: { name: "CORP\\jdoe" },
      target: { name: "SRV-01" },
    });
  });

  // #1874: an envelope stored before 1.1.0 is verbose. It loads and reads as it always did, and the
  // next save writes it back compact without losing a single provenance value.
  it("writes a stored verbose (1.0.0) envelope back compact on save, provenance unchanged", async () => {
    const upgraded = upgradeForensicEvent({
      id: "old-1",
      timestamp: "2026-07-30T10:00:00Z",
      description: "powershell.exe -enc AAAA on HOST-1",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset: "HOST-1",
      processName: "powershell.exe",
      commandLine: "powershell -enc AAAA",
      dstIp: "192.0.2.1",
      port: 443,
    });
    const verbose = { ...withExpandedFieldProvenance(upgraded.canonical!), schemaVersion: "1.0.0" };
    const stored = { ...upgraded, canonical: verbose } as unknown as ForensicEvent;
    const state = emptyState("c1");
    state.forensicTimeline = [stored];
    const before = JSON.parse(JSON.stringify(verbose.fieldProvenance));

    // Loads and reads without a migration step first…
    expect(expandFieldProvenance(upgradeForensicEvent(stored).canonical)).toEqual(before);
    await stateStore.save(state);
    const [loaded] = (await stateStore.load("c1")).forensicTimeline;
    // …and is written back compact, the same provenance value for value.
    expect(loaded.canonical?.schemaVersion).toBe(CANONICAL_EVENT_SCHEMA_VERSION);
    expect(loaded.canonical?.fieldProvenanceDefaults).toBeDefined();
    expect(expandFieldProvenance(loaded.canonical)).toEqual(before);
    expect(JSON.stringify(loaded.canonical).length).toBeLessThan(JSON.stringify(verbose).length);
    expect(canonicalConformanceIssues(loaded.canonical)).toEqual([]);
    // A second save of the loaded state changes nothing.
    await stateStore.save(await stateStore.load("c1"));
    expect((await stateStore.load("c1")).forensicTimeline[0]).toEqual(loaded);
  });

  // #2057: the report-lite load leaves the canonical provenance blocks in SQLite and changes nothing else.
  it("a slimCanonical load returns the same rows in the same order, without provenance blocks", async () => {
    const state = emptyState("c1");
    state.lastSummary = "slim";
    state.forensicTimeline = ["b", "a", "c"].map((id, i) =>
      upgradeForensicEvent({
        id,
        timestamp: `2026-07-30T1${i}:00:00Z`,
        description: `powershell.exe -enc AAAA on HOST-${id}`,
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: `HOST-${id}`,
        processName: "powershell.exe",
      }),
    );
    await stateStore.save(state);
    const full = await stateStore.load("c1");
    const slim = await stateStore.load("c1", { slimCanonical: true });
    expect(slim.forensicTimeline.map((e) => e.id)).toEqual(["b", "a", "c"]);
    expect(full.forensicTimeline[0].canonical?.fieldProvenanceDefaults).toBeDefined();
    const strip = ({
      fieldProvenance,
      fieldProvenanceDefaults,
      evidence,
      ...rest
    }: object & {
      fieldProvenance?: unknown;
      fieldProvenanceDefaults?: unknown;
      evidence?: unknown;
    }) => rest;
    expect(slim.forensicTimeline).toEqual(
      full.forensicTimeline.map((e) => ({ ...e, canonical: strip(e.canonical!) })),
    );
    expect({ ...slim, forensicTimeline: [] }).toEqual({ ...full, forensicTimeline: [] });
  });

  it("queries indexed event fields with a stable cursor", async () => {
    const state = emptyState("c1");
    state.forensicTimeline = [
      {
        id: "e1",
        timestamp: "2026-07-30T10:00:00Z",
        description: "one",
        severity: "High",
        mitreTechniques: ["T1059.001"],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "HOST-1",
        artifactName: "Windows.Events",
        dstIp: "192.0.2.10",
      },
      {
        id: "e2",
        timestamp: "2026-07-30T11:00:00Z",
        description: "two",
        severity: "Low",
        mitreTechniques: ["T1078"],
        relatedFindingIds: [],
        sourceScreenshots: [],
        asset: "HOST-2",
        artifactName: "EDR.Processes",
      },
    ];
    await stateStore.save(state);

    expect(
      (await stateStore.queryForensicTimeline("c1", { host: "HOST-1" })).entities.map((event) => event.id),
    ).toEqual(["e1"]);
    expect(
      (await stateStore.queryForensicTimeline("c1", { source: "EDR.Processes" })).entities.map(
        (event) => event.id,
      ),
    ).toEqual(["e2"]);
    expect(
      (await stateStore.queryForensicTimeline("c1", { severity: "High" })).entities.map((event) => event.id),
    ).toEqual(["e1"]);
    expect(
      (await stateStore.queryForensicTimeline("c1", { technique: "T1059.001" })).entities.map(
        (event) => event.id,
      ),
    ).toEqual(["e1"]);
    expect(
      (await stateStore.queryForensicTimeline("c1", { ioc: "192.0.2.10" })).entities.map((event) => event.id),
    ).toEqual(["e1"]);

    const first = await stateStore.queryForensicTimeline("c1", { limit: 1 });
    const second = await stateStore.queryForensicTimeline("c1", {
      cursor: first.nextCursor ?? undefined,
      limit: 1,
    });
    expect(first.total).toBe(2);
    expect(second.total).toBe(2);
    expect([...first.entities, ...second.entities].map((event) => event.id)).toEqual(["e1", "e2"]);
  });

  it("keeps the main event loop responsive during a large save", async () => {
    const state = emptyState("c1");
    state.forensicTimeline = Array.from({ length: 5_000 }, (_, index) => ({
      id: `e${index}`,
      timestamp: new Date(Date.UTC(2026, 0, 1) + index * 1000).toISOString(),
      description: `event ${index}`,
      severity: "Info" as const,
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    }));
    let heartbeats = 0;
    const timer = setInterval(() => heartbeats++, 1);
    try {
      await stateStore.save(state);
    } finally {
      clearInterval(timer);
    }
    expect(heartbeats).toBeGreaterThan(0);
  });
});

describe("StateStore save format", () => {
  it("writes SQLite as the primary state and does not create a JSON mirror", async () => {
    const state = emptyState("c1");
    state.lastSummary = "x";
    await stateStore.save(state);

    const raw = await readFile(join(caseStore.stateDir("c1"), "investigation.sqlite"));
    expect(raw.subarray(0, 16).toString("utf8")).toBe("SQLite format 3\u0000");
    await expect(access(join(caseStore.stateDir("c1"), "investigation.json"))).rejects.toMatchObject({
      code: "ENOENT",
    });
    expect((await stateStore.integrityCheck("c1")).ok).toBe(true);
  });
});

describe("StateStore load on an oversized state file", () => {
  // Node throws ERR_STRING_TOO_LONG from readFile, and V8 can throw a bare RangeError
  // ("Invalid string length") from the string machinery — both mean the same thing here.
  const oversize = ["Cannot create a string longer than 0x1fffffe8 characters", "Invalid string length"];

  for (const message of oversize) {
    it(`reports an actionable error for: ${message}`, async () => {
      const store = new StateStore(caseStore, undefined, {
        readFile: async () => {
          throw new RangeError(message);
        },
      });

      await expect(store.load("c1")).rejects.toThrow(/too large to load/i);
      await expect(store.load("c1")).rejects.toThrow(/512 MB/);
      // Names the case and points at a recovery path rather than failing opaquely.
      await expect(store.load("c1")).rejects.toThrow(/c1/);
      await expect(store.load("c1")).rejects.toThrow(/backup/i);
    });
  }

  it("still returns empty state for a missing file", async () => {
    const enoent = Object.assign(new Error("nope"), { code: "ENOENT" });
    const store = new StateStore(caseStore, undefined, {
      readFile: async () => {
        throw enoent;
      },
    });

    const state = await store.load("c1");
    expect(state.caseId).toBe("c1");
    expect(state.findings).toEqual([]);
  });

  it("rethrows unrelated errors unchanged", async () => {
    const store = new StateStore(caseStore, undefined, {
      readFile: async () => {
        throw Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
      },
    });

    await expect(store.load("c1")).rejects.toThrow("EACCES: permission denied");
  });

  it("does not mistake a malformed-JSON error for an oversize file", async () => {
    const store = new StateStore(caseStore, undefined, {
      readFile: async () => "{ not json",
    });

    await expect(store.load("c1")).rejects.toThrow(/JSON/i);
    await expect(store.load("c1")).rejects.not.toThrow(/too large to load/i);
  });

  it("leaves malformed legacy JSON untouched and can migrate after it is repaired", async () => {
    const path = join(caseStore.stateDir("c1"), "investigation.json");
    await writeFile(path, "{ interrupted");
    await expect(stateStore.load("c1")).rejects.toThrow(/JSON/i);
    expect(await readFile(path, "utf8")).toBe("{ interrupted");
    await expect(access(join(caseStore.stateDir("c1"), "investigation.sqlite"))).rejects.toMatchObject({
      code: "ENOENT",
    });

    const repaired = { ...emptyState("c1"), lastSummary: "recovered" };
    await writeFile(path, JSON.stringify(repaired));
    expect((await stateStore.load("c1")).lastSummary).toBe("recovered");
  });
});
