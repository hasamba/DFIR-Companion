import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { deltaSchema, type AnalysisDelta } from "../../src/analysis/responseSchema.js";
import { mergeDelta, type WindowContext } from "../../src/analysis/stateMerge.js";
import { mergeIntoCase } from "../../src/analysis/caseMerge.js";
import { mergeLoadAlways, mergeTrigger } from "../../src/analysis/mergeIndex.js";
import { JNDI_INJECTION_MARKER } from "../../src/analysis/jndiInjection.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3273: a stored JVM lookup and a shell child that arrives in a later import pair on the
// incremental merge path exactly as on the full merge path.
const HOST = "app01.example.test";
const T = "2026-03-01T12:00:00.000Z";
const at = (s: number) => new Date(Date.parse(T) + s * 1000).toISOString();

function ev(over: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: T,
    description: `row ${over.id}`,
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: HOST,
    sources: ["Sysmon"],
    ...over,
  };
}

const lookup = ev({
  id: "lk",
  description: "Network connection: java to 198.51.100.20:1389",
  processName: "/usr/bin/java",
  dstIp: "198.51.100.20",
  port: 1389,
});
const fetch = ev({
  id: "cf",
  timestamp: at(2),
  description: "Network connection: java to 198.51.100.20:8888",
  processName: "/usr/bin/java",
  dstIp: "198.51.100.20",
  port: 8888,
});
const child = ev({
  id: "sh",
  timestamp: at(10),
  description: "Process created: bash -c id",
  processName: "/bin/bash",
  parentName: "/usr/bin/java",
  commandLine: "bash -c id",
});

describe("the JNDI pass's rows are read on every merge (#3273)", () => {
  it("a JVM row with a destination and a JVM's child are LOAD rows, not triggers", () => {
    for (const e of [lookup, fetch, child]) {
      expect(mergeLoadAlways(e)).toBe(true);
      expect(mergeTrigger(e)).toBeNull();
    }
    expect(mergeLoadAlways({ ...lookup, asset: undefined })).toBe(true);
    expect(
      mergeLoadAlways(ev({ id: "other", processName: "/usr/sbin/sshd", dstIp: "198.51.100.20", port: 22 })),
    ).toBe(false);
  });
});

describe("JNDI pairing — incremental merge matches the full merge (#3273)", () => {
  let root: string;
  let store: StateStore;
  let step = 0;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "dfir-jndi-inc-"));
    const cases = new CaseStore(root);
    for (const caseId of ["full", "inc"])
      await cases.createCase({ caseId, name: caseId, investigator: "i", aiProvider: null });
    store = new StateStore(cases);
    step = 0;
  });

  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  const delta = (events: ForensicEvent[]): AnalysisDelta =>
    deltaSchema.parse({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      forensicEvents: events,
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: `import of ${events.length} event(s)`,
      summary: "",
    });

  async function importBoth(events: ForensicEvent[]): Promise<boolean> {
    step++;
    const ctx: WindowContext = {
      windowSequence: -1,
      timestamp: `2026-09-30T10:${String(step).padStart(2, "0")}:00.000Z`,
      sourceScreenshots: [`import-${step}.json`],
    };
    const d = delta(events);
    await store.save(mergeDelta(await store.load("full"), d, ctx));
    const out = await mergeIntoCase(store, "inc", d, ctx, (s) => mergeDelta(s, d, ctx));
    return !out.complete;
  }

  const filler = (prefix: string): ForensicEvent[] =>
    Array.from({ length: 30 }, (_, i) =>
      ev({
        id: `${prefix}${i}`,
        timestamp: `2026-02-${String(1 + (i % 25)).padStart(2, "0")}T08:${String(i).padStart(2, "0")}:00.000Z`,
        description: `Service installed ${prefix}-${i}`,
        sources: ["SIEM import"],
      }),
    );

  it("a shell child imported after the stored lookup is paired on both paths", async () => {
    await importBoth([...filler("a"), lookup, fetch]);
    expect(await importBoth(filler("b"))).toBe(true); // the case is on the incremental path
    // The child's import holds the stored lookup (a LOAD row); the note it then writes is a trigger,
    // so this merge itself completes on the full path (mergeIndex.ts INERT_NOTES): same result.
    expect(await importBoth([child])).toBe(false);
    const full = await store.load("full");
    const inc = await store.load("inc");
    expect(full.forensicTimeline.find((e) => e.id === "lk")?.description).toContain(JNDI_INJECTION_MARKER);
    expect({ ...inc, caseId: "x" }).toEqual({ ...full, caseId: "x" });
  });
});
