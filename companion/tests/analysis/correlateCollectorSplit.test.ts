// #3764: a collector-marked row (the collector's own finding about its own exe or Tools tree) that
// correlation joined with a DIFFERENT, unmarked Info row on a shared hash or path used to win the shown
// row on trust, execution identity or text length — and the merged row kept the mark, so the settle
// tagger never read the absorbed row's own text. Such a group now splits into its marked and its
// unmarked members, each merged on its own, so the collector row stays held and the other row is graded
// exactly as it would be alone. Same-record groups (#1477), the #3760 exact-duplicate pair and any group
// with an above-Info member merge as before. Synthetic data.
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { correlateEvents, correlateEventsTracked } from "../../src/analysis/correlate.js";
import { mergeDelta } from "../../src/analysis/stateMerge.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { AnalysisDelta } from "../../src/analysis/responseSchema.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { TaggerStore } from "../../src/analysis/taggerStore.js";
import { autoTagNewEvents } from "../../src/analysis/taggerAuto.js";

const HASH = "ab".repeat(32);
const TOOL = "C:\\Program Files\\Velociraptor\\Tools\\tmp4711\\yara64.exe";
const T = "2026-06-03T09:43:07Z";

const row = (id: string, p: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: T,
  description: "file listed — yara64.exe",
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "WS01",
  path: TOOL,
  sources: ["MFT"],
  ...p,
});

// The collector's own YARA self-scan of its Tools-tree binary: longer text, so it wins the shown row.
const selfScan = (id = "y1", p: Partial<ForensicEvent> = {}): ForensicEvent =>
  row(id, {
    origin: "collector",
    description:
      "Velociraptor YARA: HKTL_Generic_Scanner matched C:\\Program Files\\Velociraptor\\Tools\\yara64.exe",
    sha256: HASH,
    sources: ["Velociraptor"],
    ...p,
  });

const both = <X>(a: X, b: X): X[][] => [
  [a, b],
  [b, a],
];

// The collector's own launch as Sysmon recorded it (marked) and as an EDR recorded it (unmarked), and a
// file listing of the launched binary in the same second.
const sysmonLaunch = row("s1", {
  origin: "collector",
  description: "Process Create (rule 2c) — yara64.exe with a long collector command line",
  commandLine: `"${TOOL}" -r rules.yar C:\\`,
  pid: 4242,
  sources: ["Sysmon"],
});
const edrLaunch = row("e1", {
  description: "EDR: process yara64.exe",
  commandLine: `"${TOOL}" -r rules.yar C:\\`,
  pid: 4242,
  sources: ["EDR"],
});
const launchListing = row("m1", { description: "file listed", sources: ["MFT"] });

const marked = (out: ForensicEvent[]) => out.filter((e) => e.origin === "collector");
const plain = (out: ForensicEvent[]) => out.filter((e) => e.origin !== "collector");

describe("a collector row never holds a different unmarked Info row (#3764)", () => {
  it("a self-scan joined by hash and path to a listing stays two rows, in either order", () => {
    const listing = row("m1", { sha256: HASH, message: "MFT entry 4711" });
    for (const events of both(selfScan(), listing)) {
      const out = correlateEvents(events);
      expect(out).toHaveLength(2);
      expect(marked(out)).toHaveLength(1);
      expect(marked(out)[0].description).toContain("HKTL_Generic_Scanner");
      expect(plain(out)).toHaveLength(1);
      expect(plain(out)[0].id).toBe("m1");
      expect(plain(out)[0].message).toBe("MFT entry 4711");
    }
  });

  it("a collector row that wins on execution identity does not hold a path neighbour", () => {
    const launch = row("c1", {
      origin: "collector",
      description: "Process launched by the Velociraptor client",
      commandLine: `"${TOOL}" -r rules.yar C:\\`,
      sources: ["Sysmon"],
    });
    const prefetch = row("p1", { description: "Prefetch: YARA64.EXE run", sources: ["Prefetch"] });
    for (const events of both(launch, prefetch)) {
      const out = correlateEvents(events);
      expect(out).toHaveLength(2);
      expect(out.find((e) => e.id === "p1")?.origin).toBeUndefined();
      expect(out.find((e) => e.id === "c1")?.origin).toBe("collector");
    }
  });

  it("a collector row that wins on trust does not hold a lower-trust neighbour", () => {
    const yara = selfScan("y1", { description: "short", sources: ["THOR"] });
    const listing = row("m1", { sha256: HASH, description: "file listed — yara64.exe (longer text here)" });
    for (const events of both(yara, listing)) {
      const out = correlateEvents(events);
      expect(out).toHaveLength(2);
      expect(out.find((e) => e.id === "m1")?.origin).toBeUndefined();
    }
  });

  it("unmarked members stay together when they split from the collector row", () => {
    const a = row("m1", { sha256: HASH });
    const b = row("m2", { sha256: HASH, description: "Amcache: yara64.exe present", sources: ["Amcache"] });
    for (const events of [
      [selfScan(), a, b],
      [b, a, selfScan()],
      [a, selfScan(), b],
    ]) {
      const { events: out, absorbedInto } = correlateEventsTracked(events);
      expect(out).toHaveLength(2);
      expect(marked(out).map((e) => e.id)).toEqual(["y1"]);
      const merged = plain(out)[0];
      expect(merged.origin).toBeUndefined();
      expect([...absorbedInto.values()].every((id) => id === merged.id)).toBe(true);
      expect(absorbedInto.has("y1")).toBe(false);
    }
  });

  it("a second correlation pass is a no-op", () => {
    const listing = row("m1", { sha256: HASH });
    const amcache = row("m2", {
      sha256: HASH,
      description: "Amcache: yara64.exe present",
      sources: ["Amcache"],
    });
    for (const events of [
      [selfScan(), listing, amcache],
      [amcache, listing, selfScan()],
    ]) {
      const once = correlateEvents(events);
      expect(correlateEvents(once)).toEqual(once);
    }
  });

  it("another tool's reading of the collector's launch stays held; its path neighbour does not", () => {
    for (const events of [
      [sysmonLaunch, edrLaunch, launchListing],
      [launchListing, edrLaunch, sysmonLaunch],
    ]) {
      const { events: out, absorbedInto } = correlateEventsTracked(events);
      expect(out).toHaveLength(2);
      expect(marked(out).map((e) => e.id)).toEqual(["s1"]);
      expect(absorbedInto.get("e1")).toBe("s1");
      expect(plain(out).map((e) => e.id)).toEqual(["m1"]);
      expect(correlateEvents(out)).toEqual(out);
    }
  });
});

describe("the split keeps a record's hold and adds no link of its own (#3764)", () => {
  it("a collector record read twice stays held when an unrelated listing shares its hash", () => {
    const veloReading = selfScan("y1", { sourceRecordId: "rec-7" });
    const otherReading = row("r2", {
      sha256: HASH,
      sourceRecordId: "rec-7",
      description: "Chainsaw: yara64.exe scan by the collector",
      sources: ["Chainsaw"],
    });
    const listing = row("m1", { sha256: HASH, path: undefined });
    for (const events of [
      [veloReading, otherReading, listing],
      [listing, otherReading, veloReading],
    ]) {
      const { events: once, absorbedInto } = correlateEventsTracked(events);
      expect(once).toHaveLength(2);
      const held = marked(once);
      expect(held).toHaveLength(1);
      expect(held[0].severity).toBe("Info");
      expect(absorbedInto.get("r2") ?? "r2").toBe(held[0].id); // the other reading lives in the held row
      expect(plain(once).map((e) => e.id)).toEqual(["m1"]);
      expect(absorbedInto.has("m1")).toBe(false);
      expect(correlateEvents(once)).toEqual(once);
    }
  });

  it("two unmarked rows linked only through the collector row stay apart", () => {
    const yara = selfScan("y1"); // hash + path
    const byHash = row("a1", {
      sha256: HASH,
      path: undefined,
      description: "AV log: hash seen",
      sources: ["AV"],
    });
    const byPath = row("b1", { description: "file listed — yara64.exe", sources: ["MFT"] });
    expect(correlateEvents([byHash, byPath])).toHaveLength(2);
    for (const events of [
      [yara, byHash, byPath],
      [byPath, byHash, yara],
    ]) {
      const { events: out, absorbedInto } = correlateEventsTracked(events);
      expect(out.map((e) => e.id).sort()).toEqual(["a1", "b1", "y1"]);
      expect(absorbedInto.size).toBe(0);
      expect(correlateEvents(out)).toEqual(out);
    }
  });
});

describe("collector merges that must not change (#1477, #3760)", () => {
  it("the same record read twice stays one held Info row, even from one source joined by hash", () => {
    const a = selfScan("y1", { sourceRecordId: "rec-9" });
    const b = row("m1", { sha256: HASH, sourceRecordId: "rec-9", sources: ["Velociraptor"] });
    for (const events of both(a, b)) {
      const out = correlateEvents(events);
      expect(out).toHaveLength(1);
      expect(out[0].origin).toBe("collector");
      expect(out[0].severity).toBe("Info");
    }
  });

  it("an exact duplicate pair stays one unmarked row (#3760)", () => {
    const a = row("e1", { origin: "collector", sources: ["Velociraptor"] });
    const b = row("e2", { sources: ["Velociraptor"] });
    for (const events of both(a, b)) {
      const out = correlateEvents(events);
      expect(out).toHaveLength(1);
      expect(out[0].origin).toBeUndefined();
    }
  });

  it("an above-Info unmarked row still absorbs the collector row", () => {
    const high = row("d1", {
      sha256: HASH,
      severity: "High",
      description: "Defender: HackTool found",
      sources: ["Defender"],
    });
    for (const events of both(selfScan(), high)) {
      const out = correlateEvents(events);
      expect(out).toHaveLength(1);
      expect(out[0].id).toBe("d1");
      expect(out[0].severity).toBe("High");
      expect(out[0].origin).toBeUndefined();
    }
  });

  it("two collector rows sharing a hash still merge, marked", () => {
    const out = correlateEvents([
      selfScan("y1"),
      selfScan("y2", { description: "Velociraptor YARA: other rule" }),
    ]);
    expect(out).toHaveLength(1);
    expect(out[0].origin).toBe("collector");
  });
});

// #3768: the held shape no longer depends on which member wins the shown row, and an unmarked merged row
// takes no free text (message, command line, process / parent name, chain signature) from a marked one.
const collectorMessage = "Process Create: yara64.exe launched by the Velociraptor service";
const sysmonRich = row("s1", {
  ...sysmonLaunch,
  id: "s1",
  message: collectorMessage,
  processName: "yara64.exe",
  parentName: "velociraptor.exe",
});
// An authoritative EDR reading of the same launch (same pid): it wins the shown row on trust or length.
const edrReading = (source: string, description = "EDR: process yara64.exe"): ForensicEvent =>
  row("e1", { ...edrLaunch, id: "e1", description, sources: [source] });
const edrReadings = [
  edrReading("CrowdStrike"),
  edrReading("Defender"),
  edrReading("Velociraptor", "EDR: process yara64.exe started under the collector service, full reading"),
];

describe("a held group keeps the mark whichever member is shown (#3768)", () => {
  it("another tool's reading of the collector's launch that wins the shown row stays held", () => {
    for (const edr of edrReadings)
      for (const events of both(sysmonRich, edr)) {
        const out = correlateEvents(events);
        expect(out).toHaveLength(1);
        expect(out[0].origin).toBe("collector");
        expect(out[0].severity).toBe("Info");
        expect(correlateEvents(out)).toEqual(out); // second pass is a no-op
      }
  });

  it("an exact duplicate pair sharing a pid stays one unmarked row with no collector text (#3760)", () => {
    const a = row("e1", {
      origin: "collector",
      pid: 4242,
      message: collectorMessage,
      processName: "yara64.exe",
      sources: ["Velociraptor"],
    });
    const b = row("e2", { pid: 4242, sources: ["Velociraptor"] });
    for (const events of both(a, b)) {
      const out = correlateEvents(events);
      expect(out).toHaveLength(1);
      expect(out[0].origin).toBeUndefined();
      expect(out[0].message).toBeUndefined();
      expect(out[0].processName).toBeUndefined();
      expect(correlateEvents(out)).toEqual(out);
    }
  });

  it("an above-Info unmarked row takes no command line or message from the self-scan", () => {
    const medium = row("d1", {
      severity: "Medium",
      description: "Defender: suspicious tool on disk",
      sources: ["Defender"],
    });
    const scan = selfScan("y1", {
      commandLine: `"${TOOL}" -r rules.yar C:\\`,
      message: collectorMessage,
      processName: "yara64.exe",
      parentName: "velociraptor.exe",
      chainSignature: "velociraptor.exe>yara64.exe",
    });
    for (const events of both(scan, medium)) {
      const out = correlateEvents(events);
      expect(out).toHaveLength(1);
      expect(out[0].id).toBe("d1");
      expect(out[0].severity).toBe("Medium");
      expect(out[0].origin).toBeUndefined();
      for (const k of ["commandLine", "message", "processName", "parentName", "chainSignature"] as const)
        expect(out[0][k]).toBeUndefined();
      expect(out[0].sha256).toBe(HASH); // facts about the shared object still carry
      expect(correlateEvents(out)).toEqual(out);
    }
  });
});

// ── settle: the real state merge, then the route-seam tagger on the persisted rows ──

const RULES = `listing_rule:
  any:
    - { field: description, contains: ['file listed'] }
  tags: ['probe']
  severity: High
edr_rule:
  any:
    - { field: description, contains: ['EDR: process'] }
  tags: ['probe']
  severity: High
self_scan_cmd_rule:
  any:
    - { field: commandLine, contains: ['-r rules.yar'] }
  tags: ['probe']
  severity: High
`;

let dir: string;
let stateStore: StateStore;
let tagsStore: TagsStore;
let taggerStore: TaggerStore;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-collector-split-"));
  const cases = new CaseStore(dir);
  for (const caseId of ["c1", "c2"])
    await cases.createCase({ caseId, name: "n", investigator: "i", aiProvider: "mock" });
  stateStore = new StateStore(cases);
  tagsStore = new TagsStore(cases);
  const def = join(dir, "default.yaml");
  await writeFile(def, RULES);
  taggerStore = new TaggerStore(join(dir, "user.yaml"), [def]);
  delete process.env.TAGGER_AUTO;
  delete process.env.TAGGER_SCOPE;
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

const delta = (events: ForensicEvent[]): AnalysisDelta => ({
  findings: [],
  iocs: [],
  mitreTechniques: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "",
  // the rows here carry only "collector" or no origin, which the delta schema accepts
  forensicEvents: events as NonNullable<AnalysisDelta["forensicEvents"]>,
});
const ctx = { windowSequence: 1, timestamp: "2026-06-04T00:00:00.000Z", sourceScreenshots: [] };

describe("the settle tagger raises the real row and holds the collector row (#3764)", () => {
  it("a second tool's reading of the collector's launch stays Info; the listing is raised", async () => {
    for (const [caseId, events] of [
      ["c1", [sysmonLaunch, edrLaunch, launchListing]],
      ["c2", [launchListing, edrLaunch, sysmonLaunch]],
    ] as const) {
      await stateStore.save(mergeDelta(emptyState(caseId), delta([...events]), ctx));
      const added = (await stateStore.load(caseId)).forensicTimeline;
      await autoTagNewEvents({ taggerStore, tagsStore, stateStore }, caseId, added);
      const timeline = (await stateStore.load(caseId)).forensicTimeline;
      const held = timeline.find((e) => e.id === "s1");
      expect(held?.severity).toBe("Info");
      expect(held?.origin).toBe("collector");
      expect(timeline.find((e) => e.id === "e1")).toBeUndefined(); // folded into the held row
      expect(timeline.find((e) => e.id === "m1")?.severity).toBe("High");
    }
  });

  it("in either order, and a later merge keeps both", async () => {
    const listing = row("m1", { sha256: HASH });
    for (const [caseId, events] of [
      ["c1", [selfScan(), listing]],
      ["c2", [listing, selfScan()]],
    ] as const) {
      const state = mergeDelta(emptyState(caseId), delta([...events]), ctx);
      await stateStore.save(state);
      const added = (await stateStore.load(caseId)).forensicTimeline;
      await autoTagNewEvents({ taggerStore, tagsStore, stateStore }, caseId, added);
      let timeline = (await stateStore.load(caseId)).forensicTimeline;
      expect(timeline.find((e) => e.id === "m1")?.severity).toBe("High");
      expect(timeline.find((e) => e.id === "y1")?.severity).toBe("Info");
      expect(timeline.find((e) => e.id === "y1")?.origin).toBe("collector");
      // The next merge folds the self-scan into the raised row, which an above-Info row always did.
      const again = mergeDelta(await stateStore.load(caseId), delta([]), ctx);
      timeline = again.forensicTimeline;
      const raised = timeline.find((e) => e.id === "m1");
      expect(raised?.severity).toBe("High");
      expect(raised?.origin).toBeUndefined();
    }
  });
});

describe("the settle tagger holds the collector's launch whichever reading is shown (#3768)", () => {
  it("an EDR reading that wins the shown row is not raised on its own or the collector's text", async () => {
    for (const edr of edrReadings)
      for (const events of both(sysmonRich, edr)) {
        const caseId = `c-${edr.sources?.[0]}-${events[0].id}`;
        const cases = new CaseStore(dir);
        await cases.createCase({ caseId, name: "n", investigator: "i", aiProvider: "mock" });
        await stateStore.save(mergeDelta(emptyState(caseId), delta([...events]), ctx));
        const added = (await stateStore.load(caseId)).forensicTimeline;
        await autoTagNewEvents({ taggerStore, tagsStore, stateStore }, caseId, added);
        const timeline = (await stateStore.load(caseId)).forensicTimeline;
        expect(timeline).toHaveLength(1);
        expect(timeline[0].severity).toBe("Info");
        expect(timeline[0].origin).toBe("collector");
      }
  });

  it("a Medium row that absorbed a self-scan is not raised on the self-scan's command line", async () => {
    const medium = row("d1", {
      severity: "Medium",
      description: "Defender: suspicious tool on disk",
      sources: ["Defender"],
    });
    const scan = selfScan("y1", { commandLine: `"${TOOL}" -r rules.yar C:\\` });
    for (const [caseId, events] of [
      ["c1", [scan, medium]],
      ["c2", [medium, scan]],
    ] as const) {
      await stateStore.save(mergeDelta(emptyState(caseId), delta([...events]), ctx));
      const added = (await stateStore.load(caseId)).forensicTimeline;
      await autoTagNewEvents({ taggerStore, tagsStore, stateStore }, caseId, added);
      const timeline = (await stateStore.load(caseId)).forensicTimeline;
      expect(timeline).toHaveLength(1);
      expect(timeline[0].severity).toBe("Medium");
    }
  });
});
