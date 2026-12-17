import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { TaggerStore } from "../../src/analysis/taggerStore.js";
import { autoTagNewEvents } from "../../src/analysis/taggerAuto.js";
import { MockProvider } from "../../src/providers/provider.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";

// #3760: a THOR finding streamed through a Velociraptor collection (Generic.Scanner.ThorZIP) on the
// collector's own client exe or its anchored Tools tree was demoted to Info but carried no collector
// origin, so the settle tagger raised it straight back. It now carries the same mark the standalone
// THOR importer sets (#3754), under the same narrow subject rule (#720). Only a THOR row is marked —
// a BAM or plain generic row on the same path is not — and a marked copy never shares an aggregation
// group with an unmarked one, so the outcome does not depend on row order. Synthetic data.

const CLIENT = "C:\\Program Files\\Velociraptor\\Velociraptor.exe";
const TOOL = "C:\\Program Files\\Velociraptor\\Tools\\tmp4711\\thor64.exe";
const ARTIFACT = "Generic.Scanner.ThorZIP";

function finding(over: Record<string, unknown>): Record<string, unknown> {
  return {
    time: "2026-06-03T09:43:07Z",
    hostname: "WS01",
    scanid: "S-1",
    level: "Alert",
    module: "Filescan",
    message: "Malicious file found",
    reason_1: "YARA rule HKTL_Thor_Test / hack tool",
    ...over,
  };
}
// The real envelope: THOR's JSON line as a `Line` string beside the collection's own columns.
const collection = (rows: Record<string, unknown>[]): string =>
  JSON.stringify({
    [ARTIFACT]: rows.map((r) => ({
      Line: JSON.stringify(r),
      FlowId: "F.1",
      ClientId: "C.1",
      _OrgId: "root",
      Fqdn: "WS01",
    })),
  });
const parse = (rows: Record<string, unknown>[], aggregate = true) =>
  parseVelociraptorJson(collection(rows), { artifact: ARTIFACT, aggregate });
const one = (row: Record<string, unknown>) => parse([row]).events[0];

describe("THOR rows in a Velociraptor collection carry the collector origin (#3760)", () => {
  it("a finding on a file in the collector's Tools tree is Info and marked", () => {
    const e = one(finding({ file: TOOL }));
    expect(e.severity).toBe("Info");
    expect(e.origin).toBe("collector");
  });

  it("the client exe named only by a full process_name path is demoted and marked", () => {
    const e = one(
      finding({ module: "ProcessCheck", message: "Malicious process found", process_name: CLIENT }),
    );
    expect(e.severity).toBe("Info");
    expect(e.origin).toBe("collector");
  });

  it("a bare process name plus the exe's image path is marked", () => {
    const e = one(
      finding({
        module: "ProcessCheck",
        message: "Malicious process found",
        process_name: "Velociraptor.exe",
        image_file: CLIENT,
      }),
    );
    expect(e.origin).toBe("collector");
  });

  it("the collector's own tool hash is not offered as a case IOC", () => {
    const hash = "ab".repeat(32);
    const parsed = parse([finding({ file: TOOL, sha256: hash })]);
    expect(parsed.iocs.map((i) => i.value.toLowerCase())).not.toContain(hash);
  });

  it("a Velociraptor folder outside Program Files is demoted but not marked", () => {
    const e = one(finding({ file: "C:\\Users\\Public\\Velociraptor\\Tools\\thor64.exe" }));
    expect(e.severity).toBe("Info");
    expect(e.origin).toBeUndefined();
  });

  it("a sample-corpus folder is demoted but not marked", () => {
    const e = one(finding({ file: "C:\\Users\\a\\Downloads\\EVTX-ATTACK-SAMPLES\\x\\thor64.exe" }));
    expect(e.severity).toBe("Info");
    expect(e.origin).toBeUndefined();
  });

  it("path traversal out of the Tools tree is not marked", () => {
    const e = one(
      finding({ file: "C:\\Program Files\\Velociraptor\\Tools\\..\\..\\..\\Users\\x\\evil.exe" }),
    );
    expect(e.origin).toBeUndefined();
  });

  it("a subject field outside the tree stops the mark", () => {
    const e = one(finding({ file: TOOL, filename: "C:\\Users\\Public\\thor64.exe" }));
    expect(e.origin).toBeUndefined();
  });

  it("a log-entry finding is never marked, even when its log sits in the Tools tree", () => {
    const e = one(finding({ module: "LogScan", file: TOOL, entry: "user ran thor64.exe" }));
    expect(e.origin).toBeUndefined();
  });

  it("a non-THOR row on a Tools-tree path is not marked by this rule", () => {
    const parsed = parseVelociraptorJson(
      JSON.stringify({
        "Custom.Generic.Listing": [{ OSPath: TOOL, Severity: "high", Message: "tool seen" }],
      }),
      { artifact: "Custom.Generic.Listing" },
    );
    expect(parsed.events[0].origin).toBeUndefined();
  });

  it("a non-THOR row on a Tools-tree path keeps its IOCs", () => {
    const hash = "cd".repeat(32);
    const parsed = parseVelociraptorJson(
      JSON.stringify({
        "Custom.Generic.Listing": [{ OSPath: TOOL, SHA256: hash, Message: "tool seen" }],
      }),
      { artifact: "Custom.Generic.Listing" },
    );
    expect(parsed.iocs.map((i) => i.value.toLowerCase())).toContain(hash);
  });

  it("a detection-named artifact's floor does not lift a marked THOR row off Info", () => {
    const parsed = parseVelociraptorJson(
      JSON.stringify({ "Custom.Thor.Detection": [{ Line: JSON.stringify(finding({ file: TOOL })) }] }),
      { artifact: "Custom.Thor.Detection" },
    );
    expect(parsed.events[0].severity).toBe("Info");
    expect(parsed.events[0].origin).toBe("collector");
  });

  it("a marked and an unmarked copy of one finding stay separate rows, in either order", () => {
    const owned = finding({ file: TOOL });
    const mixed = finding({ file: TOOL, filename: "C:\\Users\\Public\\thor64.exe" });
    for (const rows of [
      [owned, mixed],
      [mixed, owned],
    ]) {
      const events = parse(rows).events;
      expect(events).toHaveLength(2);
      expect(events.filter((e) => e.origin === "collector")).toHaveLength(1);
      expect(events.filter((e) => e.origin === undefined)).toHaveLength(1);
    }
  });

  it("a long message does not cost the marked copy its own group", () => {
    const message = `Malicious file found ${"x".repeat(700)}`;
    const events = parse([
      finding({ message, file: TOOL }),
      finding({ message, file: TOOL, filename: "C:\\Users\\Public\\thor64.exe" }),
    ]).events;
    expect(events).toHaveLength(2);
  });
});

// ── settle: the real Velociraptor import path, then the route-seam tagger on the persisted rows ──

const RULES = `self_named:
  any:
    - { field: description, contains: ['thor64.exe', 'velociraptor.exe'] }
  tags: ['hacktool']
  mitre: ['T1588.002']
  severity: High
`;

let dir: string;
let stateStore: StateStore;
let tagsStore: TagsStore;
let taggerStore: TaggerStore;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-velo-thor-selfscan-"));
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

async function importAndSettle(rows: Record<string, unknown>[], caseId = "c1") {
  const pipeline = new AnalysisPipeline({
    provider: new MockProvider("mock", "{}"),
    stateStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  await pipeline.importVelociraptor(caseId, collection(rows), {
    label: `${ARTIFACT}.json`,
    idPrefix: "v1",
    importedAt: "2026-06-04T00:00:00Z",
  });
  const added = (await stateStore.load(caseId)).forensicTimeline;
  await autoTagNewEvents({ taggerStore, tagsStore, stateStore }, caseId, added);
  return (await stateStore.load(caseId)).forensicTimeline;
}

describe("the settle tagger holds a marked THOR row from a collection at Info (#3760)", () => {
  it("the collector's Tools-tree tool stays Info through import and settle", async () => {
    const timeline = await importAndSettle([finding({ file: TOOL })]);
    const row = timeline.find((e) => e.description.toLowerCase().includes("thor64.exe"));
    expect(row?.origin).toBe("collector");
    expect(row?.severity).toBe("Info");
    expect(row?.mitreTechniques).toContain("T1588.002");
  });

  it("an unmarked corpus self-scan row is still raised by a matching rule (#720 trade-off)", async () => {
    const timeline = await importAndSettle([
      finding({ file: "C:\\Users\\a\\Downloads\\EVTX-ATTACK-SAMPLES\\x\\thor64.exe" }),
    ]);
    const row = timeline.find((e) => e.description.toLowerCase().includes("thor64.exe"));
    expect(row?.origin).toBeUndefined();
    expect(row?.severity).toBe("High");
  });

  it("a mixed pair never leaves the unowned copy carrying the mark, in either order", async () => {
    const owned = finding({ file: TOOL });
    const mixed = finding({ file: TOOL, filename: "C:\\Users\\Public\\thor64.exe" });
    for (const [caseId, rows] of [
      ["c1", [owned, mixed]],
      ["c2", [mixed, owned]],
    ] as const) {
      const timeline = await importAndSettle([...rows], caseId);
      const raised = timeline.filter((e) => e.severity === "High");
      expect(raised.length).toBeGreaterThan(0);
      for (const e of raised) expect(e.origin).toBeUndefined();
    }
  });
});
