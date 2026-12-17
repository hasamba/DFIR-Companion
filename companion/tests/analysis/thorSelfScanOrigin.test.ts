import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseThorReport } from "../../src/analysis/thorImport.js";
import { isCollectorClientExePath } from "../../src/analysis/detectionStackPaths.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { TaggerStore } from "../../src/analysis/taggerStore.js";
import { autoTagNewEvents } from "../../src/analysis/taggerAuto.js";
import { MockProvider } from "../../src/providers/provider.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";

// #3754: THOR demotes a finding on the collector's own tooling to Info, but the row carried no
// collector origin, so the settle tagger raised it straight back. A row whose scanned subject is the
// collector's client exe or lives in its anchored Tools tree now carries `origin: "collector"`, the
// mark the tagger already honours (#1477/#1500). A `\Velociraptor\` folder anywhere else, or a sample
// corpus folder, is a name an intruder can pick (#720): Info at import, never marked. Synthetic data.

const CLIENT = "C:\\Program Files\\Velociraptor\\Velociraptor.exe";
const TOOL = "C:\\Program Files\\Velociraptor\\Tools\\tmp4711\\rubeus.exe";

function finding(over: Record<string, unknown>): Record<string, unknown> {
  return {
    time: "2026-06-03T09:43:07Z",
    hostname: "WS01",
    level: "Alert",
    module: "Filescan",
    message: "Malicious file found",
    reason_1: "YARA rule HKTL_Rubeus / Rubeus hack tool",
    ...over,
  };
}
const lines = (rows: Record<string, unknown>[]) => rows.map((r) => JSON.stringify(r)).join("\n");
const one = (row: Record<string, unknown>) => parseThorReport(lines([row])).events;

describe("THOR self-scan rows carry the collector origin (#3754)", () => {
  it("the collector's own client exe (a ProcessCheck hit) is Info and marked", () => {
    const [e] = one(
      finding({
        module: "ProcessCheck",
        message: "Malicious process found",
        process_name: "Velociraptor.exe",
        image_file: CLIENT,
      }),
    );
    expect(e.severity).toBe("Info");
    expect(e.origin).toBe("collector");
  });

  it("a full image path in process_name is read as the subject", () => {
    const [e] = one(finding({ module: "ProcessCheck", process_name: CLIENT }));
    expect(e.origin).toBe("collector");
  });

  it("a file under the collector's Tools tree is marked, device prefix included", () => {
    expect(one(finding({ file: TOOL }))[0].origin).toBe("collector");
    expect(one(finding({ file: `\\\\?\\${TOOL}` }))[0].origin).toBe("collector");
  });

  it("a Velociraptor folder outside Program Files is demoted but not marked", () => {
    const [e] = one(finding({ file: "C:\\Users\\Public\\Velociraptor\\Tools\\rubeus.exe" }));
    expect(e.severity).toBe("Info");
    expect(e.origin).toBeUndefined();
  });

  it("a sample-corpus folder is demoted but not marked", () => {
    const [e] = one(finding({ file: "C:\\Users\\a\\Downloads\\EVTX-ATTACK-SAMPLES\\x\\rubeus.exe" }));
    expect(e.severity).toBe("Info");
    expect(e.origin).toBeUndefined();
  });

  it("a file elsewhere under the install root (not the exe, not Tools) is not marked", () => {
    const [e] = one(finding({ file: "C:\\Program Files\\Velociraptor\\dropped.exe" }));
    expect(e.severity).toBe("Info");
    expect(e.origin).toBeUndefined();
  });

  it("path traversal out of the Tools tree is refused", () => {
    const [e] = one(finding({ file: "C:\\Program Files\\Velociraptor\\Tools\\..\\..\\..\\Users\\x\\a.exe" }));
    expect(e.origin).toBeUndefined();
  });

  it("a log-entry finding is never marked: its file is the surrounding log", () => {
    const [e] = one(
      finding({ module: "LogScan", file: `${TOOL}.log`, entry: "mimikatz sekurlsa::logonpasswords" }),
    );
    expect(e.origin).toBeUndefined();
  });

  it("candidate fields that disagree are not marked", () => {
    const [e] = one(
      finding({ module: "ProcessCheck", process_name: "C:\\Users\\Public\\evil.exe", image_file: CLIENT }),
    );
    expect(e.origin).toBeUndefined();
  });

  it("a filename naming a file outside the tree is not marked", () => {
    const [e] = one(finding({ filename: "C:\\Users\\Public\\rubeus.exe", image_path: TOOL }));
    expect(e.description).toContain("C:\\Users\\Public\\rubeus.exe");
    expect(e.origin).toBeUndefined();
  });

  it("a command finding is never marked", () => {
    const [e] = one(
      finding({
        module: "ProcessCheck",
        command: `"${CLIENT}" & C:\\Users\\x\\evil.exe`,
        image_file: CLIENT,
      }),
    );
    expect(e.origin).toBeUndefined();
  });

  it("a bare process name that is not the image's own name is not marked", () => {
    const [e] = one(finding({ module: "ProcessCheck", process_name: "evil.exe", image_file: CLIENT }));
    expect(e.origin).toBeUndefined();
  });

  it("a merged pair is marked only when every copy is the collector's own (both orders)", () => {
    // Same signature (module, message, process_name, rule), different image: one in the Tools tree,
    // one in a corpus folder. Both end at Info; the merged row must stay raisable at settle.
    const base = { module: "ProcessCheck", message: "Malicious process found", process_name: "rubeus.exe" };
    const owned = finding({ ...base, image_file: TOOL });
    const corpus = finding({ ...base, image_file: "C:\\Users\\a\\EVTX-ATTACK-SAMPLES\\rubeus.exe" });
    for (const rows of [
      [owned, corpus],
      [corpus, owned],
    ]) {
      const events = parseThorReport(lines(rows)).events;
      expect(events).toHaveLength(1);
      expect(events[0].count).toBe(2);
      expect(events[0].severity).toBe("Info");
      expect(events[0].origin).toBeUndefined();
    }
  });

  it("a merged pair of two owned copies is marked", () => {
    const base = { module: "ProcessCheck", message: "Malicious process found", process_name: "rubeus.exe" };
    const events = parseThorReport(
      lines([
        finding({ ...base, image_file: TOOL }),
        finding({ ...base, image_file: TOOL, time: "2026-06-03T10:00:00Z" }),
      ]),
    ).events;
    expect(events[0].count).toBe(2);
    expect(events[0].origin).toBe("collector");
  });

  it("isCollectorClientExePath is anchored and refuses traversal", () => {
    expect(isCollectorClientExePath(CLIENT)).toBe(true);
    expect(isCollectorClientExePath(`\\\\.\\${CLIENT}`)).toBe(true);
    expect(isCollectorClientExePath("C:\\Users\\Public\\Velociraptor\\Velociraptor.exe")).toBe(false);
    expect(
      isCollectorClientExePath("C:\\Program Files\\Velociraptor\\..\\Velociraptor\\Velociraptor.exe"),
    ).toBe(false);
  });
});

// ── settle: the real import path, then the route-seam tagger on the persisted rows ──

const RULES = `self_named:
  any:
    - { field: description, contains: ['velociraptor.exe', 'rubeus'] }
  tags: ['hacktool']
  mitre: ['T1558']
  severity: High
`;

let dir: string;
let stateStore: StateStore;
let tagsStore: TagsStore;
let taggerStore: TaggerStore;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-thor-selfscan-"));
  const cases = new CaseStore(dir);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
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

async function importAndSettle(rows: Record<string, unknown>[]) {
  const pipeline = new AnalysisPipeline({
    provider: new MockProvider("mock", "{}"),
    stateStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  await pipeline.importThor("c1", lines(rows), {
    label: "thor.jsonl",
    idPrefix: "t1",
    importedAt: "2026-06-04T00:00:00Z",
    thor: { dropInfo: true },
  });
  const added = (await stateStore.load("c1")).forensicTimeline;
  await autoTagNewEvents({ taggerStore, tagsStore, stateStore }, "c1", added);
  return (await stateStore.load("c1")).forensicTimeline;
}

describe("the settle tagger holds a marked THOR self-scan row at Info (#3754)", () => {
  it("the collector's own exe stays Info through import and settle, tags and MITRE still applied", async () => {
    const timeline = await importAndSettle([
      finding({
        module: "ProcessCheck",
        message: "Malicious process found",
        process_name: "Velociraptor.exe",
        image_file: CLIENT,
      }),
    ]);
    const row = timeline.find((e) => e.description.toLowerCase().includes("velociraptor.exe"));
    expect(row?.origin).toBe("collector");
    expect(row?.severity).toBe("Info");
    expect(row?.mitreTechniques).toContain("T1558");
    expect((await tagsStore.load("c1")).map((t) => t.label)).toContain("hacktool");
  });

  it("a row whose filename is outside the tree is raised at settle despite a Tools image_path", async () => {
    const timeline = await importAndSettle([
      finding({ filename: "C:\\Users\\Public\\rubeus.exe", image_path: TOOL }),
    ]);
    const row = timeline.find((e) => e.description.includes("C:\\Users\\Public\\rubeus.exe"));
    expect(row?.origin).toBeUndefined();
    expect(row?.severity).toBe("High");
  });

  it("an unmarked corpus self-scan row is still raised by a matching rule (#720 trade-off)", async () => {
    const timeline = await importAndSettle([
      finding({ file: "C:\\Users\\a\\Downloads\\EVTX-ATTACK-SAMPLES\\x\\rubeus.exe" }),
    ]);
    const row = timeline.find((e) => e.description.toLowerCase().includes("rubeus"));
    expect(row?.origin).toBeUndefined();
    expect(row?.severity).toBe("High");
  });
});
