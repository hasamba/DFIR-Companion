import { describe, it, expect } from "vitest";
import {
  irisEventDate,
  mapIoc,
  mapAsset,
  mapEvent,
  mapNextStepTask,
  buildNotes,
  executiveSummaryMarkdown,
  MENTIONED_LINE,
} from "../../src/integrations/iris/irisMap.js";
import { tacticForTechniques } from "../../src/analysis/mitreTactics.js";
import { pushCaseToIris, type IrisClientLike } from "../../src/integrations/iris/irisPush.js";
import {
  emptyState,
  type InvestigationState,
  type IOC,
  type ForensicEvent,
  type NextStep,
} from "../../src/analysis/stateTypes.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";
import type { GraphAsset } from "../../src/analysis/assetGraph.js";
import type {
  IrisCaseCreate,
  IrisCaseRef,
  IrisAssetRef,
  IrisIocRef,
  IrisEventRef,
  IrisDirRef,
  IrisTaskRef,
  IrisAssetBody,
  IrisIocBody,
  IrisEventBody,
  IrisTaskBody,
} from "../../src/integrations/iris/irisClient.js";

const IOC_TYPES = new Map<string, number>([
  ["ip-dst", 5],
  ["domain", 9],
  ["md5", 20],
  ["sha256", 22],
  ["url", 30],
  ["filename", 40],
]);
const ASSET_TYPES = new Map<string, number>([
  ["windows - computer", 9],
  ["account", 1],
]);
// IRIS event categories (MITRE tactics) name→id, and task statuses, as a stock install seeds them.
const CATEGORY_MAP = new Map<string, number>([
  ["unspecified", 1],
  ["execution", 5],
  ["persistence", 6],
  ["privilege escalation", 7],
  ["credential access", 9],
  ["lateral movement", 11],
  ["impact", 15],
]);
const STATUS_MAP = new Map<string, number>([
  ["to do", 1],
  ["in progress", 2],
  ["done", 4],
]);

function ioc(over: Partial<IOC> & { value: string; type: IOC["type"] }): IOC {
  return { id: over.value, firstSeen: "2026-06-04T00:00:00Z", ...over };
}
function asset(over: Partial<GraphAsset> & { name: string; type: GraphAsset["type"] }): GraphAsset {
  return {
    id: `${over.type}:${over.name}`,
    compromised: false,
    iocIds: [],
    findingIds: [],
    eventCount: 1,
    maxSeverity: "Info",
    ...over,
  };
}
function event(over: Partial<ForensicEvent> & { timestamp: string; description: string }): ForensicEvent {
  return {
    id: over.timestamp,
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...over,
  };
}

describe("irisMap", () => {
  it("formats a timeline date as %Y-%m-%dT%H:%M:%S.%f (UTC, microseconds, no Z)", () => {
    expect(irisEventDate("2026-06-04T13:45:09.123Z")).toBe("2026-06-04T13:45:09.123000");
    expect(irisEventDate("not a date")).toBeNull();
  });

  const NO_EVENTS = new Map<string, ForensicEvent>();

  it("maps a hash IOC to the right type by length, with intel description + tags", () => {
    const body = mapIoc(
      ioc({
        value: "d41d8cd98f00b204e9800998ecf8427e",
        type: "hash",
        enrichments: [
          { source: "VirusTotal", verdict: "malicious", score: "52/70", fetchedAt: "t", tags: ["emotet"] },
        ],
      }),
      IOC_TYPES,
      NO_EVENTS,
    )!;
    expect(body.ioc_type_id).toBe(20); // md5 (32 hex)
    expect(body.ioc_tlp_id).toBe(2);
    expect(body.ioc_description).toContain("VirusTotal: malicious (52/70)");
    expect(String(body.ioc_tags)).toContain("malicious");
    expect(String(body.ioc_tags)).toContain("emotet");
  });

  // #4090: the enrichment tags that follow `dfir-companion,ip,malicious`, as IRIS splits them.
  function irisEnrichmentTags(...found: [source: string, tags: string[], score?: string][]): string[] {
    const enrichments = found.map(([source, tags, score]) => ({
      source,
      tags,
      score,
      verdict: "malicious" as const,
      fetchedAt: "t",
    }));
    const body = mapIoc(ioc({ value: "203.0.113.9", type: "ip", enrichments }), IOC_TYPES, NO_EVENTS)!;
    return String(body.ioc_tags).split(",").slice(3);
  }

  it("never lets IRIS split a tag that holds a comma (#4090)", () => {
    expect(irisEnrichmentTags(["Shodan", ["ports 22,80"]])).toEqual(["ports 22;80"]);
  });

  it("puts a malware family first, ahead of earlier intel tags (#4090)", () => {
    const tags = irisEnrichmentTags(
      ["MISP", ["a", "b", "c", "d", "e"]],
      ["MalwareBazaar", ["ExampleRAT"], "known: ExampleRAT"],
    );
    expect(tags).toEqual(["ExampleRAT", "a", "b", "c", "d"]);
  });

  it("never lets context tags push out a classification tag (#4090)", () => {
    const tags = irisEnrichmentTags(
      ["GeoIP", ["US", "Springfield", "AS64500", "Example Hosting", "proxy"]],
      ["OpenCTI", ["ExampleRAT"]],
    );
    expect(tags).toEqual(["ExampleRAT", "US", "Springfield", "AS64500", "Example Hosting"]);
  });

  it("maps ip/domain/url/sha256 IOC types and returns null for an unmappable kind", () => {
    expect(mapIoc(ioc({ value: "8.8.8.8", type: "ip" }), IOC_TYPES, NO_EVENTS)!.ioc_type_id).toBe(5);
    expect(mapIoc(ioc({ value: "evil.com", type: "domain" }), IOC_TYPES, NO_EVENTS)!.ioc_type_id).toBe(9);
    expect(mapIoc(ioc({ value: "http://x", type: "url" }), IOC_TYPES, NO_EVENTS)!.ioc_type_id).toBe(30);
    expect(mapIoc(ioc({ value: "a".repeat(64), type: "hash" }), IOC_TYPES, NO_EVENTS)!.ioc_type_id).toBe(22);
    // "process" has no candidate in this map (only filename present → it DOES map to filename)
    expect(mapIoc(ioc({ value: "evil.exe", type: "process" }), IOC_TYPES, NO_EVENTS)!.ioc_type_id).toBe(40);
    // "other" has no candidate in this map → null (skipped)
    expect(mapIoc(ioc({ value: "weird", type: "other" }), IOC_TYPES, NO_EVENTS)).toBeNull();
  });

  it("maps every real TLP label to IRIS's own verified tlp_id (red=1,amber=2,green=3,clear=4,amber+strict=5)", () => {
    const labelToId: Record<string, number> = { RED: 1, AMBER: 2, GREEN: 3, CLEAR: 4, AMBER_STRICT: 5 };
    for (const [label, id] of Object.entries(labelToId)) {
      const events = new Map<string, ForensicEvent>([
        ["e1", event({ id: "e1", timestamp: "t1", description: "d", sharingMarking: { label } as never })],
      ]);
      const iocWithLink = { ...ioc({ value: "evil.com", type: "domain" }), extractedFrom: ["e1"] };
      expect(mapIoc(iocWithLink, IOC_TYPES, events)!.ioc_tlp_id).toBe(id);
    }
  });

  it("computes the real TLP id from an IOC's own linked events (#933 item 21), never the old hardcoded amber", () => {
    const events = new Map<string, ForensicEvent>([
      ["e1", event({ id: "e1", timestamp: "t1", description: "d", sharingMarking: { label: "RED" } })],
    ]);
    const iocWithLink = { ...ioc({ value: "evil.com", type: "domain" }), extractedFrom: ["e1"] };
    expect(mapIoc(iocWithLink, IOC_TYPES, events)!.ioc_tlp_id).toBe(1); // red
  });

  it("floors at the existing amber default when a linked event has no marking at all — never loosens", () => {
    const events = new Map<string, ForensicEvent>([
      ["e1", event({ id: "e1", timestamp: "t1", description: "d", sharingMarking: { label: "GREEN" } })],
      ["e2", event({ id: "e2", timestamp: "t2", description: "d" })], // no marking
    ]);
    const iocWithLink = { ...ioc({ value: "evil.com", type: "domain" }), extractedFrom: ["e1", "e2"] };
    expect(mapIoc(iocWithLink, IOC_TYPES, events)!.ioc_tlp_id).toBe(2); // amber, not green
  });

  it("a floor is a MINIMUM, not a replacement — a real RED never loosens to amber when other linked evidence is unmarked", () => {
    // The exact regression an Ollama code review caught: hasUnmarkedOrUnrecognized(true) must
    // not unconditionally return the amber default when the real strictest label is already
    // MORE restrictive than amber.
    const events = new Map<string, ForensicEvent>([
      ["e1", event({ id: "e1", timestamp: "t1", description: "d", sharingMarking: { label: "RED" } })],
      ["e2", event({ id: "e2", timestamp: "t2", description: "d" })], // no marking
    ]);
    const iocWithLink = { ...ioc({ value: "evil.com", type: "domain" }), extractedFrom: ["e1", "e2"] };
    expect(mapIoc(iocWithLink, IOC_TYPES, events)!.ioc_tlp_id).toBe(1); // red, not amber
  });

  it("keeps a real AMBER_STRICT (stricter than amber) unchanged when other linked evidence is unmarked", () => {
    const events = new Map<string, ForensicEvent>([
      [
        "e1",
        event({ id: "e1", timestamp: "t1", description: "d", sharingMarking: { label: "AMBER_STRICT" } }),
      ],
      ["e2", event({ id: "e2", timestamp: "t2", description: "d" })],
    ]);
    const iocWithLink = { ...ioc({ value: "evil.com", type: "domain" }), extractedFrom: ["e1", "e2"] };
    expect(mapIoc(iocWithLink, IOC_TYPES, events)!.ioc_tlp_id).toBe(5); // amber+strict
  });

  it("keeps the existing amber default for an IOC with no linked events at all", () => {
    const iocNoLink = ioc({ value: "evil.com", type: "domain" });
    expect(mapIoc(iocNoLink, IOC_TYPES, NO_EVENTS)!.ioc_tlp_id).toBe(2);
  });

  it("maps a host asset (with IP / FQDN detection) and a compromise status", () => {
    const host = mapAsset(
      asset({
        name: "DC01.corp.local",
        type: "host",
        compromised: true,
        maxSeverity: "Critical",
        eventCount: 4,
      }),
      ASSET_TYPES,
    )!;
    expect(host.asset_type_id).toBe(9);
    expect(host.asset_compromise_status_id).toBe(1); // compromised
    expect(host.asset_domain).toBe("DC01.corp.local");
    const ipHost = mapAsset(asset({ name: "10.0.0.5", type: "host" }), ASSET_TYPES)!;
    expect(ipHost.asset_ip).toBe("10.0.0.5");
    const acct = mapAsset(asset({ name: "CORP\\admin", type: "account" }), ASSET_TYPES)!;
    expect(acct.asset_type_id).toBe(1);
  });

  it("maps a forensic event, links assets/IOCs, flags high severity into summary, skips no-timestamp", () => {
    const ctx = {
      assetByName: new Map([["dc01", 7]]),
      iocByValue: new Map([["8.8.8.8", 3]]),
      categoryByName: CATEGORY_MAP,
    };
    const e = mapEvent(
      event({
        timestamp: "2026-06-04T13:00:00Z",
        description: "C2 beacon to 8.8.8.8",
        severity: "High",
        asset: "DC01",
        mitreTechniques: ["T1071"],
        sources: ["THOR"],
      }),
      ctx,
    )!;
    expect(e.event_date).toBe("2026-06-04T13:00:00.000000");
    expect(e.event_in_summary).toBe(true);
    expect(e.event_assets).toEqual([7]);
    expect(e.event_iocs).toEqual([3]); // value appears in description
    expect(String(e.event_content)).toContain("Sources: THOR");
    expect(mapEvent(event({ timestamp: "bad", description: "x" }), ctx)).toBeNull();
  });

  it("keeps the full event title (no 150-char truncation) and only trims a runaway line", () => {
    const long =
      "THOR Warning [Filescan]: Malware file found — C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules\\Exfiltration\\Invoke-TokenManipulation.ps1 (owner: BUILTIN\\Administrators)";
    const e = mapEvent(event({ timestamp: "2026-06-04T13:00:00Z", description: long }), {
      assetByName: new Map(),
      iocByValue: new Map(),
    })!;
    expect(e.event_title).toBe(long); // 168 chars — kept in full (was cut at 150)
    const runaway = "x ".repeat(400); // 800 chars
    const e2 = mapEvent(event({ timestamp: "2026-06-04T13:00:00Z", description: runaway }), {
      assetByName: new Map(),
      iocByValue: new Map(),
    })!;
    expect((e2.event_title as string).length).toBeLessThanOrEqual(301);
    expect(e2.event_title as string).toMatch(/…$/);
  });

  it("auto-assigns the event category from MITRE technique → tactic, and links finding IOCs", () => {
    const ctx = {
      assetByName: new Map<string, number>(),
      iocByValue: new Map([["mimikatz.exe", 9]]),
      categoryByName: CATEGORY_MAP,
      findingIocValues: () => ["mimikatz.exe"], // linked via the event's finding, not its text
    };
    const e = mapEvent(
      event({
        timestamp: "2026-06-04T13:00:00Z",
        description: "LSASS access observed",
        mitreTechniques: ["T1003.001"],
        relatedFindingIds: ["f1"],
      }),
      ctx,
    )!;
    expect(e.event_category_id).toBe("9"); // T1003 → Credential Access → id 9
    expect(e.event_iocs).toEqual([9]); // pulled in via the finding link
  });

  it("derives a tactic from techniques (priority) and from keywords when no technique is present", () => {
    expect(tacticForTechniques(["T1059.001"])).toBe("Execution");
    expect(tacticForTechniques(["T1083", "T1486"])).toBe("Impact"); // worst stage wins
    expect(tacticForTechniques([], "Trigona ransomware encrypted files")).toBe("Impact");
    expect(tacticForTechniques([], "nothing notable here")).toBeUndefined();
  });

  it("refines a T1078 logon to Lateral Movement when the description shows credential reuse", () => {
    // EID 4648 explicit-credential logons (the bulk of an intrusion's T1078 events) are host-to-host
    // credential reuse — lateral movement, not the initial entry point. Without the refinement they
    // would pile into Initial Access and contradict an "entry vector unknown" synthesis.
    expect(
      tacticForTechniques(["T1078"], "Logon with explicit credentials (EID 4648) - CORP\\svc-proxy @ WS-01"),
    ).toBe("Lateral Movement");
    expect(
      tacticForTechniques(["T1078"], "Accepted password for nina.kapoor from 10.44.10.24 on PROXY-01"),
    ).toBe("Lateral Movement");
    expect(tacticForTechniques(["T1078.003"], "Accepted SSH login for user 'root' from IP 10.0.0.5")).toBe(
      "Lateral Movement",
    );
    expect(tacticForTechniques(["T1078"], "RDP session to FILE-01")).toBe("Lateral Movement");
    // No credential-reuse signal → keep the table default (Initial Access).
    expect(tacticForTechniques(["T1078"], "Valid account used")).toBe("Initial Access");
    expect(tacticForTechniques(["T1078"])).toBe("Initial Access");
    // A higher-priority co-occurring tactic still wins over the refined Lateral Movement.
    expect(tacticForTechniques(["T1078", "T1003"], "Logon with explicit credentials")).toBe(
      "Credential Access",
    );
  });

  it("maps a next step to an IRIS task body (title ≥2 chars, priority tag)", () => {
    const step: NextStep = {
      id: "s1",
      priority: "critical",
      action: "Isolate DC01",
      rationale: "Active C2",
      pointer: "host DC01",
    };
    const t = mapNextStepTask(step);
    expect(t.task_title).toBe("[critical] Isolate DC01");
    expect(String(t.task_description)).toContain("Active C2");
    expect(String(t.task_tags)).toContain("critical");
  });

  it("builds notes only for non-empty sections; summary override beats the AI summary", () => {
    const state = { ...emptyState("c1"), attackerPath: "phish → exec → exfil", lastSummary: "AI summary" };
    const meta = { ...emptyReportMeta(), businessImpact: "Prod down 4h", recommendations: ["Rotate creds"] };
    const notes = buildNotes(state, meta);
    const titles = notes.map((n) => n.title);
    expect(titles).toContain("Attack Path");
    expect(titles).toContain("Business Impact Analysis");
    expect(titles).toContain("Recommendations");
    expect(titles).not.toContain("Findings"); // none present
    expect(executiveSummaryMarkdown(state, meta)).toBe("AI summary");
    expect(executiveSummaryMarkdown(state, { ...meta, executiveSummary: "Human wins" })).toBe("Human wins");
  });
});

// ---- orchestrator with a recording mock client -----------------------------

class MockIris implements IrisClientLike {
  cases: IrisCaseRef[] = [];
  addedAssets: IrisAssetBody[] = [];
  addedIocs: IrisIocBody[] = [];
  addedEvents: IrisEventBody[] = [];
  addedTasks: IrisTaskBody[] = [];
  addedNotes: { dir: number; title: string }[] = [];
  existingAssets: IrisAssetRef[] = [];
  existingIocs: IrisIocRef[] = [];
  existingEvents: IrisEventRef[] = [];
  existingTasks: IrisTaskRef[] = [];
  dirs: IrisDirRef[] = [];
  deletedDirs: number[] = [];
  summary?: string;
  pinged = false;
  private seq = 100;

  async ping() {
    this.pinged = true;
  }
  async findCaseByName(name: string) {
    return this.cases.find((c) => c.caseName === name) ?? null;
  }
  async createCase(body: IrisCaseCreate) {
    const ref = { caseId: 1, caseName: body.case_name };
    this.cases.push(ref);
    return ref;
  }
  async setSummary(_cid: number, md: string) {
    this.summary = md;
  }
  async iocTypeMap() {
    return IOC_TYPES;
  }
  async assetTypeMap() {
    return ASSET_TYPES;
  }
  async eventCategoryMap() {
    return CATEGORY_MAP;
  }
  async taskStatusMap() {
    return STATUS_MAP;
  }
  async listAssets() {
    return this.existingAssets;
  }
  async addAsset(_cid: number, body: IrisAssetBody) {
    this.addedAssets.push(body);
    return this.seq++;
  }
  async listIocs() {
    return this.existingIocs;
  }
  async addIoc(_cid: number, body: IrisIocBody) {
    this.addedIocs.push(body);
    return this.seq++;
  }
  async listEvents() {
    return this.existingEvents;
  }
  async addEvent(_cid: number, body: IrisEventBody) {
    this.addedEvents.push(body);
    return this.seq++;
  }
  async listTasks() {
    return this.existingTasks;
  }
  async addTask(_cid: number, body: IrisTaskBody) {
    this.addedTasks.push(body);
    return this.seq++;
  }
  async listDirectories() {
    return this.dirs;
  }
  async addDirectory(_cid: number, name: string) {
    const d = { id: this.seq++, name };
    this.dirs.push(d);
    return d.id;
  }
  async deleteDirectory(_cid: number, id: number) {
    this.deletedDirs.push(id);
    this.dirs = this.dirs.filter((d) => d.id !== id);
  }
  async addNote(_cid: number, dir: number, title: string) {
    this.addedNotes.push({ dir, title });
    return this.seq++;
  }
}

function sampleState(): InvestigationState {
  return {
    ...emptyState("Case Alpha"),
    iocs: [ioc({ value: "8.8.8.8", type: "ip" }), ioc({ value: "evil.com", type: "domain" })],
    forensicTimeline: [
      event({
        timestamp: "2026-06-04T10:00:00Z",
        description: "logon to DC01",
        asset: "DC01",
        severity: "High",
      }),
    ],
    nextSteps: [
      { id: "s1", priority: "critical", action: "Isolate DC01", rationale: "Active C2", pointer: "DC01" },
    ],
    attackerPath: "phish → exec",
    lastSummary: "Two hosts compromised.",
  };
}

describe("pushCaseToIris", () => {
  it("creates the case when missing and pushes assets, IOCs, timeline, summary and notes", async () => {
    const m = new MockIris();
    const res = await pushCaseToIris(
      m,
      { caseName: "Case Alpha", state: sampleState() },
      { baseUrl: "https://iris.example.org/" },
    );
    expect(m.pinged).toBe(true);
    expect(res.created).toBe(true);
    expect(res.caseId).toBe(1);
    expect(m.summary).toContain("Two hosts compromised.");
    expect(res.iocs.added).toBe(2);
    expect(res.assets.added).toBe(1); // DC01 host derived from the event
    expect(res.timeline.added).toBe(1);
    expect(res.tasks.added).toBe(1); // the one recommended next step → a task
    expect(m.addedTasks[0].task_title).toBe("[critical] Isolate DC01");
    expect(m.addedTasks[0].task_status_id).toBe(1); // "To do"
    expect(m.addedTasks[0].task_assignees_id).toEqual([]);
    expect(res.notes).toBeGreaterThanOrEqual(1); // Attack Path note
    expect(res.caseUrl).toBe("https://iris.example.org/case?cid=1");
  });

  it("dedupes a next-step task that already exists in IRIS (by title)", async () => {
    const m = new MockIris();
    m.existingTasks = [{ id: 9, title: "[critical] Isolate DC01" }];
    const res = await pushCaseToIris(m, { caseName: "Case Alpha", state: sampleState() });
    expect(res.tasks.existing).toBe(1);
    expect(res.tasks.added).toBe(0);
    expect(m.addedTasks).toHaveLength(0);
  });

  it("updates an existing case (matched by name) and dedupes already-present IOCs", async () => {
    const m = new MockIris();
    m.cases.push({ caseId: 42, caseName: "Case Alpha" });
    m.existingIocs = [{ id: 5, value: "8.8.8.8" }]; // already in IRIS
    const res = await pushCaseToIris(m, { caseName: "Case Alpha", state: sampleState() });
    expect(res.created).toBe(false);
    expect(res.caseId).toBe(42);
    expect(res.iocs.existing).toBe(1); // 8.8.8.8 skipped
    expect(res.iocs.added).toBe(1); // only evil.com added
    expect(m.addedIocs.map((b) => b.ioc_value)).toEqual(["evil.com"]);
  });

  it("clean-replaces the managed notes directory on re-push", async () => {
    const m = new MockIris();
    m.dirs.push({ id: 77, name: "DFIR Companion" }); // pre-existing from a prior push
    await pushCaseToIris(m, { caseName: "Case Alpha", state: sampleState() });
    expect(m.deletedDirs).toContain(77); // old dir removed before re-adding
    expect(m.dirs.some((d) => d.name === "DFIR Companion")).toBe(true);
  });

  it("records a warning and skips an IOC with no mappable IRIS type", async () => {
    const m = new MockIris();
    const state = { ...emptyState("Case Beta"), iocs: [ioc({ value: "mystery", type: "other" })] };
    const res = await pushCaseToIris(m, { caseName: "Case Beta", state });
    expect(res.iocs.skipped).toBe(1);
    expect(res.iocs.added).toBe(0);
    expect(res.warnings.some((w) => w.includes("mystery"))).toBe(true);
  });

  it("pushes PLAYBOOK tasks (status-aware) instead of next steps when provided", async () => {
    const m = new MockIris();
    const now = "2026-06-10T00:00:00.000Z";
    const playbookTasks = [
      {
        id: "next_step:s1",
        title: "Isolate DC01",
        description: "Active C2",
        status: "in_progress" as const,
        priority: "critical" as const,
        source: "next_step" as const,
        sourceKey: "next_step:s1",
        order: 0,
        createdAt: now,
        updatedAt: now,
        assignee: "ana",
      },
      {
        id: "custom:1",
        title: "Notify client",
        description: "",
        status: "done" as const,
        priority: "high" as const,
        source: "custom" as const,
        order: 1,
        createdAt: now,
        updatedAt: now,
      },
    ];
    const res = await pushCaseToIris(m, { caseName: "Case Alpha", state: sampleState(), playbookTasks });
    expect(res.tasks.added).toBe(2); // playbook tasks, not the 1 next step
    expect(m.addedTasks.map((t) => t.task_title)).toEqual([
      "[critical] Isolate DC01",
      "[high] Notify client",
    ]);
    expect(m.addedTasks[0].task_status_id).toBe(2); // in_progress → "in progress"
    expect(m.addedTasks[1].task_status_id).toBe(4); // done → "done"
    expect(String(m.addedTasks[0].task_description)).toContain("Assignee: ana");
  });

  it("dedupes a playbook task derived from a next step against an existing IRIS task (same title)", async () => {
    const m = new MockIris();
    const now = "2026-06-10T00:00:00.000Z";
    m.existingTasks = [{ id: 9, title: "[critical] Isolate DC01" }];
    const playbookTasks = [
      {
        id: "next_step:s1",
        title: "Isolate DC01",
        description: "",
        status: "todo" as const,
        priority: "critical" as const,
        source: "next_step" as const,
        sourceKey: "next_step:s1",
        order: 0,
        createdAt: now,
        updatedAt: now,
      },
    ];
    const res = await pushCaseToIris(m, { caseName: "Case Alpha", state: sampleState(), playbookTasks });
    expect(res.tasks.existing).toBe(1);
    expect(res.tasks.added).toBe(0);
  });
});

// ---- import fetch orchestrator (issue #88) ---------------------------------

import {
  fetchIrisCase,
  IrisImportError,
  type IrisImportClientLike,
} from "../../src/integrations/iris/irisImportFetch.js";

class MockImportIris implements IrisImportClientLike {
  pinged = false;
  cases: IrisCaseRef[] = [{ caseId: 7, caseName: "Ransomware FS01" }];
  assets: Array<Record<string, unknown>> = [{ asset_id: 1, asset_name: "DC01" }];
  iocs: Array<Record<string, unknown>> = [{ ioc_id: 1, ioc_value: "8.8.8.8", ioc_type: "ip-dst" }];
  timeline: Array<Record<string, unknown>> = [
    { event_id: 1, event_title: "logon", event_date: "2026-06-04T10:00:00" },
  ];
  requestedCid?: number;
  listCasesCalled = false;

  async ping() {
    this.pinged = true;
  }
  async findCaseByName(name: string) {
    return this.cases.find((c) => c.caseName === name) ?? null;
  }
  async listCases() {
    this.listCasesCalled = true;
    return this.cases;
  }
  async getRawAssets(cid: number) {
    this.requestedCid = cid;
    return this.assets;
  }
  async getRawIocs(_cid: number) {
    return this.iocs;
  }
  async getRawTimeline(_cid: number) {
    return this.timeline;
  }
}

describe("fetchIrisCase", () => {
  it("resolves a case by name and fetches the three evidence sections", async () => {
    const m = new MockImportIris();
    const data = await fetchIrisCase(m, { caseName: "Ransomware FS01" });
    expect(m.pinged).toBe(true);
    expect(data.irisCaseId).toBe(7);
    expect(data.caseName).toBe("Ransomware FS01");
    expect(m.requestedCid).toBe(7);
    expect(data.assets).toHaveLength(1);
    expect(data.iocs).toHaveLength(1);
    expect(data.timeline).toHaveLength(1);
  });

  it("resolves a display name from the case list when given a numeric cid", async () => {
    const m = new MockImportIris();
    const data = await fetchIrisCase(m, { irisCaseId: 7 });
    expect(m.listCasesCalled).toBe(true);
    expect(data.caseName).toBe("Ransomware FS01");
    expect(data.irisCaseId).toBe(7);
  });

  it("falls back to a synthetic name when the cid is not in the case list", async () => {
    const m = new MockImportIris();
    const data = await fetchIrisCase(m, { irisCaseId: 99 });
    expect(data.caseName).toBe("IRIS case #99");
  });

  it("throws when the named case does not exist", async () => {
    const m = new MockImportIris();
    await expect(fetchIrisCase(m, { caseName: "Nope" })).rejects.toBeInstanceOf(IrisImportError);
  });

  it("throws when neither a case id nor a name is given", async () => {
    const m = new MockImportIris();
    await expect(fetchIrisCase(m, {})).rejects.toBeInstanceOf(IrisImportError);
  });
});

// ---- IrisClient HTTP layer (locks the REST endpoint paths) -----------------

import { IrisApiError, IrisClient } from "../../src/integrations/iris/irisClient.js";
import { RESPONSE_SIZE_LIMITS, ResponseTooLargeError } from "../../src/providers/boundedResponse.js";

function fakeFetch(payload: unknown, urls: string[]): typeof fetch {
  return (async (url: string) => {
    if (!/\/versions$/.test(String(url))) urls.push(String(url)); // the version question comes first
    return new Response(JSON.stringify({ status: "success", data: payload }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }) as unknown as typeof fetch;
}

describe("IrisClient read endpoints", () => {
  it("lists the timeline via /case/timeline/events/list/filter/0 (NOT the bare /events, which 404s)", async () => {
    const urls: string[] = [];
    const client = new IrisClient({
      baseUrl: "https://iris.test",
      apiKey: "k",
      fetchFn: fakeFetch({ timeline: [{ event_id: 1 }] }, urls),
    });
    const rows = await client.getRawTimeline(7);
    expect(rows).toHaveLength(1);
    expect(urls[0]).toBe("https://iris.test/case/timeline/events/list/filter/0?cid=7");
  });

  it("listEvents uses the same filter/0 endpoint", async () => {
    const urls: string[] = [];
    const client = new IrisClient({
      baseUrl: "https://iris.test",
      apiKey: "k",
      fetchFn: fakeFetch({ timeline: [{ event_id: 9, event_title: "t", event_date: "d" }] }, urls),
    });
    await client.listEvents(7);
    expect(urls[0]).toContain("/case/timeline/events/list/filter/0");
  });

  it("lists cases / assets / iocs at their documented paths", async () => {
    const urls: string[] = [];
    const client = new IrisClient({
      baseUrl: "https://iris.test",
      apiKey: "k",
      fetchFn: fakeFetch({ cases: [{ case_id: 3, case_name: "x" }] }, urls),
    });
    await client.listCases();
    await client.getRawAssets(7);
    await client.getRawIocs(7);
    expect(urls[0]).toContain("/manage/cases/list");
    expect(urls[1]).toBe("https://iris.test/case/assets/list?cid=7");
    expect(urls[2]).toBe("https://iris.test/case/ioc/list?cid=7");
  });
});

describe("IrisClient.findCaseByName", () => {
  it("returns null when no case matches exactly — does NOT fall back to the first result", async () => {
    const urls: string[] = [];
    const client = new IrisClient({
      baseUrl: "https://iris.test",
      apiKey: "k",
      fetchFn: fakeFetch(
        {
          cases: [
            { case_id: 1, case_name: "Case #1" },
            { case_id: 2, case_name: "Other Case" },
          ],
        },
        urls,
      ),
    });
    const found = await client.findCaseByName("acme-breach-2026");
    expect(found).toBeNull();
  });

  it("returns the exact case-insensitive match when one exists", async () => {
    const urls: string[] = [];
    const client = new IrisClient({
      baseUrl: "https://iris.test",
      apiKey: "k",
      fetchFn: fakeFetch(
        {
          cases: [
            { case_id: 1, case_name: "Case #1" },
            { case_id: 2, case_name: "Acme-Breach-2026" },
          ],
        },
        urls,
      ),
    });
    const found = await client.findCaseByName("acme-breach-2026");
    expect(found).toEqual({ caseId: 2, caseName: "Acme-Breach-2026" });
  });
});

describe("#1266 -- irisMap.mapIoc says client-reported first, on both description branches", () => {
  const NO_EVENTS = new Map<string, ForensicEvent>();
  it("plain branch: the Observed-by line is preceded by the client-reported line, and the tag is added", () => {
    const body = mapIoc(
      ioc({ value: "8.8.8.8", type: "ip", provenance: "client-reported" }),
      IOC_TYPES,
      NO_EVENTS,
    )!;
    expect(String(body.ioc_description).startsWith("Client-reported:")).toBe(true);
    expect(body.ioc_description).toContain("Observed by DFIR Companion");
    expect(String(body.ioc_tags).split(",")).toContain("client-reported");
  });
  it("enrichment branch: still says client-reported first", () => {
    const body = mapIoc(
      ioc({
        value: "8.8.8.8",
        type: "ip",
        provenance: "client-reported",
        enrichments: [{ source: "VirusTotal", verdict: "malicious", score: "5/70", fetchedAt: "t" }],
      }),
      IOC_TYPES,
      NO_EVENTS,
    )!;
    expect(String(body.ioc_description).startsWith("Client-reported:")).toBe(true);
    expect(body.ioc_description).toContain("Threat intel:");
  });
  it("an unmarked IOC's body is unchanged", () => {
    const body = mapIoc(ioc({ value: "8.8.8.8", type: "ip" }), IOC_TYPES, NO_EVENTS)!;
    expect(body.ioc_description).not.toContain("Client-reported");
    expect(String(body.ioc_tags)).not.toContain("client-reported");
    expect(body.ioc_description).not.toContain("Mentioned");
    expect(String(body.ioc_tags).split(",")).not.toContain("mentioned");
  });
});

// #1471 finding 6. A value read out of free text (#1461 network, #1459 hash) said "Observed by
// DFIR Companion" — the exact claim the provenance denies. The mentioned line leads, the tag is
// added, and the plain-branch sentence says "Mentioned in free text" instead of "Observed by".
describe("#1471 -- irisMap.mapIoc says mentioned first, and never 'Observed by' for it", () => {
  const NO_EVENTS = new Map<string, ForensicEvent>();
  it("plain branch: the mentioned line leads, the Observed-by sentence is gone, the tag is added", () => {
    const body = mapIoc(
      ioc({ value: "91.191.209.46", type: "ip", provenance: "mentioned" }),
      IOC_TYPES,
      NO_EVENTS,
    )!;
    expect(String(body.ioc_description).startsWith(MENTIONED_LINE)).toBe(true);
    expect(body.ioc_description).not.toContain("Observed by");
    expect(body.ioc_description).toContain("Mentioned in free text (first seen");
    expect(String(body.ioc_tags).split(",")).toContain("mentioned");
    expect(String(body.ioc_tags).split(",")).not.toContain("client-reported");
  });
  it("enrichment branch: the mentioned line still leads the intel block", () => {
    const body = mapIoc(
      ioc({
        value: "c".repeat(64),
        type: "hash",
        provenance: "mentioned",
        enrichments: [{ source: "VirusTotal", verdict: "malicious", score: "5/70", fetchedAt: "t" }],
      }),
      IOC_TYPES,
      NO_EVENTS,
    )!;
    expect(String(body.ioc_description).startsWith(MENTIONED_LINE)).toBe(true);
    expect(body.ioc_description).toContain("Threat intel:");
    expect(body.ioc_description).not.toContain("Observed by");
  });
});

describe("IrisClient network failure", () => {
  const failing = (cause: Error) =>
    new IrisClient({
      baseUrl: "https://iris.example.org",
      apiKey: "word-like-iris-key",
      fetchFn: async () => {
        throw new TypeError("fetch failed", { cause });
      },
    });
  const errorOf = (c: IrisClient) =>
    c.ping().then(
      () => null,
      (e: Error) => e,
    );

  it("keeps the cause under 'fetch failed', as Timesketch does", async () => {
    const cause = Object.assign(new Error("connect ECONNREFUSED 192.0.2.5:443"), { code: "ECONNREFUSED" });
    const err = await errorOf(failing(cause));
    expect(err?.message).toBe(
      "IRIS request failed: fetch failed -> connect ECONNREFUSED 192.0.2.5:443 (ECONNREFUSED)",
    );
  });

  it("names the set's CA bundle for a rejected certificate", async () => {
    const cause = Object.assign(new Error("self-signed certificate"), {
      code: "DEPTH_ZERO_SELF_SIGNED_CERT",
    });
    const err = await errorOf(failing(cause));
    expect(err?.message).toContain("DEPTH_ZERO_SELF_SIGNED_CERT");
    expect(err?.message).toContain("Set the CA bundle for IRIS in this server set (Settings → Server sets)");
    expect(err?.message).not.toContain("word-like-iris-key");
  });
});

// #3900 — a 200 login/proxy/maintenance page is never an empty success.
describe("IrisClient on a 200 HTML page (#3900)", () => {
  const html = () =>
    new Response("<html>Sign in</html>", { status: 200, headers: { "content-type": "text/html" } });
  const client = (fetchFn: (url: string) => Promise<Response>) =>
    new IrisClient({
      baseUrl: "https://iris.test",
      apiKey: "k",
      fetchFn: fetchFn as unknown as typeof fetch,
    });
  const ok = (data: unknown) =>
    new Response(JSON.stringify({ status: "success", data }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });

  it("ping() rejects with an IrisApiError of kind http", async () => {
    const err = await client(async () => html())
      .ping()
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(IrisApiError);
    expect((err as IrisApiError).kind).toBe("http");
    expect((err as Error).message).toMatch(/invalid JSON from IRIS.*retry once IRIS is healthy/);
  });

  it("createCase rejects and never returns a NaN case id", async () => {
    const body = {
      case_name: "c",
      case_description: "",
      case_customer: 1,
      classification_id: 1,
      case_soc_id: "",
    };
    await expect(client(async () => html()).createCase(body)).rejects.toBeInstanceOf(IrisApiError);
    await expect(client(async () => ok({})).createCase(body)).rejects.toThrow(/no case id/);
  });

  it("the push surfaces the IRIS error, not a raw 'is not iterable' TypeError", async () => {
    const fetchFn = async (url: string) => {
      const u = String(url);
      if (u.includes("/api/ping")) return ok({});
      if (u.includes("/manage/cases/filter")) return ok({ cases: [] });
      return html();
    };
    const err = (await pushCaseToIris(client(fetchFn), {
      caseName: "Case Alpha",
      state: sampleState(),
    }).catch((e: unknown) => e)) as Error;
    expect(err).toBeInstanceOf(IrisApiError);
    expect(err.message).not.toContain("is not iterable");
  });

  it("type maps on a success envelope with an object data return an empty map", async () => {
    const c = client(async () => ok({ unexpected: true }));
    expect((await c.iocTypeMap()).size).toBe(0);
    expect((await c.assetTypeMap()).size).toBe(0);
    expect((await c.eventCategoryMap()).size).toBe(0);
    expect((await c.taskStatusMap()).size).toBe(0);
  });

  it("an empty 200 body still resolves", async () => {
    await expect(client(async () => new Response("", { status: 200 })).ping()).resolves.toBeUndefined();
  });

  it("a too-large 200 body still throws ResponseTooLargeError", async () => {
    const big = "x".repeat(RESPONSE_SIZE_LIMITS.json + 1);
    await expect(client(async () => new Response(big, { status: 200 })).ping()).rejects.toBeInstanceOf(
      ResponseTooLargeError,
    );
  });
});
