import { describe, it, expect } from "vitest";
import { backfillHighSeverityFindings } from "../../src/analysis/highSeverityFindings.js";
import { carryUnshownFindings } from "../../src/analysis/ai/synthesisUnshownCarry.js";
import { foldSynthesisDelta, type DeltaFoldContext } from "../../src/analysis/ai/synthesisMerge.js";
import { applyFalsePositive, type FalsePositiveMarker } from "../../src/analysis/falsePositive.js";
import { createAnonymizer, deriveKnownEntities } from "../../src/analysis/anonymize.js";
import { redactedExportPolicy } from "../../src/analysis/redactedExport.js";
import { deltaSchema } from "../../src/analysis/responseSchema.js";
import { mergeDelta } from "../../src/analysis/stateMerge.js";
import { groundAndScoreFindings } from "../../src/analysis/findingGrounding.js";
import { AUTO_FINDING_REASON_LEAD } from "../../src/analysis/ruleFindingReasons.js";
import { findingsCsv } from "../../src/reports/csv.js";
import { renderInteractiveHtmlReport } from "../../src/reports/interactiveHtml.js";
import { renderMarkdownReport } from "../../src/reports/markdown.js";
import {
  emptyState,
  type Finding,
  type ForensicEvent,
  type InvestigationState,
} from "../../src/analysis/stateTypes.js";

// #4169: one attacker action leaves several differently worded rows. They are one automatic finding
// per host, actor, technique and episode, and the findings a case already has do not move.

const NTDS = "T1003.003";
const SID_A = "S-1-5-21-1000000001-1000000002-1000000003-1104";
const SID_B = "S-1-5-21-1000000001-1000000002-1000000003-1105";
const at = (minutes: number): string => new Date(Date.UTC(2026, 0, 10, 8, minutes)).toISOString();

interface Row extends Partial<ForensicEvent> {
  id: string;
  by?: string;
  minute?: number;
}

function row({ by, minute = 0, ...over }: Row): ForensicEvent {
  return {
    timestamp: at(minute),
    description: `Row ${over.id}`,
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "DC-ALPHA",
    ...(by
      ? ({
          canonical: { event: { category: "process", type: "start" }, actor: { kind: "account", name: by } },
        } as Partial<ForensicEvent>)
      : {}),
    ...over,
  };
}

const WORDINGS = [
  "Backup utility started with a snapshot option",
  "Volume snapshot created",
  "Directory database copied to a staging folder",
  "Registry key written by the backup utility",
  "System hive saved to a file",
  "Archive of the staging folder created",
  "Database file opened from a snapshot device",
  "Snapshot service changed state",
  "Staging folder read over the network",
];
const dump = (prefix: string, over: Omit<Row, "id"> = {}): ForensicEvent[] =>
  WORDINGS.map((description, i) =>
    row({
      id: `${prefix}${i}`,
      description,
      mitreTechniques: [NTDS],
      by: "CORP\\svc-demo",
      ...over,
      minute: (over.minute ?? 0) + i,
    }),
  );

const state = (events: ForensicEvent[]): InvestigationState => ({
  ...emptyState("c1"),
  forensicTimeline: events,
});

/** One synthesis: findings and links start empty, as the fold leaves them, and `prior` is the last run. */
function run(
  events: ForensicEvent[],
  prior?: InvestigationState,
  covered: string[] = [],
  marked: string[] = [],
) {
  const unlinked = events.map((e) => ({ ...e, relatedFindingIds: covered.includes(e.id) ? ["f1"] : [] }));
  const out = backfillHighSeverityFindings(
    state(unlinked),
    new Set(events.map((e) => e.id)),
    "2026-01-11T00:00:00.000Z",
    new Map((prior?.findings ?? []).map((f) => [f.id, f] as const)),
    new Set(marked),
  );
  return withCitations(out);
}

/** Grounding stores the linked rows on each finding; the next run reads them from there. */
function withCitations(s: InvestigationState): InvestigationState {
  return {
    ...s,
    findings: s.findings.map((f) => ({ ...f, relatedEventIds: rowsOf(s, f.id) })),
  };
}

const rowsOf = (s: InvestigationState, findingId: string): string[] =>
  s.forensicTimeline.filter((e) => e.relatedFindingIds.includes(findingId)).map((e) => e.id);
const shape = (s: InvestigationState): string[] =>
  s.findings.map((f) => `${f.id}|${f.title}|${rowsOf(s, f.id).join(",")}`);
const ownerOf = (s: InvestigationState, id: string): string[] =>
  s.forensicTimeline.find((e) => e.id === id)!.relatedFindingIds;
const patched = (s: InvestigationState, id: string, change: Partial<Finding>): InvestigationState => ({
  ...s,
  findings: s.findings.map((f) => (f.id === id ? { ...f, ...change } : f)),
});

/** A finding an earlier version made: one per wording, whatever the host, actor and time. */
function priorFinding(id: string, title: string, eventIds: string[], over: Partial<Finding> = {}): Finding {
  return {
    id,
    severity: "High",
    confidence: 100,
    confidenceReason: `${AUTO_FINDING_REASON_LEAD} High event — a graded artifact row is treated as a confirmed finding.`,
    title,
    description: title,
    relatedIocs: [],
    mitreTechniques: [],
    sourceScreenshots: [],
    relatedEventIds: eventIds,
    firstSeen: at(0),
    lastUpdated: at(0),
    status: "open",
    ...over,
  };
}
const priorState = (...findings: Finding[]): InvestigationState => ({ ...emptyState("c1"), findings });

const markedTitle = (title: string): FalsePositiveMarker => ({
  id: `finding:${title}`,
  kind: "finding",
  ref: title,
  reason: "authorized-test",
  note: "",
  markedAt: at(0),
  markedBy: "anonymous",
});

describe("automatic findings per host, technique and episode (#4169)", () => {
  it("makes one finding of nine differently worded rows and lists them", () => {
    const out = run(dump("e"));
    expect(out.findings).toHaveLength(1);
    const [f] = out.findings;
    expect(f.id).toBe("f-auto-e0");
    expect(f.title).toBe("OS Credential Dumping: NTDS on DC-ALPHA by CORP\\svc-demo, from 2026-01-10 08:00");
    for (const w of WORDINGS) expect(f.description).toContain(w);
    expect(f.description).toContain("svc-demo");
    expect(rowsOf(out, f.id)).toHaveLength(9);
  });

  it("gives a second host its own finding", () => {
    const out = run([...dump("a"), ...dump("b", { asset: "DC-BETA" })]);
    expect(out.findings.map((f) => f.title)).toEqual([
      expect.stringContaining("on DC-ALPHA"),
      expect.stringContaining("on DC-BETA"),
    ]);
  });

  it("gives the same technique two hours later its own finding", () => {
    const out = run([...dump("a"), ...dump("b", { minute: 120 })]);
    expect(out.findings.map((f) => f.id)).toEqual(["f-auto-a0", "f-auto-b0"]);
  });

  it("ends an episode after more than 30 quiet minutes, also for one wording", () => {
    const same = (id: string, minute: number) => row({ id, minute, description: "Volume snapshot created" });
    expect(run([same("a", 0), same("b", 30), same("c", 60)]).findings).toHaveLength(1);
    expect(run([same("a", 0), same("b", 31)]).findings).toHaveLength(2);
  });

  it("never joins two named actors, and their titles differ", () => {
    const text = "Run command started on a virtual machine";
    const out = run([
      row({ id: "a", description: text, by: "admin@example.com" }),
      row({ id: "b", description: text, by: "intruder@example.com" }),
    ]);
    expect(out.findings.map((f) => f.title)).toEqual([
      text,
      `${text} on DC-ALPHA by intruder@example.com, from 2026-01-10 08:00`,
    ]);
  });

  // #4212: a PowerShell record holds a SID and often no name.
  it("reads a SID as the actor when no name is recorded, and SYSTEM's as SYSTEM", () => {
    const text = "Volume snapshot created";
    const ran = (id: string, sid: string, over: Omit<Row, "id"> = {}): ForensicEvent => {
      const base = row({ id, description: text, ...over });
      return {
        ...base,
        canonical: { ...base.canonical, account: { id: sid } } as ForensicEvent["canonical"],
      };
    };
    const two = run([ran("a", SID_A), ran("b", SID_B)]);
    expect(two.findings.map((f) => f.title)).toEqual([
      text,
      `${text} on DC-ALPHA by ${SID_B}, from 2026-01-10 08:00`,
    ]);
    expect(
      run([ran("a", "S-1-5-18"), row({ id: "b", description: text, by: "NT AUTHORITY\\SYSTEM" })]).findings,
    ).toHaveLength(1);
    expect(
      run([ran("a", SID_A, { by: "CORP\\demo-a" }), row({ id: "b", description: text, by: "demo-a" })])
        .findings,
    ).toHaveLength(1);
    // A cloud principal's or a Linux user's account id is not read as an actor.
    for (const [x, y] of [
      ["00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"],
      ["1000", "1001"],
    ])
      expect(run([ran("a", x), ran("b", y)]).findings).toHaveLength(1);
  });

  it("writes a SID only in the form that the anonymiser masks", () => {
    const text = "Volume snapshot created";
    const title = (sid: string): string => {
      const ran = (id: string, who: string): ForensicEvent => ({
        ...row({ id, description: text }),
        canonical: { account: { id: who } } as ForensicEvent["canonical"],
      });
      return run([ran("a", SID_A), ran("b", sid)]).findings[1].title;
    };
    const mask = createAnonymizer(redactedExportPolicy(), deriveKnownEntities(state([])));
    // The second is the form of a user on an Entra-joined computer (#4234).
    for (const sid of [SID_B, "S-1-12-1-1000000001-1000000002-1000000003-1000000004"]) {
      expect(title(sid)).toContain(sid);
      expect(mask.apply(title(sid))).not.toContain("S-1-");
    }
    expect(title("S-1-5-82-1000000001-1000000002-1000000003-1000000004-1000000005")).not.toContain("S-1-");
  });

  // #4234: a process start names the account and its SID, a script block record only the SID.
  describe("one person, recorded by name on one row and by SID on another", () => {
    const person = (id: string, sid: string, name?: string, over: Omit<Row, "id"> = {}): ForensicEvent => ({
      ...row({
        id,
        description: name ? "Shadow copy tool started" : "Script block read a snapshot",
        ...over,
      }),
      mitreTechniques: [NTDS],
      canonical: {
        event: { category: "process", type: "start" },
        ...(name ? { actor: { kind: "account", name } } : {}),
        account: { id: sid, ...(name ? { name } : {}) },
      } as ForensicEvent["canonical"],
    });
    const started = person("a", SID_A, "CORP\\demo-a");
    const script = person("b", SID_A, undefined, { minute: 2 });
    /** A Sysmon process start: a name and no SID. */
    const sysmon = row({
      id: "c",
      description: "Copy tool started",
      mitreTechniques: [NTDS],
      by: "CORP\\demo-a",
      minute: 3,
    });

    it("is one finding that names the account", () => {
      for (const events of [
        [started, script],
        [started, script, sysmon],
      ]) {
        const out = run(events);
        expect(out.findings.map((f) => f.title)).toEqual([
          "OS Credential Dumping: NTDS on DC-ALPHA by CORP\\demo-a, from 2026-01-10 08:00",
        ]);
        expect(shape(run(events, out))).toEqual(shape(out));
      }
    });

    it("stays two findings for two people", () => {
      const other = person("d", SID_B, undefined, { minute: 2 });
      expect(run([started, other]).findings).toHaveLength(2);
      expect(run([started, person("e", SID_B, "CORP\\demo-b"), script, other]).findings).toHaveLength(2);
    });

    it("stays two findings when no row records the name with the SID", () => {
      expect(run([script, sysmon]).findings).toHaveLength(2);
    });

    it("gives a local administrator on two hosts one finding per host", () => {
      const on = (asset: string, sid: string, key: string) => [
        person(`${key}1`, sid, `${asset}\\administrator`, { asset }),
        person(`${key}2`, sid, undefined, { asset, minute: 2 }),
      ];
      const out = run([...on("SRV-DEMO", SID_A, "a"), ...on("SRV-TEST", SID_B, "b")]);
      expect(out.findings.map((f) => rowsOf(out, f.id))).toEqual([
        ["a1", "a2"],
        ["b1", "b2"],
      ]);
    });

    it("keeps the id and the rows of a finding the case already has", () => {
      const prior = priorState(priorFinding("f-auto-b", "Kept title", ["a", "b"]));
      const out = run([started, script, sysmon], prior);
      expect(shape(out)).toEqual(["f-auto-b|Kept title|a,b,c"]);
    });
  });

  it("joins a row with no recorded actor to the only named actor, and says so", () => {
    const loose = row({ id: "x", description: "Shadow device read", mitreTechniques: [NTDS], minute: 4 });
    const one = run([...dump("a"), loose]);
    expect(one.findings).toHaveLength(1);
    expect(one.findings[0].description).toContain("actor not recorded on 1 row");

    const two = run([...dump("a"), ...dump("b", { by: "CORP\\other-demo" }), loose]);
    expect(two.findings).toHaveLength(3);
    expect(ownerOf(two, "x")).toEqual(["f-auto-x"]);
  });

  it("does not join different texts that share only a broad technique", () => {
    for (const technique of ["T1190", "T1059", "T1059.001"]) {
      const out = run([
        row({ id: "a", description: "Injection string in a request", mitreTechniques: [technique] }),
        row({ id: "b", description: "Tool written by the web server", mitreTechniques: [technique] }),
      ]);
      expect(out.findings).toHaveLength(2);
    }
  });

  it("reads a machine's own account as SYSTEM on that machine only", () => {
    const text = "Service binary replaced";
    const own = run([
      row({ id: "a", description: text, by: "NT AUTHORITY\\SYSTEM" }),
      row({ id: "b", description: text, by: "CORP\\DC-ALPHA$", asset: "dc-alpha.corp.example.com" }),
    ]);
    expect(own.findings).toHaveLength(1);
    const other = run([
      row({ id: "a", description: text, by: "NT AUTHORITY\\SYSTEM" }),
      row({ id: "b", description: text, by: "CORP\\DC-BETA$" }),
    ]);
    expect(other.findings).toHaveLength(2);
  });

  it("does not read a source address as an actor", () => {
    const text = "Remote share opened";
    const from = (id: string, address: string): ForensicEvent => ({
      ...row({ id, description: text }),
      canonical: {
        event: { category: "network", type: "connection" },
        actor: { kind: "network", address, name: address },
      } as ForensicEvent["canonical"],
    });
    expect(run([from("a", "192.0.2.10"), from("b", "192.0.2.11")]).findings).toHaveLength(1);
  });

  it("groups rows with no host and no actor by wording, whatever the time", () => {
    const out = run([
      row({ id: "a", asset: undefined, description: "Principal added", minute: 0 }),
      row({ id: "b", asset: undefined, description: "Principal added", minute: 600 }),
      row({ id: "c", asset: undefined, description: "Principal removed", mitreTechniques: [NTDS] }),
      row({ id: "d", asset: undefined, description: "Principal changed", mitreTechniques: [NTDS] }),
    ]);
    expect(out.findings.map((f) => f.id)).toEqual(["f-auto-a", "f-auto-c", "f-auto-d"]);
  });

  it("keeps rows with an unreadable time out of a timed episode", () => {
    const out = run([
      ...dump("a"),
      row({ id: "x", description: WORDINGS[0], mitreTechniques: [NTDS], by: "svc-demo", timestamp: "" }),
      row({ id: "y", description: WORDINGS[0], mitreTechniques: [NTDS], by: "svc-demo", timestamp: "soon" }),
    ]);
    expect(out.findings.map((f) => f.id)).toEqual(["f-auto-a0", "f-auto-x"]);
    expect(ownerOf(out, "y")).toEqual(["f-auto-x"]);
  });

  it("links every eligible row to one finding and leaves Medium rows alone", () => {
    const events = [
      ...dump("a"),
      ...dump("b", { by: undefined }),
      ...dump("c", { asset: undefined, by: undefined }),
      row({ id: "m", severity: "Medium", mitreTechniques: [NTDS] }),
    ];
    const out = run(events);
    for (const e of out.forensicTimeline)
      expect(e.relatedFindingIds, e.id).toHaveLength(e.id === "m" ? 0 : 1);
  });

  it("does not overflow on a very large group", () => {
    const many = Array.from({ length: 150_000 }, (_, i) =>
      row({ id: `e${i}`, description: `Wording ${i % 2}`, mitreTechniques: [NTDS], by: "svc-demo" }),
    );
    expect(run(many).findings).toHaveLength(1);
  }, 60_000);
});

describe("automatic findings an existing case already has (#4169)", () => {
  it("is identical on a second run", () => {
    const events = [...dump("a"), ...dump("b", { by: "CORP\\other-demo" }), ...dump("c", { minute: 200 })];
    const first = run(events);
    const second = run(events, first);
    expect(shape(second)).toEqual(shape(first));
    expect(second.findings.map((f) => f.description)).toEqual(first.findings.map((f) => f.description));
  });

  it("keeps one finding per wording where an earlier version made them", () => {
    const events = dump("a");
    const old = priorState(...events.map((e) => priorFinding(`f-auto-${e.id}`, e.description, [e.id])));
    const out = run(events, old);
    expect(out.findings.map((f) => [f.id, f.title])).toEqual(old.findings.map((f) => [f.id, f.title]));
  });

  const mixed = [
    row({ id: "a", description: "Run command started", by: "admin@example.com" }),
    row({ id: "b", description: "Run command started", by: "intruder@example.com", minute: 5 }),
    row({ id: "c", description: "Run command started", by: "admin@example.com", minute: 900 }),
  ];
  const mixedPrior = (over: Partial<Finding> = {}) =>
    priorState(priorFinding("f-auto-a", "Run command started", ["a", "b", "c"], over));

  it("takes another actor's rows out of an open finding that mixed them", () => {
    const out = run(mixed, mixedPrior());
    expect(rowsOf(out, "f-auto-a")).toEqual(["a", "c"]);
    expect(rowsOf(out, "f-auto-b")).toEqual(["b"]);
    expect(out.findings[0].title).toBe("Run command started");
    expect(shape(run(mixed, out))).toEqual(shape(out));
  });

  it("leaves a dismissed finding that mixed actors whole", () => {
    const out = run(mixed, mixedPrior({ status: "dismissed" }));
    expect(out.findings.map((f) => [f.id, f.status])).toEqual([["f-auto-a", "dismissed"]]);
    expect(rowsOf(out, "f-auto-a")).toEqual(["a", "b", "c"]);
  });

  it("keeps the id when the row it names is covered by an AI finding now", () => {
    const out = run(mixed, mixedPrior(), ["a"]);
    expect(rowsOf(out, "f-auto-a")).toEqual(["c"]);
    expect(rowsOf(out, "f-auto-b")).toEqual(["b"]);
  });

  it("changes no id and no title when a later import adds a lower id or another wording", () => {
    const first = run(dump("m"));
    const later = [
      row({ id: "a0", description: "Snapshot mounted", mitreTechniques: [NTDS], by: "svc-demo", minute: 20 }),
      ...dump("m"),
    ];
    const out = run(later, first);
    expect(out.findings.map((f) => [f.id, f.title])).toEqual(first.findings.map((f) => [f.id, f.title]));
    expect(ownerOf(out, "a0")).toEqual(["f-auto-m0"]);
  });

  it("keeps a plain title when a later import brings the same text with a lower id", () => {
    const text = "Run command started";
    const first = run([row({ id: "m", description: text, by: "admin@example.com" })]);
    const out = run(
      [
        row({ id: "a", description: text, by: "other@example.com" }),
        row({ id: "m", description: text, by: "admin@example.com" }),
      ],
      first,
    );
    expect(out.findings.find((f) => f.id === "f-auto-m")?.title).toBe(text);
    expect(out.findings.find((f) => f.id === "f-auto-a")?.title).toContain("by other@example.com");
  });

  it("does not keep a title a model wrote", () => {
    const events = [row({ id: "a", description: "Volume snapshot created" })];
    const old = priorState(
      priorFinding("f-auto-a", "A model's words", ["a"], { confidenceReason: "Strong." }),
    );
    expect(run(events, old).findings[0].title).toBe("Volume snapshot created");
  });

  it("does not put old findings back when more exist than the model was shown", () => {
    const events = Array.from({ length: 200 }, (_, i) =>
      row({ id: `e${i}`, description: `Wording ${i}`, mitreTechniques: [NTDS], by: "svc-demo" }),
    );
    const old: InvestigationState = {
      ...priorState(...events.map((e) => priorFinding(`f-auto-${e.id}`, e.description, [e.id]))),
      forensicTimeline: events,
    };
    const shown = new Set(old.findings.slice(0, 150).map((f) => f.id));
    const carried = carryUnshownFindings(run(events, old), { prior: old, echoedIds: shown, markers: [] });
    expect(carried.carriedCount).toBe(0);
    for (const e of carried.state.forensicTimeline) expect(e.relatedFindingIds).toHaveLength(1);
  });
});

describe("dismissed automatic findings (#4169)", () => {
  const dismissed = (): InvestigationState => patched(run(dump("a")), "f-auto-a0", { status: "dismissed" });
  const added = (over: Row): ForensicEvent[] => [
    ...dump("a"),
    row({ mitreTechniques: [NTDS], by: "svc-demo", minute: 15, ...over }),
  ];

  it("keeps the same rows and a repeat of a wording in the episode dismissed", () => {
    const out = run(added({ id: "n", description: WORDINGS[0] }), dismissed());
    expect(out.findings.map((f) => [f.id, f.status])).toEqual([["f-auto-a0", "dismissed"]]);
    expect(ownerOf(out, "n")).toEqual(["f-auto-a0"]);
  });

  it("opens a finding for a new wording, a Critical row, and a later episode", () => {
    for (const over of [
      { id: "n", description: "Domain controller replication requested" },
      { id: "n", description: WORDINGS[0], severity: "Critical" as const },
      { id: "n", description: WORDINGS[0], minute: 300 },
    ]) {
      const out = run(added(over), dismissed());
      expect(out.findings.find((f) => f.id === "f-auto-a0")?.status).toBe("dismissed");
      expect(out.findings.find((f) => f.id === "f-auto-n")?.status).toBe("open");
    }
  });
});

describe("automatic findings marked false positive (#4169)", () => {
  // The mark leaves the finding open in the case and only filters it from view, so a new act that
  // joined it would never be shown.
  const events = [
    ...dump("a"),
    row({ id: "n", description: "Hive file sent out", mitreTechniques: [NTDS], by: "svc-demo", minute: 15 }),
  ];

  it("does not take a new wording in", () => {
    const out = run(events, run(dump("a")), [], ["f-auto-a0"]);
    expect(ownerOf(out, "n")).toEqual(["f-auto-n"]);
    expect(out.findings.map((f) => f.status)).toEqual(["open", "open"]);
  });

  it("reads the mark in a real synthesis fold", async () => {
    const prior: InvestigationState = { ...run(dump("a")), forensicTimeline: events };
    const marker = markedTitle(prior.findings[0].title);
    const next = await synthesise(prior, events, [marker]);
    expect(applyFalsePositive(next, [marker]).findings.map((f) => f.id)).toContain("f-auto-n");
  });
});

/** One real synthesis fold in which the model returns nothing. */
async function synthesise(
  prior: InvestigationState,
  events: ForensicEvent[],
  markers: FalsePositiveMarker[],
): Promise<InvestigationState> {
  const { next } = await foldSynthesisDelta(
    {
      opts: { stateStore: { load: async () => prior } } as unknown as DeltaFoldContext["opts"],
      mergeWithAliases: async (base, delta, ctx) => mergeDelta(base, delta, ctx),
    },
    {
      caseId: "c1",
      state: prior,
      delta: deltaSchema.parse({
        findings: [],
        iocs: [],
        mitreTechniques: [],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
        summary: "s",
      }),
      markers,
      scopedEvents: events,
      playbookTasks: [],
    },
  );
  return next;
}

describe("a mark on one account's automatic finding (#4170)", () => {
  const text = "Remote command run on a virtual machine";
  const vm = (id: string, by: string, minute: number): ForensicEvent =>
    row({ id, description: text, by, minute, asset: "vm-demo-01" });
  const pair = [vm("a", "CORP\\admin-demo", 0), vm("b", "CORP\\intruder-demo", 5)];
  const shown = (s: InvestigationState, mark: FalsePositiveMarker): string[] =>
    applyFalsePositive(s, [mark]).findings.map((f) => f.id);

  async function markedPair() {
    const first = await synthesise(state(pair), pair, []);
    const [plain, long] = first.findings.map((f) => f.title);
    return { first, plain, long, mark: markedTitle(plain) };
  }

  it("starts from two titles where one contains the other", async () => {
    const { plain, long } = await markedPair();
    expect(plain).toBe(text);
    expect(long).not.toBe(plain);
    expect(long).toContain(plain);
  });

  it("leaves the other account's finding in view, now and after two more syntheses", async () => {
    const { first, mark } = await markedPair();
    expect(shown(first, mark)).toEqual(["f-auto-b"]);
    const second = await synthesise({ ...first, forensicTimeline: pair }, pair, [mark]);
    const third = await synthesise({ ...second, forensicTimeline: pair }, pair, [mark]);
    expect(shown(second, mark)).toEqual(["f-auto-b"]);
    expect(shown(third, mark)).toEqual(["f-auto-b"]);
  });

  it("shows a later row by a third account, and keeps the marked account's episode hidden", async () => {
    const { first, mark } = await markedPair();
    const events = [...pair, vm("c", "CORP\\admin-demo", 10), vm("d", "CORP\\other-demo", 300)];
    const next = await synthesise({ ...first, forensicTimeline: events }, events, [mark]);
    const auto = shown(next, mark).filter((id) => id.startsWith("f-auto-"));
    expect(auto.sort()).toEqual(["f-auto-b", "f-auto-d"]);
  });
});

describe("text of a grouped automatic finding (#4169)", () => {
  it("lists the first twelve actions, targets, addresses and outcomes", () => {
    const events = Array.from({ length: 15 }, (_, i): ForensicEvent => {
      const base = row({ id: `e${String(i).padStart(2, "0")}`, mitreTechniques: ["T1098.001"], minute: i });
      return {
        ...base,
        asset: undefined,
        description: `Credential change ${i} from 203.0.113.7 on app-${i % 2}`,
        srcIp: "203.0.113.7",
        canonical: {
          event: { category: "cloud", type: "change", outcome: i ? "success" : "failure" },
          actor: { kind: "account", name: "intruder@example.com" },
          target: { kind: "cloud_principal", name: `app-${i % 2}` },
        } as ForensicEvent["canonical"],
      };
    });
    const [f] = run(events).findings;
    expect(f.title).toBe(
      "Account Manipulation: Additional Cloud Credentials by intruder@example.com, from 2026-01-10 08:00",
    );
    expect(f.description).toContain("Credential change 11 from");
    expect(f.description).not.toContain("Credential change 12 from");
    expect(f.description).toContain("3 more");
    expect(f.description).toContain("Targets: app-0, app-1.");
    expect(f.description).toContain("Source addresses: 203.0.113.7.");
    expect(f.description).toContain("Outcomes: failure (1 event), success (14 events).");
  });

  it("leads with a row's own words when the technique has no stored name", () => {
    const events = ["Remote desktop session opened.", "Session host started"].map((description, i) =>
      row({ id: `e${i}`, description, mitreTechniques: ["T9999.001"] }),
    );
    expect(run(events).findings.map((f) => f.title)).toEqual([
      "Remote desktop session opened (T9999.001) on DC-ALPHA, from 2026-01-10 08:00",
    ]);
  });

  it("keeps its High grade: it names no address or program its rows do not show", () => {
    const events = dump("e", { asset: "192.0.2.44", srcIp: "192.0.2.45" }).map((e) => ({
      ...e,
      canonical: { ...e.canonical!, target: { kind: "file" as const, name: "C:\\Temp\\unseen.exe" } },
    }));
    const out = run(events);
    const [graded] = groundAndScoreFindings({
      findings: out.findings,
      scopedEvents: out.forensicTimeline,
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(graded.contentMismatch).toBeFalsy();
    expect(graded.severity).toBe("High");
  });

  it("writes no account name that the anonymiser could not mask", () => {
    const text = "Volume snapshot created";
    const titlesFor = (by: string, description = text): string[] =>
      run([
        row({ id: "a", description, by: "admin@example.com" }),
        row({ id: "b", description, by }),
      ]).findings.map((f) => f.title);
    const mask = (title: string, events: ForensicEvent[]): string =>
      createAnonymizer(redactedExportPolicy(), deriveKnownEntities(state(events))).apply(title);

    expect(titlesFor("zorbaq")[1]).toBe(`${text} on DC-ALPHA, from 2026-01-10 08:00`);
    const qualified = titlesFor("CORP\\zorbaq")[1];
    expect(qualified).toContain("by CORP\\zorbaq");
    expect(mask(qualified, [row({ id: "b", description: text })])).not.toMatch(/zorbaq/i);
    expect(titlesFor("zorbaq", "Volume snapshot created by zorbaq")[1]).toContain("DC-ALPHA by zorbaq");
  });

  it("hides only the finding whose full title was marked false positive", () => {
    const out = run([...dump("a"), ...dump("b", { asset: "DC-BETA" }), ...dump("c", { minute: 120 })]);
    const marker = markedTitle(out.findings[0].title);
    const left = applyFalsePositive(out, [marker]).findings.map((f) => f.id);
    expect(left).toEqual(out.findings.slice(1).map((f) => f.id));
  });

  it("escapes row text in the CSV, Markdown and HTML exports", () => {
    const events = [
      row({ id: "a", description: '=HYPERLINK("x") | <img src=x onerror=1>', mitreTechniques: ["T9999"] }),
      row({ id: "b", description: "# heading\n| cell |", mitreTechniques: ["T9999"] }),
    ];
    const out = run(events);
    expect(out.findings).toHaveLength(1);
    expect(findingsCsv(out)).not.toMatch(/(^|,)"?=HYPERLINK/m);
    const md = renderMarkdownReport(out);
    expect(md).toContain("img src=x");
    expect(md).not.toMatch(/(?<!\\)<img src=x/);
    expect(md).not.toMatch(/^\| cell \|/m);
    expect(renderInteractiveHtmlReport(out)).not.toContain("<img src=x");
  });
});
