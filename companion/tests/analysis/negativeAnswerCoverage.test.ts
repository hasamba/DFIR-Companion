import { describe, it, expect } from "vitest";
import { applyNegativeAnswerCoverage } from "../../src/analysis/negativeAnswerCoverage.js";
import { buildCollectionInventory, CLASS_COLLECTION } from "../../src/analysis/collectionInventory.js";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import { ualRowCanonical } from "../../src/analysis/cloudRowCanonical.js";
import {
  emptyState,
  type ForensicEvent,
  type InvestigationQuestion,
  type InvestigationState,
  type NextStep,
  type Severity,
} from "../../src/analysis/stateTypes.js";
import type { VeloHuntJob } from "../../src/analysis/veloHuntStore.js";

const T = "2026-08-26T13:00:00.000Z";
const FILE = CLASS_COLLECTION["file-activity"];
const EXEC = CLASS_COLLECTION.execution;

function ev(id: string, over: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: T,
    description: `row ${id}`,
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...over,
  };
}

const chainsaw = (id: string, host: string, severity: Severity = "Medium"): ForensicEvent =>
  ev(id, { asset: host, sources: ["Chainsaw"], severity, description: `Sigma hit ${id}` });

const mft = (id: string, host: string): ForensicEvent =>
  ev(id, { asset: host, sources: ["Velociraptor"], artifactName: "Windows.NTFS.MFT" });

const WS01_CLIENT = { clientId: "C.1", hostname: "WS01", fqdn: "", os: "windows" };

function job(over: Partial<VeloHuntJob>): VeloHuntJob {
  return {
    bundleId: "b1",
    bundleName: "Bundle",
    artifacts: [],
    huntId: "H.1",
    launchedAt: T,
    waitMinutes: 5,
    collectAt: T,
    status: "imported",
    clientCounts: { scheduled: 2, completed: 2, errors: 0 }, // every scheduled client finished (#1612)
    reachedClients: [WS01_CLIENT], // WS01's flow finished without error (#1625)
    ...over,
  };
}

const impactQ = (over: Partial<InvestigationQuestion> = {}): InvestigationQuestion => ({
  id: "q_impact",
  question: "What was the impact?",
  status: "answered",
  answer: "No confirmed data encryption or destruction was observed.",
  pointer: "",
  ...over,
});

function stateWith(
  events: ForensicEvent[],
  keyQuestions: InvestigationQuestion[],
  nextSteps: NextStep[] = [],
): InvestigationState {
  return { ...emptyState("c1"), forensicTimeline: events, keyQuestions, nextSteps };
}

// INC-2026-005: WS01 holds only Chainsaw rule hits (one High), nothing raw.
const incEvents = (): ForensicEvent[] => [
  chainsaw("e1", "WS01", "High"),
  chainsaw("e2", "WS01"),
  chainsaw("e3", "WS01"),
];

describe("applyNegativeAnswerCoverage — uncovered negative keyQuestion", () => {
  it("INC-2026-005: a 'no encryption observed' answer on detections only becomes partial with one collection step", () => {
    const events = incEvents();
    const state = stateWith(events, [impactQ()]);
    const inv = buildCollectionInventory({ events });
    const out = applyNegativeAnswerCoverage(state, inv);
    const q = out.keyQuestions[0];
    expect(q.status).toBe("partial");
    expect(q.answer.startsWith("No confirmed data encryption or destruction was observed.")).toBe(true);
    expect(q.answer).toMatch(
      /Not settled — file-activity evidence was not collected raw on WS01; collect Windows\.EventLogs\.Evtx \(/,
    );
    expect(q.answer.endsWith(`collect ${FILE.artifact} (${FILE.logSource}).`)).toBe(true);
    expect(q.collect).toMatchObject({ host: "WS01", artifact: FILE.artifact, logSource: FILE.logSource });
    expect(q.collect?.expectedOutcome).toBe("would show whether file-activity activity occurred");
    expect(out.nextSteps).toHaveLength(1);
    const step = out.nextSteps[0];
    expect(step.id).toBe("ns-coverage-q-impact-ws01");
    expect(step.priority).toBe("high");
    expect(step.action).toBe(
      `Collect ${FILE.artifact} (${FILE.logSource}) on WS01 to settle: What was the impact?`,
    );
    expect(step.pointer).toBe(FILE.logSource);
    expect(step.collect).toMatchObject({ host: "WS01", artifact: FILE.artifact, logSource: FILE.logSource });
    expect(step.relatedFindingIds).toEqual([]);
    // inputs untouched
    expect(state.keyQuestions[0].status).toBe("answered");
    expect(state.nextSteps).toHaveLength(0);
  });

  it("keeps a question collect the model already gave", () => {
    const events = incEvents();
    const given = { host: "WS01", artifact: "Windows.Search.FileFinder" };
    const out = applyNegativeAnswerCoverage(
      stateWith(events, [impactQ({ collect: given })]),
      buildCollectionInventory({ events }),
    );
    expect(out.keyQuestions[0].status).toBe("partial");
    expect(out.keyQuestions[0].collect).toEqual(given);
  });

  it("leaves the answer alone when a raw MFT listing covers file activity on the host", () => {
    const events = [...incEvents(), mft("m1", "WS01")];
    const state = stateWith(events, [impactQ()]);
    const out = applyNegativeAnswerCoverage(state, buildCollectionInventory({ events }));
    expect(out.keyQuestions[0]).toEqual(state.keyQuestions[0]);
    expect(out.nextSteps).toHaveLength(0);
  });

  it("counts raw Sysmon collected through Windows.EventLogs.Evtx for the class its record type names", () => {
    const sysmon = ev("s1", {
      asset: "WS01",
      sources: ["Velociraptor"],
      artifactName: "Windows.EventLogs.Evtx",
      sourceRecordId: "evtx:microsoft-windows-sysmon/operational:123",
      canonical: createCanonicalEvent({
        event: { category: "file", type: "creation" },
        time: { observed: T, normalized: T },
        evidence: { rawRecords: [{ source: "test", locator: "row:s1" }] },
        producer: { importer: "test", parserVersion: "1", mappingVersion: "1" },
      }),
    });
    const events = [...incEvents(), sysmon];
    const state = stateWith(events, [impactQ()]);
    const out = applyNegativeAnswerCoverage(state, buildCollectionInventory({ events }));
    expect(out.keyQuestions[0]).toEqual(state.keyQuestions[0]);
    expect(out.nextSteps).toHaveLength(0);
  });

  it("does not take a transcript from a computer called PROXY01 for network evidence (#4202)", () => {
    const events = [
      ev("t1", {
        asset: "PROXY01",
        severity: "High",
        sources: ["PowerShell transcript"],
        artifactName: "PowerShell_transcript.PROXY01.AbCdEf12.20990102030405.txt",
      }),
    ];
    const q = impactQ({
      id: "q_exfil",
      question: "Was data exfiltrated from PROXY01?",
      answer: "No data exfiltration was observed.",
    });
    const out = applyNegativeAnswerCoverage(stateWith(events, [q]), buildCollectionInventory({ events }));
    expect(out.keyQuestions[0].status).toBe("partial");
    expect(out.nextSteps).toHaveLength(1);
    expect(out.nextSteps[0].collect?.host).toBe("PROXY01");
  });

  it("judges the host the question names, not the host that has coverage", () => {
    const events = [mft("m1", "WS01"), chainsaw("c2", "WS02", "High")];
    const q = impactQ({ answer: "No file encryption was observed on ws02." });
    const out = applyNegativeAnswerCoverage(stateWith(events, [q]), buildCollectionInventory({ events }));
    expect(out.keyQuestions[0].status).toBe("partial");
    expect(out.keyQuestions[0].collect?.host).toBe("WS02");
    expect(out.nextSteps[0].collect?.host).toBe("WS02");
    expect(out.nextSteps[0].id).toBe("ns-coverage-q-impact-ws02");
  });

  it("matches a host by its short name when the inventory holds the FQDN", () => {
    const events = [mft("m1", "ws01.corp.example.com"), chainsaw("c2", "ws02.corp.example.com", "High")];
    const q = impactQ({ answer: "No file encryption was observed on WS02." });
    const out = applyNegativeAnswerCoverage(stateWith(events, [q]), buildCollectionInventory({ events }));
    expect(out.keyQuestions[0].collect?.host).toBe("ws02.corp.example.com");
  });

  it("falls back to the hosts of events cited by the question's findings", () => {
    const events = [mft("m1", "WS01"), chainsaw("c2", "WS02"), chainsaw("c3", "WS01", "High")];
    const state: InvestigationState = {
      ...stateWith(events, [impactQ({ relatedFindingIds: ["f1"] })]),
      findings: [
        { id: "f1", severity: "Medium", title: "t", description: "d", relatedEventIds: ["c2"] } as never,
      ],
    };
    const out = applyNegativeAnswerCoverage(state, buildCollectionInventory({ events }));
    expect(out.keyQuestions[0].collect?.host).toBe("WS02");
    expect(out.nextSteps[0].relatedFindingIds).toEqual(["f1"]);
  });

  it("accepts a clean zero-row FLEET-WIDE hunt of a single-record-type artifact as settling the class", () => {
    const events = incEvents();
    const inv = buildCollectionInventory({
      events,
      hunts: [
        job({ artifacts: ["Windows.Search.FileFinder"], emptyArtifacts: ["Windows.Search.FileFinder"] }),
      ],
    });
    const state = stateWith(events, [impactQ()]);
    const out = applyNegativeAnswerCoverage(state, inv);
    expect(out.keyQuestions[0]).toEqual(state.keyQuestions[0]);
    expect(out.nextSteps).toHaveLength(0);
  });

  // #1588 review: the generic EVTX artifact collects whichever channels its parameters named, so an
  // empty result says nothing about file, execution or network — and a label-filtered hunt names no hosts.
  it("does not let an empty Windows.EventLogs.Evtx hunt, or a label-filtered one, settle anything", () => {
    const events = incEvents();
    for (const hunt of [
      job({ artifacts: ["Windows.EventLogs.Evtx"], emptyArtifacts: ["Windows.EventLogs.Evtx"] }),
      job({
        artifacts: ["Windows.Search.FileFinder"],
        emptyArtifacts: ["Windows.Search.FileFinder"],
        target: { includeLabels: ["finance"] },
      }),
    ]) {
      const out = applyNegativeAnswerCoverage(
        stateWith(events, [impactQ()]),
        buildCollectionInventory({ events, hunts: [hunt] }),
      );
      expect(out.keyQuestions[0].status).toBe("partial");
    }
  });

  // #1604: an empty hunt bounded by a time window or a result filter can qualify, never settle.
  it("does not let a time-scoped or filtered empty hunt settle the class", () => {
    const events = incEvents();
    const FF = "Windows.Search.FileFinder";
    for (const hunt of [
      job({
        artifacts: [FF],
        emptyArtifacts: [FF],
        timeScope: {
          start: "2026-08-01T00:00:00.000Z",
          scopedArtifacts: 1,
          totalArtifacts: 1,
          degraded: false,
          scopedArtifactNames: [FF],
        },
      }),
      job({ artifacts: [FF], emptyArtifacts: [FF], filters: { [FF]: "OSPath =~ 'x'" } }),
    ]) {
      const out = applyNegativeAnswerCoverage(
        stateWith(events, [impactQ()]),
        buildCollectionInventory({ events, hunts: [hunt] }),
      );
      expect(out.keyQuestions[0].status).toBe("partial");
    }
  });

  // #1625: an empty result speaks only for the hosts whose flow finished without error.
  it("does not let an empty hunt settle the class for a host it did not finish on", () => {
    const FF = "Windows.Search.FileFinder";
    // WS02 was offline: never scheduled, so the counts read 1/1/0 — yet the hunt says nothing about it.
    const events = [...incEvents(), chainsaw("e4", "WS02", "High")];
    const hunt = job({
      artifacts: [FF],
      emptyArtifacts: [FF],
      clientCounts: { scheduled: 1, completed: 1, errors: 0 },
    });
    const out = applyNegativeAnswerCoverage(
      stateWith(events, [impactQ()]),
      buildCollectionInventory({ events, hunts: [hunt] }),
    );
    expect(out.keyQuestions[0].status).toBe("partial");
    expect(out.keyQuestions[0].answer).toContain("not collected raw on WS02");
    expect(out.keyQuestions[0].answer).not.toContain("WS01");
    for (const reachedClients of [undefined, []]) {
      const unknown = job({ artifacts: [FF], emptyArtifacts: [FF], reachedClients });
      const res = applyNegativeAnswerCoverage(
        stateWith(incEvents(), [impactQ()]),
        buildCollectionInventory({ events: incEvents(), hunts: [unknown] }),
      );
      expect(res.keyQuestions[0].status).toBe("partial");
    }
  });

  it("settles a class across hosts when each host is either collected raw or settled by the hunt", () => {
    const FF = "Windows.Search.FileFinder";
    // WS01: settled by the empty hunt. WS02: file listing collected raw, and the hunt never reached it.
    const events = [...incEvents(), mft("m1", "WS02"), chainsaw("e4", "WS02", "High")];
    const hunt = job({ artifacts: [FF], emptyArtifacts: [FF] });
    const state = stateWith(events, [impactQ()]);
    const out = applyNegativeAnswerCoverage(state, buildCollectionInventory({ events, hunts: [hunt] }));
    expect(out.keyQuestions[0]).toEqual(state.keyQuestions[0]);
  });

  it("still qualifies an absence answer answerContradiction downgraded, keeping its contradiction", () => {
    const events = incEvents();
    const contradicted = impactQ({
      status: "partial",
      contradicted: { techniques: ["T1486"], eventIds: ["e1"] },
    });
    const inv = buildCollectionInventory({ events });
    const out = applyNegativeAnswerCoverage(stateWith(events, [contradicted]), inv);
    expect(out.keyQuestions[0].answer).toMatch(/Not settled — file-activity/);
    expect(out.keyQuestions[0].contradicted).toEqual(contradicted.contradicted);
    expect(out.nextSteps).toHaveLength(1);
    expect(applyNegativeAnswerCoverage(out, inv)).toEqual(out);
    // A partial answer the MODEL wrote is its own to finish — it already owes a collect.
    const modelPartial = impactQ({ status: "partial" });
    expect(applyNegativeAnswerCoverage(stateWith(events, [modelPartial]), inv).keyQuestions[0]).toEqual(
      modelPartial,
    );
  });

  it("asks to search the archive, not to re-collect, when the artifact is in the archive only", () => {
    const events = incEvents();
    const inv = buildCollectionInventory({ events, hunts: [job({ artifacts: ["Windows.EventLogs.Evtx"] })] });
    const out = applyNegativeAnswerCoverage(stateWith(events, [impactQ()]), inv);
    expect(out.keyQuestions[0].status).toBe("partial");
    expect(out.keyQuestions[0].collect).toBeUndefined();
    expect(out.nextSteps).toHaveLength(1);
    expect(out.nextSteps[0].action).toBe(
      "Search the archive for Windows.EventLogs.Evtx on WS01 and promote the relevant rows to settle: What was the impact?",
    );
    expect(out.nextSteps[0].collect).toBeUndefined();
  });

  // #1982 — a super-only artifact the shared cap cut is NOT all in the archive: the rows past the
  // cap were never added, so searching the archive cannot settle the question. Collect it again.
  it("asks to collect again, not to search the archive, when the shared super-timeline cap cut the artifact", () => {
    const events = incEvents();
    const EVTX = "Windows.EventLogs.Evtx";
    const hunt = job({
      artifacts: [EVTX],
      superTimelineOnly: true,
      superCappedArtifacts: [{ name: EVTX, kept: 40, total: 100, rows: 100, cap: 50 }],
    });
    const inv = buildCollectionInventory({ events, hunts: [hunt] });
    const out = applyNegativeAnswerCoverage(stateWith(events, [impactQ()]), inv);
    expect(out.keyQuestions[0].status).toBe("partial");
    expect(out.nextSteps).toHaveLength(1);
    expect(out.nextSteps[0].action).not.toMatch(/Search the archive/);
    expect(out.nextSteps[0].collect).toBeDefined();
  });

  it("does not add a second step when one already collects the same host, artifact and log source", () => {
    const events = incEvents();
    const existing: NextStep = {
      id: "n6",
      priority: "medium",
      action: "Collect Sysmon",
      rationale: "r",
      pointer: "p",
      collect: { host: "ws01", artifact: FILE.artifact, logSource: FILE.logSource },
    };
    const out = applyNegativeAnswerCoverage(
      stateWith(events, [impactQ()], [existing]),
      buildCollectionInventory({ events }),
    );
    expect(out.keyQuestions[0].status).toBe("partial");
    expect(out.nextSteps).toEqual([existing]);
  });

  it("treats a paraphrased Sysmon step on the same host as the same collection, but not a Security one", () => {
    const events = incEvents();
    const inv = buildCollectionInventory({ events });
    const step = (logSource: string): NextStep => ({
      id: "n1",
      priority: "medium",
      action: "Collect event logs",
      rationale: "r",
      pointer: "p",
      collect: { host: "WS01", artifact: "Windows.EventLogs.Evtx", logSource },
    });
    const paraphrased = applyNegativeAnswerCoverage(
      stateWith(events, [impactQ()], [step("Sysmon EID 11")]),
      inv,
    );
    expect(paraphrased.nextSteps).toHaveLength(1);
    const security = applyNegativeAnswerCoverage(
      stateWith(events, [impactQ()], [step("Security 4624/4625")]),
      inv,
    );
    expect(security.nextSteps).toHaveLength(2);
  });

  it("falls back only to hosts active in the events synthesis reasoned over", () => {
    // WS01 is covered (raw MFT). WS09 has no raw file collection and only a DISMISSED Critical row,
    // which is not in the events synthesis reasoned over — so WS09 must not be judged.
    const events = [chainsaw("e1", "WS01", "High"), mft("m1", "WS01"), chainsaw("x9", "WS09", "Critical")];
    const inv = buildCollectionInventory({ events });
    const q = impactQ();
    const scoped = events.filter((e) => e.id !== "x9");
    const judged = applyNegativeAnswerCoverage(stateWith(events, [q]), inv, { scopedEvents: scoped });
    expect(judged.keyQuestions[0]).toEqual(q);
    // With the dismissed row in scope, WS09 is a subject host and the answer is not settled.
    const unscoped = applyNegativeAnswerCoverage(stateWith(events, [q]), inv, { scopedEvents: events });
    expect(unscoped.keyQuestions[0].collect?.host).toBe("WS09");
  });

  it("is idempotent", () => {
    const events = incEvents();
    const inv = buildCollectionInventory({ events });
    const once = applyNegativeAnswerCoverage(stateWith(events, [impactQ()]), inv);
    const twice = applyNegativeAnswerCoverage(once, inv);
    expect(twice).toEqual(once);
  });

  it("leaves positive answers and non-answered statuses alone", () => {
    const events = incEvents();
    const qs = [
      impactQ({ answer: "Files were encrypted at 09:04" }),
      impactQ({ id: "q2", status: "partial" }),
      impactQ({ id: "q3", status: "unknown" }),
    ];
    const state = stateWith(events, qs);
    const out = applyNegativeAnswerCoverage(state, buildCollectionInventory({ events }));
    expect(out.keyQuestions).toEqual(qs);
    expect(out.nextSteps).toHaveLength(0);
  });
});

describe("applyNegativeAnswerCoverage — step asks for a cleared log", () => {
  const clear = (id: string, at: string, host = "WS01"): ForensicEvent =>
    ev(id, { asset: host, timestamp: at, description: "Security audit log cleared (EID 1102)" });
  const securityStep = (id: string, host: string): NextStep => ({
    id,
    priority: "high",
    action: "Collect Security 4624/4625 before 2026-08-28",
    rationale: "Logons show who came in.",
    pointer: "Security.evtx",
    collect: { host, artifact: "Windows.EventLogs.Evtx", logSource: "Security 4624/4625" },
  });
  const CLEAR_AT = "2026-08-27T10:00:00.000Z";

  it("demotes a Security step on the host whose Security log was cleared and suggests Sysmon", () => {
    const events = [clear("x1", CLEAR_AT)];
    const steps = [securityStep("n6", "WS01"), securityStep("n7", "WS02")];
    const out = applyNegativeAnswerCoverage(
      stateWith(events, [], steps),
      buildCollectionInventory({ events }),
    );
    const [n6, n7] = out.nextSteps;
    expect(n6.priority).toBe("low");
    expect(n6.rationale).toBe(
      `⚠ The case shows the Security log on WS01 was cleared at ${CLEAR_AT}; this collection will likely return nothing from before then.` +
        ` Prefer ${EXEC.artifact} on Microsoft-Windows-Sysmon/Operational, which was not cleared. Logons show who came in.`,
    );
    expect(n6.action).toBe(steps[0].action);
    expect(n7).toEqual(steps[1]);
    expect(steps[0].priority).toBe("high");
  });

  it("does not treat a wevtutil.exe execution row as a clear", () => {
    const events = [
      ev("p1", {
        asset: "WS01",
        description: "wevtutil.exe executed",
        artifactName: "Windows.Forensics.Prefetch",
        sources: ["Velociraptor"],
        mitreTechniques: ["T1070.001"],
      }),
    ];
    const inv = buildCollectionInventory({ events });
    expect(inv.cleared).toEqual([]);
    const steps = [securityStep("n6", "WS01")];
    const out = applyNegativeAnswerCoverage(stateWith(events, [], steps), inv);
    expect(out.nextSteps).toEqual(steps);
  });

  it("names the latest clear on the host and channel", () => {
    const events = [
      clear("x1", "2026-08-25T10:00:00.000Z"),
      clear("x2", CLEAR_AT),
      clear("x3", "2026-08-26T10:00:00.000Z"),
    ];
    const out = applyNegativeAnswerCoverage(
      stateWith(events, [], [securityStep("n6", "WS01")]),
      buildCollectionInventory({ events }),
    );
    expect(out.nextSteps[0].rationale).toContain(`was cleared at ${CLEAR_AT};`);
  });

  it("flags a step that names no host, and is idempotent", () => {
    const events = [clear("x1", CLEAR_AT)];
    const step: NextStep = { ...securityStep("n6", ""), collect: undefined };
    const inv = buildCollectionInventory({ events });
    const once = applyNegativeAnswerCoverage(stateWith(events, [], [step]), inv);
    expect(once.nextSteps[0].priority).toBe("low");
    expect(applyNegativeAnswerCoverage(once, inv)).toEqual(once);
  });

  it("does not flag a step that asks for a different channel", () => {
    const events = [clear("x1", CLEAR_AT)];
    const step: NextStep = {
      id: "n8",
      priority: "high",
      action: "Collect Autoruns",
      rationale: "r",
      pointer: "Autoruns",
      collect: { host: "WS01", artifact: "Windows.Sysinternals.Autoruns", logSource: "Autoruns" },
    };
    const out = applyNegativeAnswerCoverage(
      stateWith(events, [], [step]),
      buildCollectionInventory({ events }),
    );
    expect(out.nextSteps).toEqual([step]);
  });

  // #1605: a clear is only evidence for the host it happened on.
  describe("host matching (#1605)", () => {
    const unnamedClear = (id: string): ForensicEvent => ({ ...clear(id, CLEAR_AT), asset: undefined });
    const sysmonClear = (id: string, host: string | undefined): ForensicEvent =>
      ev(id, {
        asset: host,
        timestamp: CLEAR_AT,
        description: "The Microsoft-Windows-Sysmon/Operational log file was cleared",
      });
    const hostless = (id: string, action = "Collect Security 4624/4625 before 2026-08-28"): NextStep => ({
      ...securityStep(id, ""),
      action,
      collect: undefined,
    });
    const run = (events: ForensicEvent[], steps: NextStep[], hostOf?: (raw: string) => string) =>
      applyNegativeAnswerCoverage(stateWith(events, [], steps), buildCollectionInventory({ events }), {
        hostOf,
      }).nextSteps;

    it("does not demote a step on a named host for a clear whose row names no host", () => {
      const events = [unnamedClear("x1"), chainsaw("e1", "WS01"), chainsaw("e2", "WS02")];
      const steps = [securityStep("n6", "WS02")];
      expect(run(events, steps)).toEqual(steps);
    });

    it("does not guess the host of an unnamed clear from a one-host case", () => {
      const events = [unnamedClear("x1"), chainsaw("e1", "WS01")];
      const steps = [securityStep("n6", "WS01")];
      expect(run(events, steps)).toEqual(steps);
    });

    it("demotes a step that names no host for an unnamed clear, and says the host is unnamed", () => {
      const events = [unnamedClear("x1"), chainsaw("e1", "WS01"), chainsaw("e2", "WS02")];
      const [n6] = run(events, [hostless("n6")]);
      expect(n6.priority).toBe("low");
      expect(n6.rationale).toContain(
        `⚠ The case shows the Security log on an unnamed host was cleared at ${CLEAR_AT};`,
      );
    });

    it("reads the step's host from its text when it has no collect directive", () => {
      const events = [clear("x1", CLEAR_AT, "WS01"), chainsaw("e2", "WS02")];
      const steps = [hostless("n6", "Collect Security 4624/4625 on WS02")];
      expect(run(events, steps)).toEqual(steps);
      const [onWs01] = run(events, [hostless("n7", "Collect Security 4624/4625 on WS01")]);
      expect(onWs01.priority).toBe("low");
    });

    it("does not demote a hostless step when another host's log was not cleared", () => {
      const events = [clear("x1", CLEAR_AT, "WS01"), chainsaw("e2", "WS02")];
      const steps = [hostless("n6")];
      expect(run(events, steps)).toEqual(steps);
    });

    it("names every host when a hostless step meets a clear on each of them", () => {
      const later = "2026-08-27T12:00:00.000Z";
      const events = [clear("x1", CLEAR_AT, "WS01"), clear("x2", later, "WS02")];
      const [n6] = run(events, [hostless("n6")]);
      expect(n6.priority).toBe("low");
      expect(n6.rationale).toContain(
        `⚠ The case shows the Security log was cleared on WS01 at ${CLEAR_AT} and on WS02 at ${later};`,
      );
    });

    it("resolves the step's host through a proven alias, but never by short name alone", () => {
      const events = [clear("x1", CLEAR_AT, "ws01.corp.example.com")];
      const alias = (raw: string) => (raw.toLowerCase() === "ws01" ? "ws01.corp.example.com" : raw);
      expect(run(events, [securityStep("n6", "WS01")], alias)[0].priority).toBe("low");
      const steps = [securityStep("n6", "WS01")];
      expect(run(events, steps)).toEqual(steps);
    });

    it("treats a short name shared by two hosts as no named host", () => {
      const events = [clear("x1", CLEAR_AT, "ws01.corp.example.com"), chainsaw("e2", "ws01.lab.example.com")];
      const steps = [hostless("n6", "Collect Security 4624/4625 on WS01")];
      expect(run(events, steps)).toEqual(steps);
      const [full] = run(events, [hostless("n7", "Collect Security 4624/4625 on ws01.corp.example.com")]);
      expect(full.priority).toBe("low");
    });

    it("offers Sysmon when Sysmon was cleared only on a different host", () => {
      const events = [clear("x1", CLEAR_AT, "WS01"), sysmonClear("s1", "WS03")];
      const [n6] = run(events, [securityStep("n6", "WS01")]);
      expect(n6.rationale).toContain("Prefer ");
    });

    it("does not offer Sysmon when a Sysmon clear names no host", () => {
      const events = [clear("x1", CLEAR_AT, "WS01"), sysmonClear("s1", undefined)];
      const [n6] = run(events, [securityStep("n6", "WS01")]);
      expect(n6.priority).toBe("low");
      expect(n6.rationale).not.toContain("Prefer ");
    });
  });
});

// #2555: a tenant-log case has no Windows host, so a Sysmon/EVTX or Autoruns remedy is a collection
// that cannot exist. The cloud-only guard skips pass A there; host-less non-cloud and mixed cases keep
// today's behaviour.
describe("applyNegativeAnswerCoverage — cloud-only case (#2555)", () => {
  const ual = (id: string): ForensicEvent =>
    ev(id, {
      description: `M365 MailItemsAccessed ${id}`,
      sources: ["Microsoft 365"],
      severity: "High",
      canonical: ualRowCanonical({
        operation: "MailItemsAccessed",
        user: "alice@example.test",
        ip: "",
        observed: T,
        normalized: T,
        failed: false,
        tenant: "",
        recordId: id,
        index: 0,
      }),
    });
  const entra = (id: string): ForensicEvent =>
    ev(id, { description: `Entra sign-in: user${id}@example.test`, sources: ["Entra ID"], severity: "High" });
  const negative = (id: string, question: string, answer: string): InvestigationQuestion => ({
    id,
    question,
    status: "answered",
    answer,
    pointer: "",
  });
  const negatives = (): InvestigationQuestion[] => [
    negative("q_lateral_movement", "Was there lateral movement?", "No lateral movement was observed."),
    negative("q_persistence", "Was persistence established?", "No persistence mechanism was observed."),
    negative("q_exfil", "Was data exfiltrated?", "No data exfiltration was observed."),
  ];
  const run = (events: ForensicEvent[]): InvestigationState =>
    applyNegativeAnswerCoverage(stateWith(events, negatives()), buildCollectionInventory({ events }));

  it("adds no ns-coverage step and leaves the answers settled on a UAL-only case", () => {
    const out = run([ual("u1"), ual("u2")]);
    expect(out.nextSteps.filter((s) => s.id.startsWith("ns-coverage-"))).toEqual([]);
    expect(out.keyQuestions.map((q) => q.status)).toEqual(["answered", "answered", "answered"]);
    expect(JSON.stringify(out.keyQuestions)).not.toMatch(/sysmon|evtx|autoruns/i);
  });

  it("adds no ns-coverage step on an Entra sign-in-only case", () => {
    const out = run([entra("s1"), entra("s2")]);
    expect(out.nextSteps).toEqual([]);
    expect(out.keyQuestions.every((q) => q.status === "answered")).toBe(true);
  });

  it("keeps the 'any host' qualification on a host-less case with no cloud evidence", () => {
    const out = run([ev("m1", { sources: ["Manual"], severity: "High" })]);
    expect(out.keyQuestions[0].status).toBe("partial");
    expect(out.keyQuestions[0].answer).toContain("any host in this case");
    expect(out.nextSteps.some((s) => s.id.startsWith("ns-coverage-"))).toBe(true);
  });

  it("keeps the host remedy on a mixed host + cloud case", () => {
    const out = run([ual("u1"), chainsaw("c1", "WS01", "High")]);
    expect(out.keyQuestions[0].status).toBe("partial");
    expect(out.nextSteps.some((s) => s.id.startsWith("ns-coverage-"))).toBe(true);
  });
});
