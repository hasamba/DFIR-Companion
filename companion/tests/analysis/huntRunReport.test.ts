import { describe, it, expect } from "vitest";
import {
  parseHuntReportBody,
  recordHuntRun,
  falconRunOutcome,
  runId,
  hasInAppDeploy,
  type HuntRunInput,
} from "../../src/analysis/huntRunReport.js";
import { HUNT_LANGUAGES } from "../../src/analysis/huntLanguage.js";
import {
  buildHuntingProfile,
  buildPivotProductivity,
  deployedFingerprints,
  huntSignalsFromOutcomes,
  recordDeploy,
  renderPriorHuntsBlock,
  vqlFingerprint,
  type HuntOutcome,
} from "../../src/analysis/huntOutcomes.js";

const T0 = "2026-06-21T10:00:00.000Z";
const T1 = "2026-06-21T11:00:00.000Z";
const KQL = "DeviceProcessEvents | where FileName =~ 'example.exe'";

const input = (over: Partial<HuntRunInput> = {}): HuntRunInput => ({
  source: "fleet",
  language: "kql-device",
  title: "Example process hunt",
  query: KQL,
  mitreTechniques: ["T1059.001"],
  outcome: "nothing",
  via: "report",
  at: T0,
  ...over,
});

describe("parseHuntReportBody", () => {
  it("accepts a full body and normalises it", () => {
    const r = parseHuntReportBody(
      {
        query: `  ${KQL}  `,
        title: "  Example\nhunt  ",
        outcome: "found",
        source: "playbook",
        language: "kql-device",
        mitreTechniques: ["T1059.001", "not a technique", "T1003"],
      },
      HUNT_LANGUAGES,
    );
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.input).toMatchObject({
      query: KQL,
      title: "Example hunt",
      outcome: "found",
      source: "playbook",
      language: "kql-device",
      mitreTechniques: ["T1059.001", "T1003"],
    });
  });

  it("defaults source to fleet, language to vql and title to a generic one", () => {
    const r = parseHuntReportBody(
      { query: "SELECT * FROM pslist()", outcome: "not-run", source: "watson" },
      HUNT_LANGUAGES,
    );
    expect(r.ok && r.input).toMatchObject({ source: "fleet", language: "vql", title: "Analyst-run hunt" });
  });

  it("refuses a missing query, an unknown outcome and an over-long query", () => {
    expect(parseHuntReportBody({ outcome: "found" }, HUNT_LANGUAGES).ok).toBe(false);
    expect(parseHuntReportBody({ query: KQL, outcome: "maybe" }, HUNT_LANGUAGES).ok).toBe(false);
    expect(parseHuntReportBody({ query: "x".repeat(20_001), outcome: "found" }, HUNT_LANGUAGES).ok).toBe(
      false,
    );
  });

  it("refuses an unknown language", () => {
    expect(parseHuntReportBody({ query: KQL, outcome: "found", language: "cobol" }, HUNT_LANGUAGES).ok).toBe(
      false,
    );
  });

  it("keeps coverage snapshot only for VQL, and never links a snapshot to a hypothesis", () => {
    const v = parseHuntReportBody(
      {
        query: "SELECT * FROM pslist()",
        outcome: "nothing",
        coverage: "snapshot",
        relatedHypothesisId: "h1",
      },
      HUNT_LANGUAGES,
    );
    expect(v.ok && v.input.coverage).toBe("snapshot");
    expect(v.ok && v.input.relatedHypothesisId).toBeUndefined();
    const k = parseHuntReportBody(
      { query: KQL, language: "kql-device", outcome: "nothing", coverage: "snapshot" },
      HUNT_LANGUAGES,
    );
    expect(k.ok && k.input.coverage).toBeUndefined();
  });
});

describe("recordHuntRun", () => {
  it("records 'found nothing' as a collected miss with the query fingerprint", () => {
    const [o] = recordHuntRun([], input());
    expect(o).toMatchObject({
      id: runId("kql-device", KQL),
      source: "fleet",
      language: "kql-device",
      via: "report",
      vqlFingerprint: vqlFingerprint(KQL),
      status: "collected",
      foundEvidence: false,
      deployedAt: T0,
      collectedAt: T0,
    });
    expect(huntSignalsFromOutcomes([o])).toEqual([
      expect.objectContaining({ missed: true, techniques: ["T1059.001"] }),
    ]);
  });

  it("records 'found something' as a hit", () => {
    const [o] = recordHuntRun([], input({ outcome: "found" }));
    expect(o).toMatchObject({ status: "collected", foundEvidence: true });
    expect(o.resultSummary).toMatch(/found something/);
  });

  it("records 'could not run' as neither hit, miss nor pending — but still excluded from suggestions", () => {
    const outs = recordHuntRun([], input({ outcome: "not-run" }));
    expect(outs[0].status).toBe("not-run");
    const p = buildHuntingProfile(outs);
    expect(p).toMatchObject({ total: 1, hit: 0, missed: 0, pending: 0, notRun: 1 });
    expect(huntSignalsFromOutcomes(outs)).toEqual([]);
    expect(deployedFingerprints(outs).has(vqlFingerprint(KQL))).toBe(true);
    expect(buildPivotProductivity(outs)[0]).toMatchObject({ pending: 0, hit: 0, missed: 0, total: 1 });
  });

  it("a second report of the same query replaces the first and keeps the first time", () => {
    const first = recordHuntRun([], input({ outcome: "nothing", at: T0 }));
    const second = recordHuntRun(first, input({ outcome: "found", at: T1 }));
    expect(second).toHaveLength(1);
    expect(second[0]).toMatchObject({ foundEvidence: true, deployedAt: T0, collectedAt: T1 });
  });

  it("whitespace-only differences are the same query", () => {
    const first = recordHuntRun([], input());
    const second = recordHuntRun(first, input({ query: KQL.replace(/ /g, "   "), outcome: "found" }));
    expect(second).toHaveLength(1);
  });

  it("the same text in two languages is two runs", () => {
    const a = recordHuntRun([], input({ language: "kql-device" }));
    const b = recordHuntRun(a, input({ language: "kql-cloud" }));
    expect(b).toHaveLength(2);
  });

  it("a Falcon completion never downgrades a hit, but an analyst report does", () => {
    const hit = recordHuntRun([], input({ language: "cql", via: "falcon-run", outcome: "found", at: T0 }));
    const late = recordHuntRun(
      hit,
      input({ language: "cql", via: "falcon-run", outcome: "nothing", at: T1 }),
    );
    expect(late[0].foundEvidence).toBe(true);
    const corrected = recordHuntRun(
      late,
      input({ language: "cql", via: "report", outcome: "nothing", at: T1 }),
    );
    expect(corrected[0]).toMatchObject({ foundEvidence: false, via: "report" });
  });

  it("a Falcon completion never overrides the analyst's own answer", () => {
    const reported = recordHuntRun([], input({ language: "cql", via: "report", outcome: "nothing", at: T0 }));
    const late = recordHuntRun(
      reported,
      input({ language: "cql", via: "falcon-run", outcome: "found", at: T1 }),
    );
    expect(late[0]).toMatchObject({ via: "report", foundEvidence: false });
  });

  it("a later in-app deploy of the same VQL replaces the analyst's report (one run, one outcome)", () => {
    const vql = "SELECT * FROM pslist()";
    const reported = recordHuntRun([], input({ language: "vql", query: vql, outcome: "nothing" }));
    const deployed = recordDeploy(reported, {
      source: "fleet",
      title: "t",
      vql,
      deployedAt: T1,
      huntId: "H.2",
    });
    expect(deployed).toHaveLength(1);
    expect(deployed[0].huntId).toBe("H.2");
    // A KQL report with the same text is a different hunt and stays.
    const kql = recordHuntRun([], input({ language: "kql-device", query: vql }));
    expect(
      recordDeploy(kql, { source: "fleet", title: "t", vql, deployedAt: T1, huntId: "H.3" }),
    ).toHaveLength(2);
  });

  it("an aggregate Falcon result is recorded as ran with the outcome left to the analyst", () => {
    const [o] = recordHuntRun(
      [],
      input({ language: "cql", via: "falcon-run", outcome: "ran", resultRows: 3 }),
    );
    expect(o.status).toBe("deployed");
    expect(buildHuntingProfile([o]).pending).toBe(1);
  });

  it("caps the ledger", () => {
    let outs: HuntOutcome[] = [];
    for (let i = 0; i < 5; i++) outs = recordHuntRun(outs, input({ query: `${KQL} | take ${i}` }), 3);
    expect(outs).toHaveLength(3);
  });

  it("carries Falcon counts into the summary", () => {
    const [o] = recordHuntRun(
      [],
      input({ language: "cql", via: "falcon-run", outcome: "found", resultRows: 12, addedEvents: 4 }),
    );
    expect(o).toMatchObject({ resultRows: 12, addedEvents: 4 });
    expect(o.resultSummary).toBe("12 results, +4 new events");
  });
});

describe("hasInAppDeploy", () => {
  it("is true only for an in-app Velociraptor deploy of the same VQL", () => {
    const vql = "SELECT * FROM pslist()";
    const deployed = recordDeploy([], { source: "fleet", title: "t", vql, deployedAt: T0, huntId: "H.1" });
    expect(hasInAppDeploy(deployed, "vql", vql)).toBe(true);
    expect(hasInAppDeploy(deployed, "vql", "SELECT * FROM netstat()")).toBe(false);
    const reported = recordHuntRun([], input({ language: "vql", query: vql }));
    expect(hasInAppDeploy(reported, "vql", vql)).toBe(false);
  });
});

describe("falconRunOutcome", () => {
  const base = { title: "t", rows: 0, events: 0, added: 0, truncated: false, timedOut: false };
  it("maps a failed search to could-not-run", () => {
    expect(falconRunOutcome({ ...base, failed: "boom" })).toBe("not-run");
  });
  it("maps rows with Falcon events to found", () => {
    expect(falconRunOutcome({ ...base, rows: 5, events: 5, added: 2 })).toBe("found");
  });
  it("maps rows without events (aggregate output) to ran, for the analyst to judge", () => {
    expect(falconRunOutcome({ ...base, rows: 1, events: 0 })).toBe("ran");
  });
  it("maps a complete empty result to nothing", () => {
    expect(falconRunOutcome(base)).toBe("nothing");
  });
  it("maps an incomplete empty result to could-not-run", () => {
    expect(falconRunOutcome({ ...base, truncated: true })).toBe("not-run");
    expect(falconRunOutcome({ ...base, timedOut: true })).toBe("not-run");
    expect(falconRunOutcome({ ...base, error: "stopped" })).toBe("not-run");
  });
});

describe("renderPriorHuntsBlock with reported runs", () => {
  it("names the language, the analyst report and a could-not-run run", () => {
    const outs = recordHuntRun(
      recordHuntRun([], input()),
      input({ query: `${KQL} | take 1`, outcome: "not-run", title: "Second\nline" }),
    );
    const block = renderPriorHuntsBlock(outs);
    expect(block).toMatch(/could not run/);
    expect(block).toMatch(/kql-device/);
    expect(block).toMatch(/analyst-reported/);
    expect(block).not.toMatch(/Second\nline/);
  });
});
