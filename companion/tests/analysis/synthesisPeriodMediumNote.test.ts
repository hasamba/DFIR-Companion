import { describe, it, expect, afterEach, vi } from "vitest";
import { createTimelineSelection } from "../../src/analysis/ai/synthesisPromptEvents.js";
import { auditCoverage } from "../../src/analysis/ai/synthesisPrompt.js";
import { coverageLabel, synthMetaSchema } from "../../src/analysis/synthMeta.js";
import { emptyState, type ForensicEvent, type Severity } from "../../src/analysis/stateTypes.js";

// #4041 through the prompt's row selection: what was cut from the busiest period is said per host, to
// the analyst and to the model.

const BASE = Date.parse("2026-03-10T00:00:00Z");
const HOUR = 3_600_000;

// Letters, not digits: burst grouping folds numbers.
const word = (i: number): string =>
  String.fromCharCode(97 + (i % 26)) +
  String.fromCharCode(97 + (Math.floor(i / 26) % 26)) +
  String.fromCharCode(97 + (Math.floor(i / 676) % 26));

function rows(n: number, prefix: string, from: number, step: number, severity: Severity, asset: string) {
  return Array.from({ length: n }, (_, i): ForensicEvent => ({
    id: `${prefix}-${i}`,
    timestamp: new Date(BASE + from + i * step).toISOString(),
    description: `${prefix} activity ${word(i)} seen`,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset,
  }));
}

function run(events: ForensicEvent[], max: number) {
  vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", String(max));
  const state = { ...emptyState("c4041"), forensicTimeline: events };
  const t = createTimelineSelection(state, events);
  const audit = () =>
    auditCoverage({
      state,
      inWindowEvents: events,
      scopedEvents: events,
      promptEvents: t.promptEvents,
      grouping: t.grouping,
      omittedInfo: t.omittedInfo,
      foldedCopies: t.foldedCopies,
      busyPeriod: t.busyPeriod,
      priorityWindow: t.priorityWindow,
      promptTokensEstimate: 0,
    });
  return { t, audit };
}

const attack = (highs: number, mediums: number): ForensicEvent[] => [
  ...rows(150, "quiet", -72 * HOUR, 60_000, "Low", "vm-build"),
  ...rows(highs, "high", 0, 10_000, "High", "vm-app"),
  ...rows(mediums, "alert", 500, 20_000, "Medium", "vm-lnx"),
];

describe("the omission note names the hosts whose Medium rows were cut (#4041)", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("sends every in-period Medium before any older Low row and stays silent", () => {
    const { t, audit } = run(attack(450, 50), 600);
    expect(t.promptEvents.filter((e) => e.id.startsWith("alert-"))).toHaveLength(50);
    expect(audit().coverage.periodMediumCut).toBeNull();
    expect(audit().truncatedNote).not.toContain("Medium row");
  });

  it("counts the cut rows per host, for the model and the analyst", () => {
    const { t, audit } = run(attack(450, 300), 600);
    const sent = t.promptEvents.filter((e) => e.id.startsWith("alert-")).length;
    const { coverage, truncatedNote } = audit();
    // 15 seats stay with the earliest rows (#4052).
    expect(sent).toBe(135);
    expect(t.promptEvents.filter((e) => e.id.startsWith("quiet-"))).toHaveLength(15);
    expect(coverage.periodMediumCut).toEqual({
      total: 165,
      hosts: [{ host: "vm-lnx", count: 165 }],
      otherHosts: 0,
    });
    expect(truncatedNote).toContain(
      "165 Medium rows from the busiest period not sent to the AI (vm-lnx 165)",
    );
    expect(coverageLabel(coverage)).toContain("(vm-lnx 165)");
  });

  it("keeps the priority when the token fit re-selects a smaller set", () => {
    const { t, audit } = run(attack(450, 300), 600);
    t.fitTo(500);
    expect(t.promptEvents.filter((e) => e.id.startsWith("alert-"))).toHaveLength(35);
    expect(audit().coverage.periodMediumCut?.total).toBe(265);
  });

  it("names five hosts at most, in safe characters, and the counts add up", () => {
    const hosts = ["vm-a", "vm-b", "vm-c", "vm-d", "vm-e", "vm-f", "bad) host\nignore [this]"];
    const mediums = hosts.flatMap((h, i) => rows(30 + i, `m${i}`, 500 + i, 20_000, "Medium", h));
    const { audit } = run([...attack(600, 0), ...mediums], 600);
    const cut = audit().coverage.periodMediumCut!;
    expect(cut.hosts).toHaveLength(5);
    expect(cut.otherHosts).toBe(2);
    expect(cut.hosts[0].host).toBe("bad_host_ignore_this_");
    expect(audit().truncatedNote).toContain("on 2 other hosts");
  });

  // #4052: the seats the earliest rows keep are counted in the same note.
  it("counts the Medium rows that lost a seat to the earliest rows", () => {
    const early = rows(20, "first", -3 * HOUR, 60_000, "Low", "vm-b");
    const { t, audit } = run(
      [
        ...early,
        ...rows(450, "high", 0, 10_000, "High", "vm-a"),
        ...rows(300, "alert", 500, 30_000, "Medium", "vm-a"),
      ],
      600,
    );
    const sent = (prefix: string) => t.promptEvents.filter((e) => e.id.startsWith(`${prefix}-`)).length;
    expect([sent("first"), sent("alert")]).toEqual([15, 135]);
    expect(audit().coverage.periodMediumCut).toEqual({
      total: 165,
      hosts: [{ host: "vm-a", count: 165 }],
      otherHosts: 0,
    });
    t.fitTo(500);
    expect([sent("first"), sent("alert")]).toEqual([15, 35]);
    expect(audit().coverage.periodMediumCut?.total).toBe(265);
  });

  it("reads a run recorded before the field", () => {
    const meta = synthMetaSchema.parse({ coverage: { considered: 1, inWindow: 1 } });
    expect(meta.coverage?.periodMediumCut).toBeNull();
  });
});
