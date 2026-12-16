import { describe, it, expect, afterEach, vi } from "vitest";
import { createTimelineSelection } from "../../src/analysis/ai/synthesisPromptEvents.js";
import { auditCoverage } from "../../src/analysis/ai/synthesisPrompt.js";
import { buildSynthesisCoverage, coverageLabel, busyPeriodSplit } from "../../src/analysis/synthMeta.js";
import { emptyState, type ForensicEvent, type Severity } from "../../src/analysis/stateTypes.js";

// #3708 end to end through the prompt's row selection: cross-export copies fold before selection and
// still count as read; the busiest period gets its share; the analyst sees the split.

const BASE = Date.parse("2026-03-08T00:00:00Z");
const HOUR = 3_600_000;
const at = (ms: number): string => new Date(BASE + ms).toISOString();
const HASH_A = `sha256:${"a".repeat(64)}`;
const HASH_B = `sha256:${"b".repeat(64)}`;

// Letters, not digits: burst grouping folds numbers, so "vm 1" and "vm 2" would be one burst.
const word = (i: number): string =>
  String.fromCharCode(97 + (i % 26)) +
  String.fromCharCode(97 + (Math.floor(i / 26) % 26)) +
  String.fromCharCode(97 + (Math.floor(i / 676) % 26));

function azure(
  id: string,
  ms: number,
  severity: Severity,
  target: string,
  hash: string,
  upper = false,
): ForensicEvent {
  const op = "Microsoft.Compute/virtualMachines/runCommand/action";
  const resource = `/subscriptions/sub-lab/resourceGroups/rg-lab/providers/Microsoft.Compute/virtualMachines/vm-${target}`;
  return {
    id,
    timestamp: at(ms),
    description: `Azure ${upper ? op.toUpperCase() : op} by operator@example.test on vm-${target}`,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    canonical: {
      schemaVersion: 1,
      event: {
        category: "cloud",
        type: "activity-operation",
        action: upper ? op.toUpperCase() : op,
        outcome: "success",
      },
      actor: { kind: "account", name: "operator@example.test" },
      cloud: { provider: "azure", resource: upper ? resource.toUpperCase() : resource },
      evidence: { rawRecords: [{ source: "azure-activity", locator: "record:1" }], sourceArtifactHash: hash },
      producer: { importer: "azure-activity", parserVersion: "1", mappingVersion: "azure-activity-v1" },
    } as unknown as ForensicEvent["canonical"],
  };
}

function plain(id: string, ms: number, severity: Severity, text: string): ForensicEvent {
  return {
    id,
    timestamp: at(ms),
    description: text,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

/** Build rows over two days, then a 5-hour attack where every Run Command arrives from two exports. */
function caseRows(): ForensicEvent[] {
  const out: ForensicEvent[] = [];
  for (let i = 0; i < 80; i++)
    out.push(
      plain(
        `build-${i}`,
        Math.floor(i * 0.6 * HOUR),
        "High",
        `Role assignment write ${word(i)} for app ${word(i + 3)}`,
      ),
    );
  for (let i = 0; i < 150; i++) {
    const ms = 60 * HOUR + i * 2 * 60_000;
    out.push(azure(`rc-${i}`, ms, "High", word(i), HASH_A));
    out.push(azure(`rc-${i}-copy`, ms + 400, "High", word(i), HASH_B, true));
  }
  for (let i = 0; i < 8; i++)
    out.push(
      plain(
        `spray-${i}`,
        61 * HOUR + i * 60_000 + 5_000,
        "Medium",
        `Sign-in failure (account locked) for ${word(i)}admin from 198.51.100.${10 + i}`,
      ),
    );
  return out;
}

describe("prompt selection on a large cloud case (#3708)", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("folds each cross-export copy onto its kept row and counts it as read", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "100");
    const events = caseRows();
    const t = createTimelineSelection({ ...emptyState("c3708"), forensicTimeline: events }, events);
    expect(t.foldedCopies).toBe(150);
    expect(t.grouping.events.some((e) => e.id.endsWith("-copy"))).toBe(false);
    const shownKept = t.promptEvents.find((e) => e.id.startsWith("rc-"))!;
    expect(t.grouping.memberIdsByRepresentative.get(shownKept.id)).toContain(`${shownKept.id}-copy`);
    expect(t.grouping.groupById.has(shownKept.id)).toBe(false); // no "grouped" suffix for a copy

    const audit = auditCoverage({
      state: { ...emptyState("c3708"), forensicTimeline: events },
      inWindowEvents: events,
      scopedEvents: events,
      promptEvents: t.promptEvents,
      grouping: t.grouping,
      omittedInfo: 0,
      foldedCopies: t.foldedCopies,
      busyPeriod: t.busyPeriod,
      promptTokensEstimate: 0,
    });
    expect(audit.shownIds.has(`${shownKept.id}-copy`)).toBe(true);
    expect(audit.coverage.groupEntries).toBe(0);
    expect(audit.coverage.foldedCopies).toBe(150);
  });

  it("gives the attack period its share and seats the spray rows; the split is disclosed", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "100");
    const events = caseRows();
    const t = createTimelineSelection({ ...emptyState("c3708"), forensicTimeline: events }, events);
    expect(t.busyPeriod?.start).toBe(at(60 * HOUR));
    const ids = t.promptEvents.map((e) => e.id);
    expect(ids.filter((id) => id.startsWith("spray"))).toHaveLength(8);
    const audit = auditCoverage({
      state: { ...emptyState("c3708"), forensicTimeline: events },
      inWindowEvents: events,
      scopedEvents: events,
      promptEvents: t.promptEvents,
      grouping: t.grouping,
      omittedInfo: 0,
      foldedCopies: t.foldedCopies,
      busyPeriod: t.busyPeriod,
      promptTokensEstimate: 0,
    });
    const c = audit.coverage;
    expect(c.sentInBusyPeriod + c.sentOutsideBusyPeriod).toBe(t.promptEvents.length);
    const anchors = t.promptEvents.filter((e) => t.selection.classOf.get(e.id) === "anchor");
    const insideAnchors = anchors.filter((e) => e.id.startsWith("rc-"));
    expect(insideAnchors.length).toBeGreaterThanOrEqual(Math.floor(anchors.length / 2));
    expect(c.sentInBusyPeriod).toBe(insideAnchors.length + 8);
    expect(coverageLabel(c)).toContain(
      `busiest period 2026-03-10 12:00 UTC–2026-03-10 17:00 UTC: ${c.sentInBusyPeriod} of ${t.promptEvents.length} sent rows inside`,
    );
    expect(coverageLabel(c)).toContain("150 duplicate export copies folded");
  });

  it("the split stays silent when nothing was cut for the size limit", () => {
    const c = buildSynthesisCoverage({
      totalEvents: 10,
      inWindow: 10,
      scoped: 10,
      considered: 10,
      omittedHighSeverity: 0,
      promptTokensEstimate: 0,
      busyPeriod: { start: at(0), end: at(HOUR), inside: 6, outside: 4 },
    });
    expect(busyPeriodSplit(c)).toBe("");
    expect(coverageLabel(c)).not.toContain("busiest period");
  });
});
