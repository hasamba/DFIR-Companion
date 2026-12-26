import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { correlateEvents } from "../../src/analysis/correlate.js";
import { renderLookup, timelineRow } from "../../src/analysis/ai/watson/timelineLookup.js";
import { watsonTimelineBlock } from "../../src/analysis/ai/watson/watsonTimeline.js";
import { renderStructuredTags } from "../../src/analysis/synthEvidence.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { leak, masked, PASSWORD } from "./cutMaskingFixtures.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";

// #4153: the readers that show an event row to the AI also show what was run. Synthetic data only.

const COMMAND = "cmd.exe /c copy D:\\synthetic\\orders.db E:\\out\\orders.bak";
const TAG = "<cmd:/c copy D:\\synthetic\\orders.db E:\\out\\orders.bak>";

const ev = (over: Partial<ForensicEvent>): ForensicEvent => ({
  id: "e1",
  timestamp: "2026-01-01T10:00:00.000Z",
  description: "",
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "WS-SYN-01",
  processName: "cmd.exe",
  parentName: "service-syn.exe",
  pid: 4242,
  ...over,
});

/** The endpoint product's generic text and the Windows process record, merged the way an import merges them. */
function mergedRow(): ForensicEvent {
  const rows = correlateEvents([
    ev({ id: "edr", description: "A service started a command shell", sources: ["Microsoft Defender XDR"] }),
    ev({
      id: "win",
      timestamp: "2026-01-01T10:00:00.400Z",
      severity: "Low",
      description: "Process created (EID 4688)",
      commandLine: COMMAND,
      sources: ["Windows Security"],
    }),
  ]);
  expect(rows).toHaveLength(1);
  return rows[0];
}

class CapturingProvider implements AIProvider {
  readonly name = "capture";
  readonly model = "mock-model";
  prompts: string[] = [];
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.prompts.push(req.userPrompt ?? "");
    return { rawText: "{}" };
  }
}

async function promptOf(
  call: (p: AnalysisPipeline) => Promise<unknown>,
  row: ForensicEvent,
): Promise<string> {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-action-tag-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: [row] });
  const provider = new CapturingProvider();
  const pipeline = new AnalysisPipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  await call(pipeline).catch(() => undefined);
  return provider.prompts.join("\n");
}

const lineOf = (prompt: string, text: string): string =>
  prompt.split("\n").find((l) => l.includes(text) && l.includes("2026-01-01T10:00:00")) ?? "";

describe("a merged process row says what was run (#4153)", () => {
  it("keeps the generic text and the stored command apart", () => {
    const row = mergedRow();
    expect(row.description).toBe("A service started a command shell");
    expect(row.commandLine).toBe(COMMAND);
  });

  it("in Watson's case context and in Watson's lookup", () => {
    const row = mergedRow();
    expect(timelineRow(row)).toContain(`A service started a command shell ${TAG}`);
    expect(renderLookup([row]).text).toContain(TAG);
    expect(watsonTimelineBlock(emptyState("c1"), [row], 20_000).text).toContain(TAG);
  });

  it("in the narrative and in Explain this event", async () => {
    const row = mergedRow();
    const narrative = await promptOf((p) => p.generateNarrative("c1"), row);
    expect(lineOf(narrative, row.description)).toContain(TAG);
    const explain = await promptOf((p) => p.explainEvent("c1", row.id), row);
    expect(lineOf(explain, "FOCAL EVENT")).toContain(TAG);
  });

  it("not in the executive summary, whose rows stay as they were", async () => {
    const row = mergedRow();
    const summary = await promptOf((p) => p.executiveSummary("c1"), row);
    expect(lineOf(summary, row.description)).toBe(`[${row.timestamp}] [High] ${row.description}`);
  });

  it("Explain does not repeat a command its wider text already shows", async () => {
    const description = `Process created ${"detail ".repeat(27)}${COMMAND}`;
    expect(description.length).toBeGreaterThan(240);
    expect(description.length).toBeLessThanOrEqual(300);
    const row = ev({ description, commandLine: COMMAND });
    expect(timelineRow(row)).toContain("<cmd:");
    const explain = await promptOf((p) => p.explainEvent("c1", "e1"), row);
    expect(lineOf(explain, "FOCAL EVENT")).not.toContain("<cmd:");
  });

  it("the narrative and Explain say how many records a folded row holds", async () => {
    const row = ev({ description: "Repeated start", count: 30, endTimestamp: "2026-01-01T11:00:00.000Z" });
    for (const call of [
      (p: AnalysisPipeline) => p.generateNarrative("c1"),
      (p: AnalysisPipeline) => p.explainEvent("c1", "e1"),
    ])
      expect(lineOf(await promptOf(call, row), "Repeated start")).toContain(
        "⟨30 times, last at 2026-01-01T11:00",
      );
  });
});

describe("a password in a stored command does not reach the AI through the command tag", () => {
  const COMMANDS: readonly (readonly [string, string])[] = [
    ["mysql.exe", `mysql.exe -uroot -p${PASSWORD} orders`],
    ["curl.exe", `curl.exe -u svc:${PASSWORD} https://files.example/x`],
    ["psexec.exe", `psexec.exe \\\\ws01 -u svc -p ${PASSWORD} ipconfig`],
  ];

  it.each(COMMANDS)("%s, in every reader of the tag", async (processName, commandLine) => {
    const row = ev({ description: "Process created (EID 4688)", processName, commandLine });
    const texts = [
      watsonTimelineBlock(emptyState("c1"), [row], 20_000).text,
      renderLookup([row]).text,
      renderStructuredTags(row),
      await promptOf((p) => p.generateNarrative("c1"), row),
      await promptOf((p) => p.explainEvent("c1", row.id), row),
    ];
    for (const text of texts) {
      const sent = masked(text);
      expect(sent).toContain("<cmd:");
      expect(leak(sent, PASSWORD)).toBe("");
    }
  });
});
