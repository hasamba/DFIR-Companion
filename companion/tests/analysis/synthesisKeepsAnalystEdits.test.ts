import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { editAnalystText } from "../../src/analysis/analystEdits.js";
import { editAnalystAnswer } from "../../src/analysis/timeline/analystQuestions.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";

// #3215: a whole synthesis run (fold + locked persist) keeps the analyst's text and answers, and
// records the model's different text beside them. Synthetic data only.

const AT = "2026-12-01T00:00:00.000Z";

class Fixed implements AIProvider {
  readonly name = "fixed";
  readonly model = "fixed-1";
  readonly prompts: string[] = [];
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.prompts.push(req.userPrompt);
    return {
      rawText: JSON.stringify({
        findings: [],
        iocs: [],
        mitreTechniques: [],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
        summary: "Model summary",
        attackerPath: "Model attack path",
        narrativeTimeline: "Model story",
        keyQuestions: [
          {
            id: "q1",
            question: "Was data exfiltrated?",
            status: "answered",
            answer: "No exfiltration observed",
            pointer: "",
          },
        ],
      }),
    };
  }
}

const ev: ForensicEvent = {
  id: "e1",
  timestamp: "2026-06-02T03:10:00Z",
  description: "rclone.exe copy C:\\share remote:bucket",
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "ws-lab-07",
};

describe("synthesis keeps analyst edits end to end", () => {
  it("keeps the Attack Path, narrative and answer, with the model's text waiting beside them", async () => {
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-synth-edit-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
    const stateStore = new StateStore(cases);
    let st: InvestigationState = {
      ...emptyState("c1"),
      forensicTimeline: [ev],
      keyQuestions: [
        { id: "q1", question: "Was data exfiltrated?", status: "unknown", answer: "", pointer: "" },
      ],
    };
    st = editAnalystText(st, "attackerPath", "Analyst attack path", "alice", AT);
    st = editAnalystText(st, "narrativeTimeline", "Analyst story", "alice", AT);
    st = {
      ...st,
      keyQuestions: editAnalystAnswer(
        st.keyQuestions,
        "q1",
        { answer: "Yes, via rclone to cloud storage", status: "answered" },
        "alice",
        AT,
      ),
    };
    await stateStore.save(st);
    const model = new Fixed();
    const pipeline = new AnalysisPipeline({
      provider: model,
      stateStore,
      stateLock: new StateLock(),
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    await pipeline.synthesize("c1");
    const out = await stateStore.load("c1");

    expect(out.lastSummary).toBe("Model summary");
    expect(out.attackerPath).toBe("Analyst attack path");
    expect(out.analystEdits?.attackerPath).toMatchObject({
      editedBy: "alice",
      aiVersion: "Model attack path",
    });
    expect(out.narrativeTimeline).toBe("Analyst story");
    expect(out.analystEdits?.narrativeTimeline?.aiVersion).toBe("Model story");
    const q = out.keyQuestions.find((x) => x.id === "q1");
    expect(q).toMatchObject({ status: "answered", answer: "Yes, via rclone to cloud storage" });
    expect(q?.analystEdit?.aiVersion).toMatchObject({
      status: "answered",
      answer: "No exfiltration observed",
    });
    // The model was told the answer is the analyst's.
    expect(model.prompts.join("\n")).toContain("[answer written by the analyst]");
  });
});
