import { describe, it, expect, afterEach } from "vitest";
import { createHash } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { AnalyzeRequest } from "../../src/providers/provider.js";

// #4417: a provider refusal shrinks the SECOND send. The rows chosen for the first send must stay
// exactly what they were before that change, for a case the size budget trims. Temp case root only.

// Letters, not numbers, so no two rows fold into one grouped entry.
const word = (i: number): string =>
  [i % 26, Math.floor(i / 26) % 26, 7].map((n) => String.fromCharCode(97 + n)).join("");

function ev(i: number): ForensicEvent {
  return {
    id: `e${i}`,
    timestamp: new Date(Date.UTC(2026, 3, 22, 10, 0, i)).toISOString(),
    description: `ACME-DC01 ran tool ${word(i)} for alice: ${"argument ".repeat(25)}`,
    severity: i % 10 === 0 ? "Critical" : "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "ACME-DC01",
    sources: ["Sysmon"],
  };
}

afterEach(() => {
  delete process.env.DFIR_AI_CONTEXT_TOKENS;
  delete process.env.DFIR_AI_MAX_TOKENS;
});

describe("synthesis first send under a small window (#4417)", () => {
  it("sends the same rows and prompt as before the shrink-on-refusal change", async () => {
    process.env.DFIR_AI_CONTEXT_TOKENS = "30000";
    process.env.DFIR_AI_MAX_TOKENS = "2000";
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-firstsend-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(cases);
    const s = emptyState("c1");
    for (let i = 0; i < 500; i++) s.forensicTimeline.push(ev(i));
    await stateStore.save(s);

    const sent: string[] = [];
    const provider = {
      name: "fake",
      model: "fake",
      analyze: async (req: AnalyzeRequest) => {
        sent.push(req.userPrompt);
        return { rawText: JSON.stringify({ findings: [], summary: "ok" }) };
      },
    };
    await new AnalysisPipeline({
      stateStore,
      synthesisProvider: provider,
      imageLoader: async () => ({ data: Buffer.from(""), mediaType: "image/png" }) as never,
      retries: 0,
      backoffMs: 0,
    }).synthesize("c1");

    // The row lines only: other prompt text may change, the rows chosen for the first send may not.
    const rows = sent[0].split("\n").filter((line) => /^~?\s*\[e\d+\]/.test(line));
    expect([rows.length, createHash("sha256").update(rows.join("\n")).digest("hex")]).toEqual([
      220,
      "7f05186a692caa00c8ccbb463b8af64c794039eb4d2c5872496ab54f260bd4d2",
    ]);
  });
});
