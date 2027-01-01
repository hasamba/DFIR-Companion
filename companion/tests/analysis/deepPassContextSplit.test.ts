import { describe, it, expect } from "vitest";
import { executeDeepPassBatches } from "../../src/analysis/deepPassExecution.js";
import { ProviderError } from "../../src/providers/provider.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4417: a batch the model refuses as too long is read as two halves, one level deep.

const batch = ["e0", "e1", "e2", "e3", "e4"].map((id) => ({ id }) as ForensicEvent);

async function run(refuse: (prompt: string) => Error | undefined, stop?: AbortController) {
  const sent: string[] = [];
  const logged: string[] = [];
  const result = await executeDeepPassBatches({
    batches: [batch],
    floor: "Low",
    selectionHash: "a".repeat(64),
    validEventIds: new Set(batch.map((e) => e.id)),
    digestBudget: 100_000,
    renderBatch: (rows) => rows.map((e) => e.id).join(" "),
    observe: async (prompt) => {
      sent.push(prompt);
      const error = refuse(prompt);
      if (error) {
        stop?.abort();
        throw error;
      }
      return { observations: [{ summary: `read ${prompt}`, eventIds: prompt.split(" ") }] };
    },
    onFailure: (m) => logged.push(m),
    ...(stop ? { signal: stop.signal } : {}),
  });
  return { result, sent, logged };
}

const tooLong = () => new ProviderError("prompt is too long", "context");

describe("deep pass batch split (#4417)", () => {
  it("sends both halves of a refused batch, so no row is dropped", async () => {
    const { result, sent } = await run((p) => (p.split(" ").length > 3 ? tooLong() : undefined));
    expect(sent).toEqual(["e0 e1 e2 e3 e4", "e0 e1 e2", "e3 e4"]);
    expect(result.batchesFailed).toBe(0);
    expect(result.observations.flatMap((o) => o.eventIds)).toEqual(["e0", "e1", "e2", "e3", "e4"]);
  });

  it("splits once only, then counts the batch as failed and says what to change", async () => {
    const { result, sent, logged } = await run((p) => (p.includes("e0") ? tooLong() : undefined));
    expect(sent).toHaveLength(3);
    expect(result.batchesFailed).toBe(1);
    expect(result.observations).toHaveLength(1); // the other half was still read
    expect(logged.at(-1)).toContain("DFIR_AI_SYNTH_MAX_EVENTS");
  });

  it("does not split an unrelated failure", async () => {
    const { result, sent } = await run(() => new ProviderError("HTTP 400", "other"));
    expect(sent).toHaveLength(1);
    expect(result.batchesFailed).toBe(1);
  });

  it("sends no half after a cancel", async () => {
    const { result, sent } = await run(tooLong, new AbortController());
    expect(sent).toHaveLength(1);
    expect(result.aborted).toBe(true);
  });

  it("checkpoints nothing when cancelled between the halves, so a resume reads both again", async () => {
    const stop = new AbortController();
    const saved: number[] = [];
    const result = await executeDeepPassBatches({
      batches: [batch],
      floor: "Low",
      selectionHash: "a".repeat(64),
      validEventIds: new Set(batch.map((e) => e.id)),
      digestBudget: 100_000,
      renderBatch: (rows) => rows.map((e) => e.id).join(" "),
      observe: async (prompt) => {
        if (prompt.split(" ").length > 3) throw tooLong();
        stop.abort(); // the first half is read, then the analyst cancels
        return { observations: [] };
      },
      onFailure: () => undefined,
      onCheckpoint: async (c) => void saved.push(c.nextBatch),
      signal: stop.signal,
    });
    expect(result.aborted).toBe(true);
    expect(saved).toEqual([]);
  });
});
