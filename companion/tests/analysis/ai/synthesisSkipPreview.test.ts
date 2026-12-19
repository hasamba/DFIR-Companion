import { describe, expect, it, vi } from "vitest";
import { skipEmptyTimeline, skipUnchanged } from "../../../src/analysis/ai/synthesisSkip.js";
import { runAiPreview } from "../../../src/analysis/ai/aiPreviewScope.js";
import { emptyState } from "../../../src/analysis/stateTypes.js";
import type { SynthMetaStore } from "../../../src/analysis/synthMeta.js";

// #3902: a preview records nothing — neither skip clears the out-of-date marker inside one.

function fakeMeta() {
  const clearOutOfDate = vi.fn(async () => ({}));
  return { meta: { clearOutOfDate } as unknown as SynthMetaStore, clearOutOfDate };
}

describe("synthesis skips inside an AI preview (#3902)", () => {
  it("skipEmptyTimeline does not clear the marker in a preview", async () => {
    const { meta, clearOutOfDate } = fakeMeta();
    const res = await runAiPreview(() => skipEmptyTimeline(meta, "c1", emptyState("c1"), 1, {}));
    expect(res.outcome).toBe("no-ai-call");
    expect(clearOutOfDate).not.toHaveBeenCalled();
  });

  it("skipUnchanged does not clear the marker in a preview", async () => {
    const { meta, clearOutOfDate } = fakeMeta();
    const res = await runAiPreview(() => skipUnchanged(meta, "c1", emptyState("c1"), 1, {}));
    expect(res.outcome).toBe("no-ai-call");
    expect(clearOutOfDate).not.toHaveBeenCalled();
  });

  it("both still clear the marker outside a preview", async () => {
    const { meta, clearOutOfDate } = fakeMeta();
    await skipEmptyTimeline(meta, "c1", emptyState("c1"), 1, {});
    await skipUnchanged(meta, "c1", emptyState("c1"), 1, {});
    expect(clearOutOfDate).toHaveBeenCalledTimes(2);
  });
});
