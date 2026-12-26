import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { AnonControlStore } from "../../src/analysis/anonControl.js";
import { FalsePositiveStore } from "../../src/analysis/falsePositive.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { searchSuperTimeline } from "../../src/analysis/ai/watson/superTimelineSearch.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { printedKey, rowsOf, stateWith } from "../helpers/keyRowFixtures.js";
import { ctxOf, readerOf, sup } from "./watson/superSearchFixtures.js";

// #4277: the AI paths that hand the masker their rows.

class Capture implements AIProvider {
  name = "capturing";
  model = "test";
  readonly requests: AnalyzeRequest[] = [];
  constructor(private readonly body: string) {}
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.requests.push(req);
    return { rawText: this.body };
  }
}

async function harness(forensic: ForensicEvent[], raw: ForensicEvent[], body: string) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-key-rows-paths-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  await stateStore.save(stateWith(forensic));
  const superTimelineStore = new SuperTimelineStore(cases);
  if (raw.length) await superTimelineStore.append("c1", raw);
  const anonStore = new AnonControlStore(cases);
  await anonStore.save("c1", { ...(await anonStore.load("c1")), enabled: true });
  const falsePositiveStore = new FalsePositiveStore(cases);
  const provider = new Capture(body);
  const pipeline = new AnalysisPipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    superTimelineStore,
    anonStore,
    falsePositiveStore,
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  return { pipeline, provider, anonStore, falsePositiveStore, stateStore };
}

const sent = (provider: Capture): string => provider.requests.map((r) => r.userPrompt).join("\n");

describe("key lines on the AI paths (#4277)", () => {
  it("synthesis hides them even when the analyst set the BEGIN row aside", async () => {
    const key = printedKey();
    const events = rowsOf(key.lines, "k");
    const h = await harness(events, [], JSON.stringify({ findings: [], summary: "s" }));
    await h.falsePositiveStore.save("c1", [
      { id: "m1", kind: "event", ref: "k0", markedAt: "2026-01-01T00:00:00Z" } as never,
    ]);
    await h.pipeline.synthesize("c1", { force: true });
    expect(sent(h.provider)).toContain("[REDACTED_SECRET]");
    for (const line of [...key.full, key.last]) expect(sent(h.provider)).not.toContain(line);
    expect((await h.stateStore.load("c1")).forensicTimeline.map((e) => e.description)).toEqual(
      expect.arrayContaining(events.map((e) => e.description)),
    );
  });

  it("the view summary hides them in raw rows, and never passes those rows to the provider", async () => {
    const key = printedKey();
    const [begin, ...body] = rowsOf(key.lines, "k", 0, { severity: "Info" });
    const h = await harness([begin], body, JSON.stringify({ markdown: "# R" }));
    await h.pipeline.viewSummary("c1", {});
    expect(sent(h.provider)).toContain("[REDACTED_SECRET]");
    for (const line of [...key.full, key.last]) expect(sent(h.provider)).not.toContain(line);
    expect(h.provider.requests[0]).not.toHaveProperty("maskRows");
  });

  it("Watson's super-timeline search hides them, and keeps the rows it shows whole", async () => {
    const key = printedKey();
    const [begin, ...body] = rowsOf(key.lines, "k", 0, { severity: "Info" });
    const h = await harness([begin], [], "{}");
    const run = (anonStore?: AnonControlStore) =>
      searchSuperTimeline(
        ctxOf({}, { anonStore }),
        readerOf(body),
        "c1",
        stateWith([begin]),
        sup({ text: "Elastic" }),
      );
    const out = await run(h.anonStore);
    for (const line of [...key.full, key.last]) expect(out.excerpt.text).not.toContain(line);
    expect(out.shown.map((e) => e.description)).toContain(body[0].description);
    await h.anonStore.save("c1", { ...(await h.anonStore.load("c1")), redactSecrets: false });
    expect((await run(h.anonStore)).excerpt.text).toContain(key.full[0]);
  });
});
