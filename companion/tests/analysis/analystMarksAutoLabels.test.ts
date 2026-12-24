import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { TAGGER_AUTHOR_PREFIX } from "../../src/analysis/superTimeline.js";
import { analystDecisionBlocks } from "../../src/analysis/ai/analystContext.js";
import { stateEventResolver } from "../../src/analysis/eventAliasLookup.js";
import { emptyState } from "../../src/analysis/stateTypes.js";

// The question chat is told to weigh the analyst's marks as the analyst's own judgement, so a label a
// detection rule attached must never be listed among them.
describe("the analyst's marks in the question chat", () => {
  it("lists the analyst's labels and leaves out the ones a rule attached", async () => {
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-marks-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
    const tagsStore = new TagsStore(cases);
    const label = (targetId: string, text: string, author: string) =>
      tagsStore.add("c1", { targetType: "event", targetId, label: text, author });
    await label("e1", "possible-aof", `${TAGGER_AUTHOR_PREFIX}some_rule`);
    await label("e2", "key-evidence", "analyst");
    const text = await analystDecisionBlocks(
      { opts: { tagsStore } },
      "c1",
      stateEventResolver(emptyState("c1")),
    );
    expect(text).toContain("key-evidence");
    expect(text).not.toContain("possible-aof");
  });
});
