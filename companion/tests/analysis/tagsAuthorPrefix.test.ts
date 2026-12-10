// #3505: the tagger's event tags whose author starts with a prefix — how the trusted-activity route
// reads only the trusted tags instead of asking for tags on every forensic row.
import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { TagsStore } from "../../src/analysis/tags.js";

const PREFIX = "tagger:trusted-activity:";

async function storeWith() {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-tags-prefix-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return new TagsStore(cases);
}

describe("TagsStore.taggerTagsByAuthorPrefix (#3505)", () => {
  it("returns only the tagger's event tags under the prefix, in write order", async () => {
    const tags = await storeWith();
    await tags.addMany("c1", [
      {
        targetType: "event",
        targetId: "e2",
        label: "trusted-activity",
        author: `${PREFIX}ours:203.0.113.10`,
      },
      { targetType: "event", targetId: "e1", label: "rule-x", author: "tagger:rule-x" },
      {
        targetType: "event",
        targetId: "e1",
        label: "trusted-activity",
        author: `${PREFIX}responder:203.0.113.11`,
      },
      { targetType: "ioc", targetId: "i1", label: "trusted-activity", author: `${PREFIX}ours:203.0.113.10` },
      { targetType: "event", targetId: "e3", label: "trusted-activity", author: "alice" },
      // Case-sensitive like startsWith: an upper-case lookalike is not a match.
      {
        targetType: "event",
        targetId: "e4",
        label: "trusted-activity",
        author: "tagger:TRUSTED-ACTIVITY:ours:x",
      },
      // The prefix's successor character (":" + 1 = ";") sits just past the range.
      { targetType: "event", targetId: "e5", label: "trusted-activity", author: "tagger:trusted-activity;x" },
    ]);
    const got = await tags.taggerTagsByAuthorPrefix("c1", PREFIX);
    expect(got.map((t) => [t.targetId, t.author])).toEqual([
      ["e2", `${PREFIX}ours:203.0.113.10`],
      ["e1", `${PREFIX}responder:203.0.113.11`],
    ]);
  });

  it("answers an empty list on a case with no tags", async () => {
    const tags = await storeWith();
    expect(await tags.taggerTagsByAuthorPrefix("c1", PREFIX)).toEqual([]);
  });

  it("refuses a prefix outside the tagger's authors", async () => {
    const tags = await storeWith();
    await expect(tags.taggerTagsByAuthorPrefix("c1", "alice")).rejects.toThrow(/tagger/);
  });
});
