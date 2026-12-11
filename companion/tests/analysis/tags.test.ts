import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { TagsStore, normalizeLabel } from "../../src/analysis/tags.js";

describe("normalizeLabel", () => {
  it("lowercases, trims, and collapses whitespace to hyphens", () => {
    expect(normalizeLabel("  Confirmed   Malicious ")).toBe("confirmed-malicious");
    expect(normalizeLabel("C2 Comms")).toBe("c2-comms");
    expect(normalizeLabel("already-normal")).toBe("already-normal");
  });
});

describe("TagsStore", () => {
  let store: TagsStore;
  beforeEach(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-tags-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new TagsStore(cases);
  });

  // #1480: a rolled-back bulk import takes the tagger's tags on its rows with it, and nothing else.
  it("removeTaggerTagsFor drops only tagger-authored tags on the named ids", async () => {
    await store.add("c1", { targetType: "event", targetId: "e1", author: "tagger:rule-a", label: "x" });
    await store.add("c1", { targetType: "event", targetId: "e1", author: "alice", label: "key-evidence" });
    await store.add("c1", { targetType: "event", targetId: "e2", author: "tagger:rule-a", label: "x" });
    await store.add("c1", { targetType: "ioc", targetId: "e1", author: "tagger:rule-a", label: "x" });
    expect(await store.removeTaggerTagsFor("c1", ["e1", "e9"])).toBe(1);
    expect((await store.load("c1")).map((t) => [t.targetType, t.targetId, t.author])).toEqual([
      ["event", "e1", "alice"],
      ["event", "e2", "tagger:rule-a"],
      ["ioc", "e1", "tagger:rule-a"],
    ]);
    expect(await store.removeTaggerTagsFor("c1", [])).toBe(0);
  });

  // #3582: a rolled-back bulk import removes exactly the tags its tagger created, by tag id.
  it("removeTaggerTagsById drops only tagger-authored tags with the named ids", async () => {
    const a = await store.add("c1", {
      targetType: "event",
      targetId: "e1",
      author: "tagger:rule-a",
      label: "x",
    });
    const kept = await store.add("c1", {
      targetType: "event",
      targetId: "e1",
      author: "tagger:rule-a",
      label: "y",
    });
    const analyst = await store.add("c1", {
      targetType: "event",
      targetId: "e2",
      author: "alice",
      label: "z",
    });
    expect(await store.removeTaggerTagsById("c1", [a.id, analyst.id, a.id, "missing"])).toBe(1);
    expect((await store.load("c1")).map((t) => t.id)).toEqual([kept.id, analyst.id]);
    expect(await store.removeTaggerTagsById("c1", [])).toBe(0);
  });

  it("returns [] when no tags exist", async () => {
    expect(await store.load("c1")).toEqual([]);
  });

  it("adds a tag (server-assigned id + createdAt) and lists it", async () => {
    const t = await store.add("c1", {
      targetType: "ioc",
      targetId: "i1",
      author: "Alice",
      label: "c2-comms",
    });
    expect(t.id).toBeTruthy();
    expect(t.createdAt).toBeTruthy();
    expect(t.author).toBe("Alice");
    const list = await store.load("c1");
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({ targetType: "ioc", targetId: "i1", label: "c2-comms" });
  });

  it("normalizes the label and defaults a blank author to anonymous", async () => {
    const t = await store.add("c1", {
      targetType: "event",
      targetId: "e1",
      author: "   ",
      label: "  Key Evidence ",
    });
    expect(t.author).toBe("anonymous");
    expect(t.label).toBe("key-evidence");
  });

  it("is idempotent per target: re-adding the same label returns the existing tag", async () => {
    const a = await store.add("c1", {
      targetType: "event",
      targetId: "e1",
      author: "Bob",
      label: "Needs Review",
    });
    const b = await store.add("c1", {
      targetType: "event",
      targetId: "e1",
      author: "Carol",
      label: "needs-review",
    });
    expect(b.id).toBe(a.id);
    expect(await store.load("c1")).toHaveLength(1);
  });

  it("allows the same label on different targets", async () => {
    await store.add("c1", { targetType: "event", targetId: "e1", author: "Bob", label: "pivot-point" });
    await store.add("c1", { targetType: "event", targetId: "e2", author: "Bob", label: "pivot-point" });
    expect(await store.load("c1")).toHaveLength(2);
  });

  it("throws on an empty label", async () => {
    await expect(
      store.add("c1", { targetType: "event", targetId: "e1", author: "Bob", label: "   " }),
    ).rejects.toThrow(/label/);
  });

  it("removes a tag by id (returns the removed tag, or null if absent)", async () => {
    const t = await store.add("c1", {
      targetType: "finding",
      targetId: "f1",
      author: "Bob",
      label: "false-positive",
    });
    expect(await store.remove("c1", t.id)).toMatchObject({ id: t.id, label: "false-positive" });
    expect(await store.load("c1")).toHaveLength(0);
    expect(await store.remove("c1", "does-not-exist")).toBeNull();
  });
});
