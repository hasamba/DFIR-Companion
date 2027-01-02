// #3239: published handoffs are write-once records that travel with the case.
import { describe, it, expect } from "vitest";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import {
  HandoffCheckpointStore,
  HANDOFF_CHECKPOINT_DIR,
  newCheckpointId,
  type HandoffCheckpoint,
} from "../../src/analysis/handoffCheckpointStore.js";
import { exportEncryptedCase, importEncryptedCase } from "../../src/analysis/caseExportArchive.js";
import {
  NEVER_SNAPSHOT_STATE_FILES,
  SNAPSHOT_STATE_FILES,
} from "../../src/analysis/investigationStateFiles.js";
import type { HandoffBrief } from "../../src/analysis/handoffBrief.js";

const PASSWORD = "correct horse battery staple";

async function harness(caseId = "INC-1") {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-hc-")));
  await store.createCase({ caseId, name: "n", investigator: "alice", aiProvider: null });
  return { store, checkpoints: new HandoffCheckpointStore(store) };
}

const record = (publishedAt: string, over: Partial<HandoffCheckpoint> = {}): HandoffCheckpoint => ({
  version: 1,
  id: newCheckpointId(publishedAt),
  publishedAt,
  publishedBy: "alice",
  note: "Check WS-03 first.\nThen the DC.",
  brief: { caseId: "INC-1", generatedAt: publishedAt } as unknown as HandoffBrief,
  markdown: "## Handoff Brief — INC-1",
  baseline: { findings: [], questions: [], collections: [], lastImportedAt: "" },
  ...over,
});

describe("HandoffCheckpointStore", () => {
  it("publishes, lists newest first, and reads one back exactly as written", async () => {
    const { checkpoints } = await harness();
    const a = record("2026-12-01T08:00:00.000Z");
    const b = record("2026-12-01T20:00:00.000Z", { publishedBy: "bob" });
    await checkpoints.publish("INC-1", a);
    await checkpoints.publish("INC-1", b);
    const list = await checkpoints.list("INC-1");
    expect(list.map((c) => c.publishedBy)).toEqual(["bob", "alice"]);
    expect(list[1].notePreview).toBe("Check WS-03 first. Then the DC.");
    expect(await checkpoints.get("INC-1", a.id)).toEqual(a);
    expect((await checkpoints.latest("INC-1"))?.id).toBe(b.id);
  });

  it("a retried request with the same id returns the stored checkpoint, not a second one", async () => {
    const { checkpoints } = await harness();
    const first = await checkpoints.publish("INC-1", record("2026-12-01T08:00:00.000Z", { requestId: "r1" }));
    const again = await checkpoints.publish("INC-1", record("2026-12-01T08:00:01.000Z", { requestId: "r1" }));
    expect(first.created).toBe(true);
    expect(again.created).toBe(false);
    expect(again.checkpoint.id).toBe(first.checkpoint.id);
    expect(await checkpoints.list("INC-1")).toHaveLength(1);
  });

  it("lists an unreadable file instead of hiding it, and latest() skips past it", async () => {
    const { store, checkpoints } = await harness();
    const ok = record("2026-12-01T08:00:00.000Z");
    await checkpoints.publish("INC-1", ok);
    const bad = newCheckpointId("2026-12-02T08:00:00.000Z");
    await writeFile(join(store.stateDir("INC-1"), HANDOFF_CHECKPOINT_DIR, `${bad}.json`), '{"version":99}');
    const list = await checkpoints.list("INC-1");
    expect(list[0]).toMatchObject({ id: bad, unreadable: true });
    expect((await checkpoints.latest("INC-1"))?.id).toBe(ok.id);
  });

  it("rejects ids that are not checkpoint ids (no path walking)", async () => {
    const { checkpoints } = await harness();
    expect(await checkpoints.get("INC-1", "../case")).toBeNull();
  });

  it("is never snapshotted or restored by a backup (a restore must not erase a handoff)", () => {
    expect(SNAPSHOT_STATE_FILES.some((f) => f.startsWith(HANDOFF_CHECKPOINT_DIR))).toBe(false);
    expect(NEVER_SNAPSHOT_STATE_FILES).toContain(HANDOFF_CHECKPOINT_DIR);
  });

  it("survives .dfircase export and import, frozen content untouched under a new case id", async () => {
    const { store, checkpoints } = await harness();
    const c = record("2026-12-01T08:00:00.000Z");
    await checkpoints.publish("INC-1", c);
    const archive = await exportEncryptedCase(store, "INC-1", PASSWORD);
    await importEncryptedCase(store, archive, PASSWORD, { targetCaseId: "INC-2" });
    const restored = await checkpoints.get("INC-2", c.id);
    // A published handoff is a historical record: it keeps the case id it was published under.
    expect(restored).toEqual(c);
    const raw = await readFile(join(store.stateDir("INC-2"), HANDOFF_CHECKPOINT_DIR, `${c.id}.json`), "utf8");
    expect(JSON.parse(raw).markdown).toBe("## Handoff Brief — INC-1");
  });
});
