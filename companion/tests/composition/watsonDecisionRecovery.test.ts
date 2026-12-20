import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { WatsonChatStore } from "../../src/analysis/ai/watson/chatStore.js";
import type { WatsonProposal } from "../../src/analysis/ai/watson/types.js";
import { recoverWatsonLaunches } from "../../src/composition/watsonVeloRecovery.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #3945: the startup sweep writes the activity record (and the Telegram chat note) of a decision a
// hard stop lost, once, in every open case. A closed case is not written to.

const DETAIL = "Rejected Watson's next step: Pull Security.evtx 4624 on WS-FAKE01";

/** A decision saved by a process that stopped before its record and its note were written. */
const lost = (): WatsonProposal => ({
  id: "wp-1",
  turnId: "t1",
  kind: "next_step_new",
  targetId: "ns-watson-1",
  after: {
    id: "ns-watson-1",
    priority: "high",
    action: "Pull Security.evtx 4624 on WS-FAKE01",
    rationale: "r",
    pointer: "WS-FAKE01",
    author: "watson",
  },
  status: "rejected",
  pendingRecord: {
    action: "reject",
    detail: `${DETAIL} (Telegram user 1, chat 2)`,
    targetType: "next_step",
    targetId: "ns-watson-1",
    actor: "Ana via Telegram",
    at: "2026-03-01T09:30:00.000Z",
    boot: "stopped-process",
  },
  pendingNote: {
    action: "reject",
    actor: "Ana via Telegram",
    at: "2026-03-01T09:30:00.000Z",
    boot: "stopped-process",
  },
});

async function setup() {
  const store = new CaseStore(join(await mkdtemp(join(tmpdir(), "dfir-watson-decision-")), "cases"));
  const chatStore = new WatsonChatStore(store);
  for (const id of ["c1", "closed1"]) {
    await store.createCase({ caseId: id, name: "n", investigator: "i", aiProvider: null });
    const turns = [
      { id: "t1", at: "2026-03-01T09:00:00Z", role: "watson" as const, text: "t", proposalIds: ["wp-1"] },
    ];
    await chatStore.update(id, (c) => ({ ...c, turns, proposals: [lost()] }));
  }
  await store.setCaseStatus("closed1", "closed");
  return { store, chatStore, activity: new ActivityLogStore(store) };
}

describe("startup sweep for decision records lost to a hard stop (#3945)", () => {
  it("an open case gets one record and one note; a second restart adds nothing; a closed case is left", async () => {
    const { store, chatStore, activity } = await setup();
    const changed: string[] = [];
    const lines: string[] = [];
    await recoverWatsonLaunches(store, chatStore, (l) => lines.push(l), {
      activity,
      onChatChange: (id) => changed.push(id),
    });

    const rows = await activity.load("c1");
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      action: "watson.reject",
      actor: "Ana via Telegram",
      targetId: "ns-watson-1",
    });
    expect(rows[0]?.detail).toContain("restored after a restart");
    const notes = (await chatStore.load("c1")).turns.filter((t) => t.role === "system");
    expect(notes.map((t) => t.text)).toEqual([`${DETAIL} from Telegram.`]);
    expect(changed).toEqual(["c1"]);
    expect(lines.some((l) => l.includes("decision record(s) in c1 restored"))).toBe(true);

    await recoverWatsonLaunches(store, chatStore, () => undefined, { activity });
    expect(await activity.load("c1")).toHaveLength(1);
    expect((await chatStore.load("c1")).turns.filter((t) => t.role === "system")).toHaveLength(1);

    expect(await activity.load("closed1")).toEqual([]);
    expect((await chatStore.load("closed1")).proposals[0]?.pendingRecord).toBeDefined();
  });
});
