import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { WatsonChatStore } from "../../src/analysis/ai/watson/chatStore.js";
import { WATSON_LOST_TO_RESTART_TEXT } from "../../src/analysis/ai/watson/strandedTurns.js";
import { recoverWatsonLaunches } from "../../src/composition/watsonVeloRecovery.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #2774: a Watson reaction scheduled before a restart is re-armed by the startup recovery loop.

describe("recoverWatsonLaunches re-arms pending reactions (#2774)", () => {
  it("asks the reactor to resume every listed case", async () => {
    const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-watson-react-rec-")));
    await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    await store.createCase({ caseId: "c2", name: "n", investigator: "i", aiProvider: null });
    const chatStore = new WatsonChatStore(store);
    const resumed: string[] = [];
    const reactor = { resume: async (caseId: string) => void resumed.push(caseId) };
    await recoverWatsonLaunches(store, chatStore, () => undefined, { watsonReactor: reactor });
    expect(resumed.sort()).toEqual(["c1", "c2"]);
  });

  it("a case whose resume fails is logged and the next case still resumes", async () => {
    const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-watson-react-rec-")));
    await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    await store.createCase({ caseId: "c2", name: "n", investigator: "i", aiProvider: null });
    const lines: string[] = [];
    const resumed: string[] = [];
    const reactor = {
      resume: async (caseId: string) => {
        if (caseId === "c1") throw new Error("boom");
        resumed.push(caseId);
      },
    };
    await recoverWatsonLaunches(store, new WatsonChatStore(store), (l) => lines.push(l), {
      watsonReactor: reactor,
    });
    expect(resumed).toEqual(["c2"]);
    expect(lines.some((l) => l.includes("c1") && l.includes("boom"))).toBe(true);
  });
});

describe("recoverWatsonLaunches marks an answer lost to a restart (#3790)", () => {
  const analystTurn = { id: "wt-a", at: "2026-01-01T00:00:00.000Z", role: "analyst" as const, text: "q" };

  it("an open case with a trailing analyst turn gets the note; a closed case is left as it is", async () => {
    const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-watson-lost-rec-")));
    await store.createCase({ caseId: "open1", name: "n", investigator: "i", aiProvider: null });
    await store.createCase({ caseId: "closed1", name: "n", investigator: "i", aiProvider: null });
    const chatStore = new WatsonChatStore(store);
    for (const id of ["open1", "closed1"])
      await chatStore.update(id, (c) => ({ ...c, turns: [analystTurn] }));
    await store.setCaseStatus("closed1", "closed");
    const lines: string[] = [];
    await recoverWatsonLaunches(store, chatStore, (l) => lines.push(l));
    const open = (await chatStore.load("open1")).turns;
    expect(open).toHaveLength(2);
    expect(open[1]).toMatchObject({ role: "system", error: true, text: WATSON_LOST_TO_RESTART_TEXT });
    expect((await chatStore.load("closed1")).turns).toHaveLength(1);
    expect(lines.some((l) => l.includes("open1") && l.includes("marked lost"))).toBe(true);
  });
});
