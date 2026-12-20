import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { WatsonChatStore } from "../../src/analysis/ai/watson/chatStore.js";
import { WATSON_LOST_TO_RESTART_TEXT } from "../../src/analysis/ai/watson/strandedTurns.js";
import { recoverWatsonLaunches } from "../../src/composition/watsonVeloRecovery.js";
import { WatsonMirrorStore } from "../../src/integrations/telegram/watsonMirrorStore.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #3938: a batch of Telegram questions is confirmed to Telegram once accepted, but their rounds run
// one after another in the background. A hard stop before they run must not lose them silently: each
// accepted question is on disk, and the startup sweep writes it into the chat with the lost note.

const ACTOR = "555 via telegram";

async function setup() {
  const root = await mkdtemp(join(tmpdir(), "dfir-watson-lostq-"));
  const store = new CaseStore(join(root, "cases"));
  for (const id of ["c1", "closed1"])
    await store.createCase({ caseId: id, name: "n", investigator: "i", aiProvider: null });
  const file = join(root, "notifications", "watson-mirror.json");
  return { store, chatStore: new WatsonChatStore(store), file };
}

describe("startup sweep for accepted Telegram questions (#3938)", () => {
  it("a batch accepted before a hard stop gets one turn and one lost note each, and no answer", async () => {
    const { store, chatStore, file } = await setup();
    const before = new WatsonMirrorStore(file); // the process that stopped
    for (let n = 1; n <= 5; n++)
      await before.acceptInbound({
        key: `555:${n}`,
        caseId: "c1",
        text: `q${n}?`,
        actor: ACTOR,
        at: new Date().toISOString(),
      });

    const after = new WatsonMirrorStore(file); // the restarted process: same file, nothing claimed
    const changed: string[] = [];
    const lines: string[] = [];
    await recoverWatsonLaunches(store, chatStore, (l) => lines.push(l), {
      acceptedQuestions: after,
      onChatChange: (id) => changed.push(id),
    });

    const turns = (await chatStore.load("c1")).turns;
    expect(turns).toHaveLength(10);
    for (let n = 1; n <= 5; n++) {
      expect(turns[2 * n - 2]).toMatchObject({
        role: "analyst",
        text: `q${n}?`,
        actor: ACTOR,
        inboundId: `555:${n}`,
      });
      expect(turns[2 * n - 1]).toMatchObject({
        role: "system",
        error: true,
        text: WATSON_LOST_TO_RESTART_TEXT,
      });
    }
    expect(turns.some((t) => t.role === "watson")).toBe(false);
    expect(await after.acceptedInbound()).toEqual([]); // cleared once written
    expect(changed).toEqual(["c1"]); // the dashboard and the Telegram mirror are told
    expect(lines.some((l) => l.includes("c1") && l.includes("marked lost"))).toBe(true);

    // A second restart adds nothing.
    await recoverWatsonLaunches(store, chatStore, () => undefined, {
      acceptedQuestions: new WatsonMirrorStore(file),
    });
    expect((await chatStore.load("c1")).turns).toHaveLength(10);
  });

  it("a question this process took on is left to its own round", async () => {
    const { store, chatStore, file } = await setup();
    const mirrors = new WatsonMirrorStore(file);
    expect(mirrors.claimInbound("555:9")).toBe(true);
    await mirrors.acceptInbound({
      key: "555:9",
      caseId: "c1",
      text: "mine?",
      actor: ACTOR,
      at: new Date().toISOString(),
    });
    await recoverWatsonLaunches(store, chatStore, () => undefined, { acceptedQuestions: mirrors });
    expect((await chatStore.load("c1")).turns).toEqual([]);
    expect((await mirrors.acceptedInbound()).map((r) => r.key)).toEqual(["555:9"]);
  });

  it("a record for a closed case is dropped without writing to it", async () => {
    const { store, chatStore, file } = await setup();
    await store.setCaseStatus("closed1", "closed");
    const mirrors = new WatsonMirrorStore(file);
    await mirrors.acceptInbound({
      key: "555:3",
      caseId: "closed1",
      text: "late?",
      actor: ACTOR,
      at: new Date().toISOString(),
    });
    await recoverWatsonLaunches(store, chatStore, () => undefined, {
      acceptedQuestions: new WatsonMirrorStore(file),
    });
    expect((await chatStore.load("closed1")).turns).toEqual([]);
    expect(await mirrors.acceptedInbound()).toEqual([]);
  });
});
