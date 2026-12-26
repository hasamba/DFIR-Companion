import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { runAiPreview } from "../../../src/analysis/ai/aiPreviewScope.js";
import { previewWatsonRound } from "../../../src/analysis/ai/watson/preview.js";
import { END_LINE, printedKey, type PrintedKey } from "../../helpers/keyRowFixtures.js";
import { CASE, Scripted, call, calls, final, toolHarness } from "./roundToolsFixtures.js";

// #4284: shipped key lines the analyst pasted to Watson, in every text a Watson send carries.

const shipped = (key: PrintedKey, end = false): string =>
  key.lines
    .filter((l) => end || l !== END_LINE)
    .map((l, i) => `Jan  1 10:00:${String(i % 60).padStart(2, "0")} host-a app[7]: ${l}`)
    .join("\n");

const outbound = (p: Scripted): string => JSON.stringify([p.sent, p.analyzed]);

function expectHidden(out: string, key: PrintedKey): void {
  expect(out).toContain("[REDACTED_SECRET]");
  expect([...key.full, key.last].filter((line) => out.includes(line))).toEqual([]);
}

async function withPaste(p: Scripted, text: string, maxToolCalls = 4, unread = true) {
  const h = await toolHarness(p, { anonymize: true, maxToolCalls });
  await writeFile(join(h.ctx.cases.importsDir(CASE), "p1.txt"), text, "utf8");
  const chat = await h.chatStore.load(CASE);
  await h.chatStore.save(CASE, {
    ...chat,
    pastes: [
      {
        id: "p1",
        storedName: "p1.txt",
        filename: "p1.log",
        bytes: text.length,
        lines: text.split("\n").length,
        at: "2026-11-01T00:00:00Z",
      },
    ],
    unreadPasteIds: unread ? ["p1"] : [],
  });
  return h;
}

describe("shipped key lines pasted to Watson (#4284)", () => {
  it("the question, with no END line", async () => {
    const key = printedKey();
    const p = new Scripted([final()]);
    const h = await toolHarness(p, { anonymize: true });
    await h.run(`what is this?\n${shipped(key)}`);
    expectHidden(outbound(p), key);
    expect((await h.chatStore.load(CASE)).turns[0].text).toContain(key.full[0]);
  });

  it("the hop mode send, which carries no key lines beside the prompt", async () => {
    const key = printedKey();
    const p = new Scripted([]);
    const h = await toolHarness(p, { anonymize: true, maxToolCalls: 0 });
    await h.run(`what is this?\n${shipped(key)}`);
    expect(p.analyzed).toHaveLength(1);
    expect(p.analyzed[0]).not.toHaveProperty("maskKeyLines");
    expectHidden(JSON.stringify(p.analyzed), key);
  });

  it("the follow-up round, with a complete key longer than the recent-chat clip", async () => {
    const key = printedKey(26);
    const p = new Scripted([final(), final()]);
    const h = await toolHarness(p, { anonymize: true });
    await h.run(`what is this?\n${shipped(key, true)}`);
    await h.run("and who printed it?");
    expectHidden(JSON.stringify(p.sent[1]), key);
  });

  it("the paste head", async () => {
    // The head is cut at 6000 characters, so the END line is never in the prompt.
    const key = printedKey(48);
    const filler = Array.from({ length: 30 }, (_, i) => `Jan  1 09:59:00 host-a cron[2]: tick ${i}`);
    const p = new Scripted([final()]);
    const h = await withPaste(p, [...filler, shipped(key, true)].join("\n"));
    await h.run("what did I paste?");
    expectHidden(outbound(p), key);
  });

  it("the paste_search and history_search tool results", async () => {
    const key = printedKey();
    const p = new Scripted([calls(call("paste_search", { pasteId: "p1", terms: ["app"] })), final()]);
    const h = await withPaste(p, shipped(key), 4, false);
    await h.run("search my paste");
    expectHidden(JSON.stringify(p.sent[1].transcript), key);

    const old = printedKey(26);
    const q = new Scripted([final(), calls(call("history_search", { terms: ["what is this"] })), final()]);
    const g = await toolHarness(q, { anonymize: true });
    await g.run(`what is this?\n${shipped(old, true)}`);
    await g.run("search the history");
    expectHidden(JSON.stringify(q.sent[2].transcript), old);
  });

  it("the preview, in tool mode and in hop mode", async () => {
    for (const cap of [4, 0]) {
      const key = printedKey();
      const h = await withPaste(new Scripted([]), shipped(key), cap);
      const res = await runAiPreview(() => previewWatsonRound(h.ctx, CASE, "what did I paste?"));
      expect(res.outcome).toBe("captured");
      if (res.outcome !== "captured") continue;
      expectHidden(res.call.maskedPrompt, key);
    }
  });
});
