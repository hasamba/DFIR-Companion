import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { runAiPreview } from "../../../src/analysis/ai/aiPreviewScope.js";
import { previewWatsonRound } from "../../../src/analysis/ai/watson/preview.js";
import { END_LINE, keyLine, printedKey, type PrintedKey } from "../../helpers/keyRowFixtures.js";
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

// #4287: a length limit cuts inside a key line, and the piece that is left matches no whole line.

/** No 16 characters in a row of any key line. */
function expectNoPiece(out: string, key: PrintedKey): void {
  const windows = [...key.full, key.last].flatMap((line) =>
    Array.from({ length: line.length - 15 }, (_, i) => line.slice(i, i + 16)),
  );
  expect(windows.filter((w) => out.includes(w))).toEqual([]);
}

const PREFIX = "Jan  1 10:00:00 host-a app[7]: ";
const NEEDLE = "needle";

/**
 * One record on one line, longer than the 2000-character search window around NEEDLE. The window
 * starts 19 characters before the end of a key line and ends 19 characters into the next one.
 */
function oneLineRecord(key: PrintedKey): string {
  const [begin, a, b, c] = key.lines;
  const head = [begin, a, b].map((l) => `${PREFIX}${l}`).join(" ");
  const left = "-".repeat(979);
  const right = "-".repeat(973 - PREFIX.length);
  return `${head} ${left} ${NEEDLE} ${right} ${PREFIX}${c} ${PREFIX}${key.last}`.replace(/ {2,}/g, " ");
}

/** A lead of dashes that puts the `max` cut `keep` characters into `line` of `body`. */
function cutInto(body: string, line: string, max: number, keep: number): string {
  const text = `${"-".repeat(max - keep - body.indexOf(line) - 1)}\n${body}`;
  expect(text.slice(0, max).endsWith(`: ${line.slice(0, keep)}`)).toBe(true);
  return text;
}

describe("a piece of a key line that a cut leaves (#4287)", () => {
  it("an earlier chat turn cut at 1200 characters", async () => {
    const key = printedKey(8);
    const p = new Scripted([final(), final()]);
    const h = await toolHarness(p, { anonymize: true });
    await h.run(cutInto(shipped(key, true), key.full[5], 1200, 21));
    await h.run("and who printed it?");
    const out = JSON.stringify(p.sent[1]);
    expect(out).toContain("[REDACTED_SECRET]");
    expectNoPiece(out, key);
  });

  it("both sides of a long history line found by a search", async () => {
    const key = printedKey();
    const q = new Scripted([final(), calls(call("history_search", { terms: [NEEDLE] })), final()]);
    const h = await toolHarness(q, { anonymize: true });
    await h.run(oneLineRecord(key));
    await h.run("search the history");
    const out = JSON.stringify(q.sent[2].transcript);
    expect(out).toContain("[clipped] [REDACTED_SECRET]");
    expect(out).toContain("[REDACTED_SECRET] …[clipped]");
    expectNoPiece(out, key);
  });

  it("both sides of a one-line paste record found by a search", async () => {
    const key = printedKey();
    const p = new Scripted([calls(call("paste_search", { pasteId: "p1", terms: [NEEDLE] })), final()]);
    const h = await withPaste(p, oneLineRecord(key), 4, false);
    await h.run("search my paste");
    const out = JSON.stringify(p.sent[1].transcript);
    expect(out).toContain("[clipped] [REDACTED_SECRET]");
    expect(out).toContain("[REDACTED_SECRET] …[clipped]");
    expectNoPiece(out, key);
  });

  it("the head of a one-line paste", async () => {
    const key = printedKey();
    const body = [key.lines[0], ...key.full].map((l) => `${PREFIX}${l}`).join(" ");
    // The head row is "1: " and the text, cut at 6000 characters together.
    const lead = "-".repeat(5997 - 19 - body.indexOf(key.full[2]) - 1);
    const p = new Scripted([final()]);
    const h = await withPaste(p, `${lead} ${body}`);
    await h.run("what did I paste?");
    expectNoPiece(outbound(p), key);
    expect(outbound(p)).toContain("[REDACTED_SECRET]");
  });

  it("a message cut at its 8000-character limit", async () => {
    // The whole line is never known. 19 is not a length the short-last-line rule takes.
    const random = (s: string): boolean => /[a-z]/.test(s) && /[A-Z]/.test(s) && /[0-9]/.test(s);
    let third = keyLine(64);
    while (!random(third.slice(0, 19))) third = keyLine(64);
    const base = printedKey(2);
    const full = [...base.full, third];
    const key = { full, last: base.last, lines: [base.lines[0], ...full, base.last, END_LINE] };
    const p = new Scripted([final()]);
    const h = await toolHarness(p, { anonymize: true });
    await h.run(cutInto(shipped(key), third, 8000, 19));
    const out = outbound(p);
    expect(out).not.toContain(third.slice(0, 16));
    expectNoPiece(out, key);
  });
});
