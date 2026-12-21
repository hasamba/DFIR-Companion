import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { AiControlStore } from "../../src/analysis/aiControl.js";
import { SlashCommandChannelStore } from "../../src/analysis/slashCommandStore.js";
import { resetLimiters } from "../../src/http/rateLimiter.js";
import { sharedTelegramLimiters } from "../../src/analysis/notify/telegramRateLimiter.js";
import { createApp } from "../../src/server.js";
import { WatsonChatStore } from "../../src/analysis/ai/watson/chatStore.js";
import type { WatsonProposal } from "../../src/analysis/ai/watson/types.js";
import { type AcceptedPress, WatsonMirrorStore } from "../../src/integrations/telegram/watsonMirrorStore.js";
import { parseMirrorCallback } from "../../src/integrations/telegram/watsonMirrorActions.js";
import { createWatsonMirrorLink } from "../../src/composition/watsonMirrorWiring.js";
import { resetMirrorPressLimiter, TOAST } from "../../src/routes/watsonMirrorCallback.js";

// #3941: a batch of Apply / Reject presses is confirmed to Telegram before every press is handled.
// A hard stop in that gap must not drop the analyst's decision silently: each accepted press is on
// disk before the batch is confirmed, and the next start decides it once, through the live path.
// Synthetic data only.

const SECRET = "telegram-secret";
const CHAT = 555;
const ALICE = { id: 555, username: "alice_ir", first_name: "Alice" };
const ALICE_ACTOR = "@alice_ir (via Telegram)";

let root: string;
let store: CaseStore;
let chatStore: WatsonChatStore;
let mirrorFile: string;
let bindingsFile: string;
let activity: ActivityLogStore;
let stateStore: StateStore;
let apps: Array<ReturnType<typeof createApp>>;
let sent: Array<{ chat_id: string; text: string; reply_markup?: Markup }>;
let updateId = 0;
/** Updates the mock Bot API hands the poller once; every poll after that is empty. */
let batch: unknown[] = [];
/** What the next getUpdates call saw: the poller confirms the previous batch with that call. */
let onConfirm: (() => Promise<void>) | undefined;

type Markup = { inline_keyboard: Array<Array<{ callback_data: string }>> };

const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function botApi(url: string, init?: { body?: string }): Promise<Response> {
  if (url.endsWith("/getMe")) return Response.json({ ok: true, result: { username: "DfirBot" } });
  if (url.includes("/getUpdates")) {
    if (url.includes("offset=") && onConfirm) {
      const check = onConfirm;
      onConfirm = undefined;
      await check();
    }
    const result = batch;
    batch = [];
    if (!result.length) await pause(20);
    return Response.json({ ok: true, result });
  }
  const body = JSON.parse(init?.body ?? "{}");
  sent.push({ chat_id: String(body.chat_id), text: String(body.text), reply_markup: body.reply_markup });
  return Response.json({ ok: true, result: { message_id: 9000 + sent.length } });
}

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-mirrorpress-"));
  store = new CaseStore(join(root, "cases"));
  await store.createCase({ caseId: "c1", name: "c1", investigator: "i", aiProvider: null });
  await new AiControlStore(store).save("c1", { enabled: true, lastAnalyzedSeq: 0 });
  chatStore = new WatsonChatStore(store);
  mirrorFile = join(root, "notifications", "watson-mirror.json");
  bindingsFile = join(root, "notifications", "bindings.json");
  activity = new ActivityLogStore(store);
  stateStore = new StateStore(store);
  sent = [];
  batch = [];
  onConfirm = undefined;
  apps = [];
  vi.stubGlobal("fetch", botApi);
  vi.stubEnv("DFIR_TELEGRAM_SECRET_TOKEN", SECRET);
  vi.stubEnv("DFIR_TELEGRAM_BOT_TOKEN", "1:T");
  vi.stubEnv("DFIR_TELEGRAM_ACTION_USERS", "555,777");
  resetLimiters();
  resetMirrorPressLimiter();
  sharedTelegramLimiters.reset();
});

afterEach(async () => {
  for (const app of apps) {
    app.locals.watsonMirror?.stop();
    await app.locals.telegramPoller?.stop();
  }
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

/** One process: the same files on disk every time, fresh in-memory state (a restart). */
function start(opts: { polling?: boolean } = {}) {
  const link = createWatsonMirrorLink();
  const mirrors = new WatsonMirrorStore(mirrorFile);
  const app = createApp(store, {
    stateStore,
    stateLock: new StateLock(),
    activityLogStore: activity,
    slashCommandChannelStore: new SlashCommandChannelStore(bindingsFile),
    watsonMirrorStore: mirrors,
    watsonChatStore: chatStore,
    watsonProvider: () => ({ name: "fake", model: "fake-model", analyze: async () => ({ rawText: "{}" }) }),
    onWatson: (caseId) => link.notify(caseId),
    onWatsonMirrorReady: link.attach,
    telegramPolling: opts.polling,
  });
  apps.push(app);
  return { app, mirrors };
}

/** Stops a process the way a hard stop would: nothing it was doing gets to finish. */
async function stop(app: ReturnType<typeof createApp>) {
  app.locals.watsonMirror?.stop();
  await app.locals.telegramPoller?.stop();
}

const post = (app: ReturnType<typeof createApp>, body: Record<string, unknown>) =>
  request(app)
    .post("/integrations/telegram/command")
    .set("x-telegram-bot-api-secret-token", SECRET)
    .send({ update_id: ++updateId, ...body });

const say = (app: ReturnType<typeof createApp>, text: string) =>
  post(app, {
    message: { message_id: ++updateId, chat: { id: CHAT, type: "private" }, from: { id: 555 }, text },
  });

const pressUpdate = (id: string, data: string, from: Record<string, unknown> = ALICE) => ({
  update_id: ++updateId,
  callback_query: { id, from, message: { message_id: 1, chat: { id: CHAT, type: "private" } }, data },
});

const step = (id: string): WatsonProposal =>
  ({
    id,
    turnId: "wt-w",
    status: "pending",
    kind: "next_step_new",
    targetId: `ns-${id}`,
    after: {
      id: `ns-${id}`,
      priority: "high",
      action: `Pull Security.evtx on HOST-${id}`,
      rationale: "r",
      pointer: "p",
    },
  }) as unknown as WatsonProposal;

/** Bind, mirror on, then a Watson turn with the proposals; returns the buttons' tokens by proposal. */
async function mirroredProposals(
  app: ReturnType<typeof createApp>,
  mirrors: WatsonMirrorStore,
  proposals: WatsonProposal[],
): Promise<Record<string, string>> {
  await say(app, "/dfir bind c1");
  await say(app, "/dfir mirror on");
  await vi.waitFor(async () => expect((await mirrors.get(String(CHAT)))?.messageIds.length).toBe(1));
  await chatStore.update("c1", (c) => ({
    ...c,
    turns: [
      ...c.turns,
      {
        id: "wt-w",
        at: new Date().toISOString(),
        role: "watson",
        text: "Found it",
        proposalIds: proposals.map((p) => p.id),
      },
    ],
    proposals: [...c.proposals, ...proposals],
  }));
  app.locals.watsonMirror?.notify("c1");
  const withButtons = await vi.waitFor(
    () => {
      const m = sent.find((s) => s.text.includes("Found it"));
      expect(m).toBeDefined();
      return m!;
    },
    { timeout: 3_000 },
  );
  const tokens: Record<string, string> = {};
  for (const row of withButtons.reply_markup?.inline_keyboard ?? []) {
    const { token } = parseMirrorCallback(row[0].callback_data)!;
    tokens[(await mirrors.findAction(token))!.proposalId] = token;
  }
  return tokens;
}

/** A press the stopped process accepted (saved) but never handled. */
const accepted = (id: string, token: string, proposalId: string, userId = "555"): AcceptedPress => ({
  key: `cb:${id}`,
  chatId: String(CHAT),
  userId,
  token,
  action: "apply",
  caseId: "c1",
  proposalId,
  actor: userId === "555" ? ALICE_ACTOR : "@mallory (via Telegram)",
  at: new Date().toISOString(),
});

const proposalOf = async (id: string) => (await chatStore.load("c1")).proposals.find((p) => p.id === id);
const applies = async () => (await activity.load("c1")).filter((e) => e.action === "watson.apply");

describe("Telegram presses accepted before a hard stop (#3941)", () => {
  it("each press of a polled batch is saved before the batch is confirmed, and cleared once handled", async () => {
    const { app, mirrors } = start({ polling: true });
    const tokens = await mirroredProposals(app, mirrors, [step("wp-1"), step("wp-2"), step("wp-3")]);
    const ids = ["b1", "b2", "b3"];
    const atConfirm: Array<{ id: string; saved: boolean; handled: boolean }> = [];
    onConfirm = async () => {
      const saved = new Set((await mirrors.acceptedPresses()).map((p) => p.key));
      for (const id of ids)
        atConfirm.push({ id, saved: saved.has(`cb:${id}`), handled: await mirrors.hasInbound(`cb:${id}`) });
    };
    batch = ids.map((id, n) => pressUpdate(id, `wm:a:${tokens[`wp-${n + 1}`]}`));

    await vi.waitFor(async () => expect((await applies()).length).toBe(3), { timeout: 5_000 });
    await vi.waitFor(() => expect(atConfirm).toHaveLength(3));
    // At the moment Telegram is told the batch was delivered, no press is only in memory.
    for (const p of atConfirm) expect(p.saved || p.handled).toBe(true);
    await vi.waitFor(async () => expect(await mirrors.acceptedPresses()).toEqual([]));
  });

  it("clears a saved press once it is handled; the allowlist refuses before anything is saved (#3971)", async () => {
    const { app, mirrors } = start();
    const { "wp-1": token } = await mirroredProposals(app, mirrors, [step("wp-1")]);
    const original = mirrors.markInbound.bind(mirrors);
    const savedAtMark: string[][] = [];
    vi.spyOn(mirrors, "markInbound").mockImplementation(async (key) => {
      if (key.startsWith("cb:")) savedAtMark.push((await mirrors.acceptedPresses()).map((p) => p.key));
      return original(key);
    });
    const res = await post(app, pressUpdate("denied", `wm:a:${token}`, { id: 999, username: "mallory" }));
    expect(res.body.text).toBe(TOAST.notAllowed);
    expect(savedAtMark).toEqual([[]]); // refused before it was saved
    expect(await mirrors.acceptedPresses()).toEqual([]);
    expect((await proposalOf("wp-1"))?.status).toBe("pending");
  });

  it("after a restart each pending proposal is decided once, with its note; a second restart does nothing", async () => {
    const first = start();
    const tokens = await mirroredProposals(first.app, first.mirrors, [
      step("wp-1"),
      step("wp-2"),
      step("wp-3"),
    ]);
    // The hard stop: the presses were saved, none was handled.
    for (const n of [1, 2, 3])
      await first.mirrors.acceptPress(accepted(`lost-${n}`, tokens[`wp-${n}`], `wp-${n}`));
    await stop(first.app);

    const second = start();
    await second.app.locals.watsonPressRecovery;
    for (const n of [1, 2, 3])
      expect(await proposalOf(`wp-${n}`)).toMatchObject({ status: "applied", appliedBy: ALICE_ACTOR });
    expect(await applies()).toHaveLength(3);
    const notes = (await chatStore.load("c1")).turns.filter(
      (t) => t.role === "system" && /^Applied Watson's next step/.test(t.text),
    );
    expect(notes).toHaveLength(3); // the normal reply: a note the mirror sends to the chat
    expect(await second.mirrors.acceptedPresses()).toEqual([]);
    for (const n of [1, 2, 3]) expect(await second.mirrors.hasInbound(`cb:lost-${n}`)).toBe(true);

    // Telegram redelivers one of them: still decided once.
    const again = await post(second.app, pressUpdate("lost-1", `wm:a:${tokens["wp-1"]}`));
    expect(again.body.text).toBe(TOAST.replay);
    await stop(second.app);

    const third = start();
    await third.app.locals.watsonPressRecovery;
    expect(await applies()).toHaveLength(3);
  });

  it("a saved press the allowlist refuses is not applied at restart", async () => {
    const first = start();
    const { "wp-1": token } = await mirroredProposals(first.app, first.mirrors, [step("wp-1")]);
    await first.mirrors.acceptPress(accepted("mallory", token, "wp-1", "999"));
    await stop(first.app);

    const second = start();
    await second.app.locals.watsonPressRecovery;
    expect((await proposalOf("wp-1"))?.status).toBe("pending");
    expect(await applies()).toHaveLength(0);
    expect(await second.mirrors.acceptedPresses()).toEqual([]);
  });

  it("a saved record with an oversized field is dropped on read (#3971)", async () => {
    const first = start();
    const { "wp-1": token } = await mirroredProposals(first.app, first.mirrors, [step("wp-1")]);
    await first.mirrors.acceptPress(accepted("ok", token, "wp-1"));
    await first.mirrors.acceptPress({ ...accepted("big", token, "wp-1"), actor: "x".repeat(5000) });
    expect((await first.mirrors.acceptedPresses()).map((p) => p.key)).toEqual(["cb:ok"]);
    await stop(first.app);
  });

  it("a press for a proposal decided meanwhile, or a closed case, changes nothing", async () => {
    const first = start();
    const tokens = await mirroredProposals(first.app, first.mirrors, [step("wp-1"), step("wp-2")]);
    await first.mirrors.acceptPress(accepted("late", tokens["wp-1"], "wp-1"));
    await request(first.app).post("/cases/c1/watson/proposals/wp-1/reject").send({});
    await stop(first.app);

    const second = start();
    await second.app.locals.watsonPressRecovery;
    expect((await proposalOf("wp-1"))?.status).toBe("rejected");
    await stop(second.app);

    await second.mirrors.acceptPress(accepted("closed", tokens["wp-2"], "wp-2"));
    await store.updateCaseMeta("c1", { status: "closed" });
    const third = start();
    await third.app.locals.watsonPressRecovery;
    expect((await proposalOf("wp-2"))?.status).toBe("pending");
    expect(await applies()).toHaveLength(0);
    expect(await third.mirrors.acceptedPresses()).toEqual([]); // dropped, never tried again
  });
});
