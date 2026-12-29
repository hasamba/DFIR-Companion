import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { AiControlStore } from "../../src/analysis/aiControl.js";
import { SlashCommandChannelStore } from "../../src/analysis/slashCommandStore.js";
import { getAiLimiter, resetLimiters } from "../../src/http/rateLimiter.js";
import { sharedTelegramLimiters } from "../../src/analysis/notify/telegramRateLimiter.js";
import { createApp } from "../../src/server.js";
import { WatsonChatStore } from "../../src/analysis/ai/watson/chatStore.js";
import { WATSON_LOST_TO_RESTART_TEXT } from "../../src/analysis/ai/watson/strandedTurns.js";
import type { WatsonChat } from "../../src/analysis/ai/watson/types.js";
import type { WatsonRoundInput } from "../../src/analysis/ai/watson/pipelineRound.js";
import { WatsonMirrorStore } from "../../src/integrations/telegram/watsonMirrorStore.js";
import { createWatsonMirrorLink } from "../../src/composition/watsonMirrorWiring.js";
import { recoverWatsonLaunches } from "../../src/composition/watsonVeloRecovery.js";
import { hashCasePassword } from "../../src/analysis/casePassword.js";

// #2647 end to end through createApp and a mock Bot API (stubbed fetch): `/dfir mirror on|off`, plain-
// text questions (private chats, group mentions and replies), inbound dedup, refusals, the "Asking
// Watson…" ack with exactly one answer, revocation on unbind, and the Watson panel's list and Off.

const SECRET = "telegram-secret";
const PRIVATE = 555; // a private chat's id equals the user's id
const GROUP = -100123;
const LISTED = "555";

let store: CaseStore;
let chatStore: WatsonChatStore;
let bindings: SlashCommandChannelStore;
let mirrors: WatsonMirrorStore;
let app: ReturnType<typeof createApp>;
let asked: Array<{ caseId: string; text: string }>;
let sent: Array<{ chat_id: string; text: string; message_id: number; preview?: unknown }>;
let updateId = 0;
let roundGate: Promise<void> | undefined; // #3938: holds a round back, as a busy case would

const fakeRound = async (caseId: string, input: WatsonRoundInput): Promise<WatsonChat> => {
  await roundGate;
  asked.push({ caseId, text: input.text });
  const at = new Date().toISOString();
  return chatStore.update(caseId, (c) => ({
    ...c,
    turns: [
      ...c.turns,
      {
        id: `wt-a${asked.length}`,
        at,
        role: "analyst",
        text: input.text,
        actor: input.actor,
        ...(input.inboundId ? { inboundId: input.inboundId } : {}), // as round.ts stamps it (#3934)
      },
      { id: `wt-w${asked.length}`, at, role: "watson", text: `answer about ${caseId}` },
    ],
  }));
};
const fakePipeline = {
  watsonRound: fakeRound,
} as unknown as import("../../src/analysis/pipeline.js").AnalysisPipeline;

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-mirrorroute-"));
  store = new CaseStore(join(root, "cases"));
  for (const id of ["c1", "c2"]) {
    await store.createCase({ caseId: id, name: id, investigator: "i", aiProvider: null });
    await new AiControlStore(store).save(id, { enabled: true, lastAnalyzedSeq: 0 });
  }
  chatStore = new WatsonChatStore(store);
  bindings = new SlashCommandChannelStore(join(root, "notifications", "slash-command-bindings.json"));
  mirrors = new WatsonMirrorStore(join(root, "notifications", "watson-mirror.json"));
  asked = [];
  sent = [];
  roundGate = undefined;
  vi.stubGlobal("fetch", async (url: string, init?: { body?: string }) => {
    if (url.endsWith("/getMe")) return Response.json({ ok: true, result: { username: "DfirBot" } });
    const body = JSON.parse(init?.body ?? "{}");
    const message_id = 9000 + sent.length;
    sent.push({
      chat_id: String(body.chat_id),
      text: String(body.text),
      message_id,
      preview: body.link_preview_options,
    });
    return Response.json({ ok: true, result: { message_id } });
  });
  vi.stubEnv("DFIR_TELEGRAM_SECRET_TOKEN", SECRET);
  vi.stubEnv("DFIR_TELEGRAM_BOT_TOKEN", "1:T");
  vi.stubEnv("DFIR_TELEGRAM_ACTION_USERS", LISTED);
  resetLimiters();
  sharedTelegramLimiters.reset(); // #2711: each test starts with a fresh view of the bot
  const link = createWatsonMirrorLink();
  app = createApp(store, {
    stateStore: new StateStore(store),
    activityLogStore: new ActivityLogStore(store),
    slashCommandChannelStore: bindings,
    watsonMirrorStore: mirrors,
    pipeline: fakePipeline,
    watsonChatStore: chatStore,
    watsonProvider: () => ({ name: "fake", model: "fake-model", analyze: async () => ({ rawText: "{}" }) }),
    onWatson: (caseId) => link.notify(caseId),
    onWatsonMirrorReady: link.attach,
  });
});

afterEach(() => {
  app.locals.watsonMirror?.stop();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

function tg(message: Record<string, unknown>, opts: { chat?: number; type?: string; from?: number } = {}) {
  const chat = opts.chat ?? PRIVATE;
  return request(app)
    .post("/integrations/telegram/command")
    .set("x-telegram-bot-api-secret-token", SECRET)
    .send({
      update_id: ++updateId,
      message: {
        message_id: updateId,
        chat: { id: chat, type: opts.type ?? (chat < 0 ? "supergroup" : "private") },
        from: { id: opts.from ?? 555 },
        ...message,
      },
    });
}

// #2709: "Mirroring started" goes out through the Bot API (its id is recorded, so a group reply to it
// is a question); the webhook itself gets an empty ack, so the chat sees it once.
async function mirrorOn(chat = PRIVATE, caseId = "c1") {
  await tg({ text: `/dfir bind ${caseId}` }, { chat });
  const before = sent.length;
  const res = await tg({ text: "/dfir mirror on" }, { chat });
  expect(res.body).toEqual({});
  // #2711: sent as background work after the ack, through the bot's shared limiter.
  const startedNow = () => sent.slice(before).filter((s) => s.chat_id === String(chat));
  await vi.waitFor(() => expect(startedNow()).toHaveLength(1), SPACED);
  await vi.waitFor(async () => expect((await mirrors.get(String(chat)))?.messageIds?.length).toBe(1));
  const started = startedNow();
  expect(started[0].text).toMatch(/Mirroring started for case c1/);
  return started[0];
}

// #2711: the bot's shared limiter spaces sends to one chat a second apart, so the answer that follows
// "Mirroring started" (or a reply) in the same chat arrives about a second later.
const SPACED = { timeout: 3_000 };
const toChat = (chat: number) => sent.filter((s) => s.chat_id === String(chat));
const settle = () => new Promise((r) => setTimeout(r, 30));

describe("/dfir mirror on|off", () => {
  it("is refused while the Telegram allowlist is empty, and for an unlisted user", async () => {
    await tg({ text: "/dfir bind c1" });
    vi.stubEnv("DFIR_TELEGRAM_ACTION_USERS", "");
    expect((await tg({ text: "/dfir mirror on" })).body.text).toMatch(/needs the Telegram user allowlist/);
    vi.stubEnv("DFIR_TELEGRAM_ACTION_USERS", "777");
    expect((await tg({ text: "/dfir mirror on" })).body.text).toMatch(/not permitted/);
    expect(await mirrors.get(String(PRIVATE))).toBeUndefined();
  });

  it("needs a bound chat, then turns on and off", async () => {
    expect((await tg({ text: "/dfir mirror on" })).body.text).toMatch(/Bind this chat/);
    await mirrorOn();
    expect(await mirrors.get(String(PRIVATE))).toMatchObject({ caseId: "c1", enabledBy: LISTED });
    expect((await tg({ text: "/dfir mirror off" })).body.text).toMatch(/Mirroring stopped for case c1/);
    expect(await mirrors.get(String(PRIVATE))).toBeUndefined();
  });

  it("stops mirroring when the chat is unbound or bound to another case (AC14)", async () => {
    await mirrorOn();
    await tg({ text: "/dfir unbind" });
    expect(await mirrors.get(String(PRIVATE))).toBeUndefined();
    await mirrorOn();
    await tg({ text: "/dfir bind c2" });
    expect(await mirrors.get(String(PRIVATE))).toBeUndefined();
  });
});

describe("plain-text questions", () => {
  it("runs one round on the bound case, acks, answers once and never echoes the question (AC4)", async () => {
    await mirrorOn();
    const before = sent.length;
    const res = await tg({ text: "c2 what ran   on the host?" });
    expect(res.body.text).toBe("Asking Watson…");
    await vi.waitFor(() => expect(toChat(PRIVATE).length).toBe(before + 1), SPACED);
    await settle();
    expect(asked).toEqual([{ caseId: "c1", text: "c2 what ran   on the host?" }]);
    const out = sent.slice(before);
    expect(out).toHaveLength(1);
    expect(out[0].text).toContain("answer about c1");
    expect(out[0].text).not.toContain("what ran");
  });

  it("ignores group chatter and replies to non-mirror messages, with no round (AC5)", async () => {
    await mirrorOn(GROUP);
    const chatter = await tg({ text: "lunch?" }, { chat: GROUP });
    expect(chatter.status).toBe(200);
    expect(chatter.body).toEqual({});
    await tg({ text: "is this bad?", reply_to_message: { message_id: 1 } }, { chat: GROUP });
    await settle();
    expect(asked).toEqual([]);
  });

  it("answers a group mention and a reply to a mirrored message", async () => {
    await mirrorOn(GROUP);
    const before = toChat(GROUP).length;
    await tg(
      { text: "@DfirBot who logged on?", entities: [{ type: "mention", offset: 0, length: 8 }] },
      { chat: GROUP },
    );
    await vi.waitFor(() => expect(toChat(GROUP).length).toBe(before + 1), SPACED);
    expect(asked[0]).toEqual({ caseId: "c1", text: "who logged on?" });
    const answer = toChat(GROUP)[before];
    expect(answer.text).toContain("answer about c1");
    // #2797: the answer is sent before its id is recorded; a reply that lands in between is (rightly)
    // not a reply to a mirrored message, so wait until the id is on file before replying.
    await vi.waitFor(async () =>
      expect((await mirrors.get(String(GROUP)))?.messageIds).toContain(answer.message_id),
    );
    await tg({ text: "and then?", reply_to_message: { message_id: answer.message_id } }, { chat: GROUP });
    await vi.waitFor(() => expect(asked).toHaveLength(2));
  });

  it("answers a group reply to the 'Mirroring started' message (#2709)", async () => {
    const started = await mirrorOn(GROUP);
    expect((await mirrors.get(String(GROUP)))?.messageIds).toContain(started.message_id);
    await tg({ text: "what now?", reply_to_message: { message_id: started.message_id } }, { chat: GROUP });
    await vi.waitFor(() => expect(asked).toEqual([{ caseId: "c1", text: "what now?" }]));
  });

  // #2711: the fallback is a plain reply through the shared limiter, never a webhook reply (Telegram
  // would run that outside the limiter, even inside a 429 pause).
  it("falls back to a plain reply when sending 'Mirroring started' fails (#2709, #2711)", async () => {
    await tg({ text: "/dfir bind c1" }, { chat: GROUP });
    const tries: Array<{ html: boolean; text: string }> = [];
    vi.stubGlobal("fetch", async (url: string, init?: { body?: string }) => {
      if (url.endsWith("/getMe")) return Response.json({ ok: true, result: { username: "DfirBot" } });
      const body = JSON.parse(init?.body ?? "{}");
      tries.push({ html: body.parse_mode === "HTML", text: String(body.text) });
      return tries.length === 1
        ? Response.json({ ok: false, description: "Internal" }, { status: 500 })
        : Response.json({ ok: true, result: { message_id: 1 } });
    });
    const res = await tg({ text: "/dfir mirror on" }, { chat: GROUP });
    expect(res.body).toEqual({});
    await vi.waitFor(() => expect(tries).toHaveLength(2), SPACED);
    expect(tries.map((t) => t.html)).toEqual([true, false]);
    expect(tries[1].text).toMatch(/Mirroring started for case c1/);
    expect((await mirrors.get(String(GROUP)))?.messageIds).toEqual([]);
  });

  it("a 'Mirroring started' waiting out a 429 pause does not hold the next command back (#2711)", async () => {
    await tg({ text: "/dfir bind c1" }, { chat: GROUP });
    sharedTelegramLimiters.forToken("1:T").backOff(30_000); // Telegram asked the bot to wait
    const res = await tg({ text: "/dfir mirror on" }, { chat: GROUP });
    expect(res.body).toEqual({});
    expect(toChat(GROUP)).toEqual([]); // nothing sent inside the pause, not even as a webhook reply
    const off = await tg({ text: "/dfir mirror off" }, { chat: GROUP });
    expect(off.body.text).toMatch(/Mirroring stopped for case c1/);
  });

  it("refuses an unlisted user and a password-protected case with the existing sentences (AC6)", async () => {
    await mirrorOn();
    expect((await tg({ text: "hi" }, { from: 777 })).body.text).toMatch(/not permitted to run \/dfir ask/);
    await store.updateCaseMeta("c1", { password: await hashCasePassword("correct horse battery") });
    expect((await tg({ text: "hi" })).body.text).toMatch(/password-protected/);
    expect(asked).toEqual([]);
  });

  it("runs one round for an update delivered twice (AC7)", async () => {
    await mirrorOn();
    const body = {
      update_id: 50,
      message: { message_id: 50, chat: { id: PRIVATE, type: "private" }, from: { id: 555 }, text: "once?" },
    };
    for (let i = 0; i < 2; i++)
      await request(app)
        .post("/integrations/telegram/command")
        .set("x-telegram-bot-api-secret-token", SECRET)
        .send(body);
    await vi.waitFor(() => expect(asked).toHaveLength(1));
    await settle();
    expect(asked).toHaveLength(1);
  });

  // #3934: a hard stop between "seen" and Watson's turn. The seen mark is pre-seeded, as a restarted
  // server reads it from disk; this process has never claimed the message.
  const delivery = (message_id: number, text: string) => ({
    update_id: message_id,
    message: { message_id, chat: { id: PRIVATE, type: "private" }, from: { id: 555 }, text },
  });
  const deliver = (body: ReturnType<typeof delivery>) =>
    request(app)
      .post("/integrations/telegram/command")
      .set("x-telegram-bot-api-secret-token", SECRET)
      .send(body);

  it("answers once a question redelivered after a restart that left it seen but unanswered (#3934)", async () => {
    await mirrorOn();
    expect(await mirrors.markInbound(`${PRIVATE}:60`)).toBe(true);
    const before = toChat(PRIVATE).length;
    expect((await deliver(delivery(60, "lost question?"))).body.text).toBe("Asking Watson…");
    await vi.waitFor(() => expect(toChat(PRIVATE).length).toBe(before + 1), SPACED);
    expect((await deliver(delivery(60, "lost question?"))).body).toEqual({});
    await settle();
    expect(asked).toEqual([{ caseId: "c1", text: "lost question?" }]);
    expect(toChat(PRIVATE).at(-1)?.text).toContain("answer about c1");
  });

  it("ignores a redelivery after a restart when Watson already has a turn for it (#3934)", async () => {
    await mirrorOn();
    await mirrors.markInbound(`${PRIVATE}:61`);
    const at = new Date().toISOString();
    await chatStore.update("c1", (c) => ({
      ...c,
      turns: [
        ...c.turns,
        { id: "wt-x1", at, role: "analyst", text: "done?", actor: "555 via telegram", inboundId: "555:61" },
        { id: "wt-x2", at, role: "watson", text: "already answered" },
      ],
    }));
    const before = sent.length;
    expect((await deliver(delivery(61, "done?"))).body).toEqual({});
    await settle();
    expect(asked).toEqual([]);
    expect(sent.length).toBe(before);
  });

  const stamped = (id: string, key: string, text: string) => ({
    id,
    at: new Date().toISOString(),
    role: "analyst" as const,
    text,
    actor: "555 via telegram",
    inboundId: key,
  });

  it("answers once a question whose round was killed mid-answer, past the lost-answer note (#3934)", async () => {
    await mirrorOn();
    await mirrors.markInbound(`${PRIVATE}:64`);
    const at = new Date().toISOString();
    await chatStore.update("c1", (c) => ({
      ...c,
      turns: [
        ...c.turns,
        stamped("wt-y1", "555:64", "cut off?"),
        { id: "wt-y2", at, role: "system", text: WATSON_LOST_TO_RESTART_TEXT, error: true }, // #3790 sweep
      ],
    }));
    expect((await deliver(delivery(64, "cut off?"))).body.text).toBe("Asking Watson…");
    await vi.waitFor(() => expect(asked).toHaveLength(1));
    expect((await deliver(delivery(64, "cut off?"))).body).toEqual({});
    await settle();
    expect(asked).toEqual([{ caseId: "c1", text: "cut off?" }]);
  });

  it("ignores a later redelivery once the re-asked question was answered (#3934)", async () => {
    await mirrorOn();
    await mirrors.markInbound(`${PRIVATE}:65`);
    const at = new Date().toISOString();
    await chatStore.update("c1", (c) => ({
      ...c,
      turns: [
        ...c.turns,
        stamped("wt-z1", "555:65", "asked twice?"),
        { id: "wt-z2", at, role: "system", text: WATSON_LOST_TO_RESTART_TEXT, error: true },
        stamped("wt-z3", "555:65", "asked twice?"),
        { id: "wt-z4", at, role: "watson", text: "answered on the second try" },
      ],
    }));
    expect((await deliver(delivery(65, "asked twice?"))).body).toEqual({});
    await settle();
    expect(asked).toEqual([]);
  });

  it("saves an accepted question before the ack and clears it once its round ends (#3938)", async () => {
    await mirrorOn();
    let release = () => {};
    roundGate = new Promise((r) => (release = r));
    expect((await deliver(delivery(66, "queued?"))).body.text).toBe("Asking Watson…");
    expect(await mirrors.acceptedInbound()).toMatchObject([
      { key: "555:66", caseId: "c1", text: "queued?", actor: "555 via telegram" },
    ]);
    release();
    await vi.waitFor(() => expect(asked).toHaveLength(1));
    await vi.waitFor(async () => expect(await mirrors.acceptedInbound()).toEqual([]));
  });

  it("answers once a question the startup sweep marked lost, and a later sweep adds no note (#3938)", async () => {
    await mirrorOn();
    await mirrors.markInbound(`${PRIVATE}:67`);
    await mirrors.acceptInbound({
      key: "555:67",
      caseId: "c1",
      text: "lost in a batch?",
      actor: "555 via telegram",
      at: new Date().toISOString(),
    });
    const restarted = new WatsonMirrorStore(mirrors.file); // nothing claimed, as after a restart
    const before = toChat(PRIVATE).length;
    await recoverWatsonLaunches(store, chatStore, () => undefined, {
      acceptedQuestions: restarted,
      onChatChange: (id) => void app.locals.watsonMirror?.notify(id),
    });
    const marked = (await chatStore.load("c1")).turns;
    expect(marked.at(-1)).toMatchObject({ text: WATSON_LOST_TO_RESTART_TEXT });
    expect(asked).toEqual([]); // the sweep never starts a round
    // The mirror tells the Telegram chat: the question and its lost note (sent HTML-escaped).
    await vi.waitFor(
      () =>
        expect(
          toChat(PRIVATE)
            .slice(before)
            .some(
              (m) =>
                m.text.includes("lost in a batch?") && m.text.includes("answer to this message was lost"),
            ),
        ).toBe(true),
      SPACED,
    );

    expect((await deliver(delivery(67, "lost in a batch?"))).body.text).toBe("Asking Watson…");
    await vi.waitFor(() => expect(asked).toHaveLength(1));
    expect((await deliver(delivery(67, "lost in a batch?"))).body).toEqual({});
    await settle();
    expect(asked).toEqual([{ caseId: "c1", text: "lost in a batch?" }]);
    await vi.waitFor(async () => expect(await mirrors.acceptedInbound()).toEqual([])); // the round ended
    const answered = (await chatStore.load("c1")).turns.length;
    expect(answered).toBe(4); // question + lost note, then question + answer
    await recoverWatsonLaunches(store, chatStore, () => undefined, {
      acceptedQuestions: new WatsonMirrorStore(mirrors.file),
    });
    expect((await chatStore.load("c1")).turns).toHaveLength(answered);
  });

  it("runs one round for two deliveries of the same message that arrive together (#3934)", async () => {
    await mirrorOn();
    await Promise.all([deliver(delivery(62, "twice?")), deliver(delivery(62, "twice?"))]);
    await vi.waitFor(() => expect(asked).toHaveLength(1));
    await settle();
    expect(asked).toEqual([{ caseId: "c1", text: "twice?" }]);
  });

  it("runs one round for a concurrent redelivery of a seen, unanswered message (#3934)", async () => {
    await mirrorOn();
    await mirrors.markInbound(`${PRIVATE}:63`);
    await Promise.all([deliver(delivery(63, "again?")), deliver(delivery(63, "again?"))]);
    await vi.waitFor(() => expect(asked).toHaveLength(1));
    await settle();
    expect(asked).toEqual([{ caseId: "c1", text: "again?" }]);
  });

  it("runs a question whose first delivery was rate-limited when Telegram retries it", async () => {
    await mirrorOn();
    while (getAiLimiter().tryAcquire(`telegram:${PRIVATE}`));
    const body = {
      update_id: 77,
      message: {
        message_id: 77,
        chat: { id: PRIVATE, type: "private" },
        from: { id: 555 },
        text: "retry me",
      },
    };
    const post = () =>
      request(app)
        .post("/integrations/telegram/command")
        .set("x-telegram-bot-api-secret-token", SECRET)
        .send(body);
    expect((await post()).status).toBe(429);
    const later = Date.now() + 61_000;
    const clock = vi.spyOn(Date, "now").mockReturnValue(later);
    try {
      expect((await post()).body.text).toBe("Asking Watson…");
    } finally {
      clock.mockRestore();
    }
    await vi.waitFor(() => expect(asked).toEqual([{ caseId: "c1", text: "retry me" }]));
  });

  it("gives /dfir ask in a mirroring chat the short ack and one answer through the mirror", async () => {
    await mirrorOn();
    const before = sent.length;
    expect((await tg({ text: "/dfir ask what ran?" })).body.text).toBe("Asking Watson…");
    await vi.waitFor(() => expect(sent.length).toBe(before + 1), SPACED);
    await settle();
    expect(sent.slice(before).map((s) => s.text.includes("answer about c1"))).toEqual([true]);
  });

  it("mirrors a dashboard question with link previews off", async () => {
    await mirrorOn();
    const before = sent.length;
    await fakeRound("c1", {
      text: "dashboard q https://evil.example.test",
      actor: "ana",
    });
    app.locals.watsonMirror.notify("c1");
    await vi.waitFor(() => expect(sent.length).toBe(before + 1), SPACED);
    expect(sent[before].text).toContain("dashboard q");
    expect(sent[before].preview).toEqual({ is_disabled: true });
  });
});

describe("the Watson panel list", () => {
  it("lists the mirroring chats and switches one off; there is no on route (AC3)", async () => {
    await mirrorOn();
    const list = await request(app).get("/cases/c1/watson/mirrors");
    expect(list.body.mirrors).toEqual([expect.objectContaining({ chatId: String(PRIVATE), held: false })]);
    expect((await request(app).get("/cases/c2/watson/mirrors")).body.mirrors).toEqual([]);
    expect((await request(app).post(`/cases/c2/watson/mirrors/${PRIVATE}/off`)).status).toBe(404);
    expect((await request(app).post(`/cases/c1/watson/mirrors/${PRIVATE}/on`)).status).toBe(404);
    expect((await request(app).post(`/cases/c1/watson/mirrors/${PRIVATE}/off`)).status).toBe(200);
    expect(await mirrors.get(String(PRIVATE))).toBeUndefined();
  });
});

describe("long polling (#2709)", () => {
  it("sends 'Mirroring started' once and records its id", async () => {
    await bindings.bind(`telegram:${GROUP}`, "c1");
    let delivered = false;
    vi.stubGlobal("fetch", async (url: string, init?: { body?: string }) => {
      if (url.endsWith("/getMe")) return Response.json({ ok: true, result: { username: "DfirBot" } });
      if (url.includes("/getUpdates")) {
        await new Promise((r) => setTimeout(r, 10));
        const result = delivered
          ? []
          : [
              {
                update_id: 1,
                message: {
                  message_id: 1,
                  chat: { id: GROUP, type: "supergroup" },
                  from: { id: 555 },
                  text: "/dfir mirror on",
                },
              },
            ];
        delivered = true;
        return Response.json({ ok: true, result });
      }
      const body = JSON.parse(init?.body ?? "{}");
      const message_id = 9000 + sent.length;
      sent.push({ chat_id: String(body.chat_id), text: String(body.text), message_id });
      return Response.json({ ok: true, result: { message_id } });
    });
    app.locals.watsonMirror?.stop();
    const polled = createApp(store, {
      stateStore: new StateStore(store),
      activityLogStore: new ActivityLogStore(store),
      slashCommandChannelStore: bindings,
      watsonMirrorStore: mirrors,
      watsonChatStore: chatStore,
      telegramPolling: true,
    });
    try {
      await vi.waitFor(async () => expect((await mirrors.get(String(GROUP)))?.messageIds).toHaveLength(1));
      await settle();
      const started = toChat(GROUP).filter((s) => /Mirroring started/.test(s.text));
      expect(started).toHaveLength(1);
      expect((await mirrors.get(String(GROUP)))?.messageIds).toEqual([started[0].message_id]);
    } finally {
      polled.locals.watsonMirror?.stop();
      await polled.locals.telegramPoller?.stop();
    }
  });
});
