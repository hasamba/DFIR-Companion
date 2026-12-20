import { WATSON_TURN_TEXT_MAX } from "../analysis/ai/watson/chatStore.js";
import { turnOutcome, WATSON_LOST_TO_RESTART_TEXT } from "../analysis/ai/watson/strandedTurns.js";
import type { WatsonTurn } from "../analysis/ai/watson/types.js";
import type { SlashCommandResponse } from "../analysis/slashCommand.js";
import { bindingKey } from "../analysis/slashCommandStore.js";
import { sendTelegramMessage, type TelegramMessage } from "../analysis/telegramPoller.js";
import { sharedTelegramLimiters } from "../analysis/notify/telegramRateLimiter.js";
import {
  mirrorAudit,
  onTelegramAllowlist,
  telegramApiBase,
  telegramBotToken,
} from "./watsonMirrorSupport.js";
import { fetchBotUsername } from "../integrations/telegram/watsonMirrorSender.js";
import { resolveToken } from "../analysis/telegramPoller.js";
import { captureCaseScope } from "../storage/caseIncarnation.js";
import type { RouteContext } from "./context.js";
import { guardCase } from "./slashCaseGuard.js";
import type { DispatchInput, DispatchResult } from "./slashCommand.js";
import { runWatsonSlash } from "./watsonSlash.js";

// #2647: plain text in a Telegram chat that mirrors a case becomes a Watson question for the BOUND
// case — straight to the Watson round, never through the `/dfir` resolver (which can take the first
// word for a case id and collapses whitespace). Same authority as `/dfir ask`, but only a user on the
// Telegram allowlist may ask (user decision 2026-11-19). In a group only a message that replies to a
// message the mirror sent, or mentions the bot, counts; the rest is ignored and never reaches the AI.
// Only `update.message` is read: an edited message is never a new question.

export type MirrorInbound =
  /** Not a mirror question: dispatch as a command, exactly as before. */
  | { kind: "command" }
  /** Group chatter or a replayed update: no reply, no AI call, no rate-limit spend. */
  | { kind: "ignore" }
  /** `seenKey` is claimed only once the question is accepted (after the rate limit), see askFromMirror. */
  | { kind: "question"; caseId: string; text: string; seenKey?: string };

const usernames = new Map<string, Promise<string | undefined>>();

/** The bot's @username, asked once per token (a rotated token asks again). */
function botUsername(): Promise<string | undefined> {
  const token = resolveToken(telegramBotToken);
  if (!token) return Promise.resolve(undefined);
  let cached = usernames.get(token);
  if (!cached) {
    cached = fetchBotUsername({ botToken: token, apiBase: telegramApiBase() }).then((name) => {
      if (!name) usernames.delete(token); // ask again next time
      return name;
    });
    usernames.set(token, cached);
  }
  return cached;
}

/** The mention spans of `@name` in the message (Telegram's entities, else a plain search). */
function mentionSpans(message: TelegramMessage, text: string, name: string): Array<[number, number]> {
  const want = `@${name}`.toLowerCase();
  const spans = (message.entities ?? [])
    .filter((e) => e.type === "mention" && typeof e.offset === "number" && typeof e.length === "number")
    .map((e): [number, number] => [e.offset!, e.offset! + e.length!])
    .filter(([a, b]) => text.slice(a, b).toLowerCase() === want);
  if (spans.length || message.entities?.length) return spans;
  const i = text.toLowerCase().indexOf(want);
  return i >= 0 ? [[i, i + want.length]] : [];
}

const withoutSpans = (text: string, spans: Array<[number, number]>): string =>
  [...spans]
    .sort((a, b) => b[0] - a[0])
    .reduce((acc, [a, b]) => acc.slice(0, a) + acc.slice(b), text)
    .replace(/\s+/g, " ")
    .trim();

/** Decide what an incoming Telegram message is, before any rate limit or AI spend. */
export async function classifyMirrorInbound(
  ctx: RouteContext,
  message: TelegramMessage | undefined,
): Promise<MirrorInbound> {
  const store = ctx.options.watsonMirrorStore;
  const text = typeof message?.text === "string" ? message.text : "";
  const chatId = String(message?.chat?.id ?? "");
  if (!message || !store || !ctx.watsonMirror?.() || !chatId || !text.trim() || text.trim().startsWith("/"))
    return { kind: "command" };
  const entry = await store.get(chatId).catch(() => undefined);
  if (!entry) return { kind: "command" };
  let question = text.trim();
  if ((message.chat?.type ?? entry.chatType) !== "private") {
    const replyId = message.reply_to_message?.message_id;
    const replied = typeof replyId === "number" && entry.messageIds.includes(replyId);
    const name = replied ? undefined : await botUsername();
    const spans = name ? mentionSpans(message, text, name) : [];
    if (!replied && spans.length === 0) return { kind: "ignore" };
    question = withoutSpans(text, spans);
    if (!question) return { kind: "ignore" };
  }
  // A replay of an update already accepted is ignored here, before any rate limit. It is NOT marked
  // seen yet: a question the rate limit refuses must still run when Telegram delivers it again.
  const seenKey = typeof message.message_id === "number" ? `${chatId}:${message.message_id}` : undefined;
  if (seenKey && (await alreadyTaken(ctx, entry.caseId, seenKey))) return { kind: "ignore" };
  return { kind: "question", caseId: entry.caseId, text: question, ...(seenKey ? { seenKey } : {}) };
}

/**
 * #3934: a replay is skipped when this process took the message on already, or when it was seen before
 * a restart AND Watson's chat holds an answer to it (a Watson or error turn after the analyst turn the
 * round stamped with this key). Seen with no answer — the server stopped between the two — runs once.
 */
async function alreadyTaken(ctx: RouteContext, caseId: string, key: string): Promise<boolean> {
  const store = ctx.options.watsonMirrorStore;
  if (!store || store.isClaimed(key)) return true;
  if (!(await store.hasInbound(key))) return false;
  const chatStore = ctx.options.watsonChatStore;
  if (!chatStore) return false; // no Watson chat at all: the round refuses, and says so
  try {
    return hasAnswer((await chatStore.load(caseId)).turns, key);
  } catch (err) {
    // Unreadable chat: skip, as before #3934 — a second answer costs more than a lost replay.
    ctx.serverLogger.warn(
      `[watson-mirror] ${caseId}: replay ${key} skipped, chat unreadable: ${(err as Error).message}`,
    );
    return true;
  }
}

/**
 * Did a round stamped `key` end with Watson's reply or error? Its outcome is the first Watson or error
 * turn after it (rounds run one at a time), before the next analyst turn. The startup sweep's
 * lost-answer note (#3790) is not an answer: the question still runs once. A question run again after
 * such a note has a second stamped turn, so every stamped turn counts.
 */
function hasAnswer(turns: readonly WatsonTurn[], key: string): boolean {
  return turns.some((t, i) => {
    if (t.role !== "analyst" || t.inboundId !== key) return false;
    const outcome = turnOutcome(turns, i);
    return !!outcome && outcome.text !== WATSON_LOST_TO_RESTART_TEXT;
  });
}

const card = (title: string): SlashCommandResponse => ({ title, lines: [] });
const flat = (r: SlashCommandResponse): string =>
  [r.title, ...r.lines.filter(Boolean).map((l) => `• ${l}`)].join("\n");

/**
 * Run a plain-text question: "Asking Watson…" now, the answer later through the mirror. Called after
 * the rate limit accepted it. The update is claimed in memory first (synchronously, so a concurrent
 * redelivery runs no second round) and marked seen on disk; the round stamps its key on the analyst
 * turn, which is how a replay after a restart knows it was answered (#3934). undefined = a replay.
 */
export async function askFromMirror(
  input: DispatchInput,
  q: { caseId: string; text: string; seenKey?: string },
): Promise<DispatchResult | undefined> {
  const { ctx, channelId, userId, channelStore } = input;
  const mirrors = ctx.options.watsonMirrorStore;
  if (q.seenKey && !mirrors?.claimInbound(q.seenKey)) return undefined;
  // false on a replay after a restart that this process has now claimed: it runs once (#3934).
  if (q.seenKey && mirrors) {
    const key = q.seenKey;
    await mirrors.markInbound(key).catch((err: unknown) => {
      mirrors.releaseInbound(key); // not taken on after all: a redelivery may run it
      throw err;
    });
  }
  const refuse = (title: string): DispatchResult => ({ reply: card(title), ephemeral: true });
  if (!onTelegramAllowlist(userId)) {
    mirrorAudit(ctx, `telegram:${userId}`)(
      q.caseId,
      "slash-command-denied",
      `Watson question from Telegram chat ${channelId}: user not on the allowlist`,
      "error",
    );
    return refuse(`User ${userId || "(unknown)"} is not permitted to run /dfir ask.`);
  }
  const binding = await channelStore.get(bindingKey("telegram", channelId)).catch(() => undefined);
  if (binding?.caseId !== q.caseId)
    return refuse(`User ${userId} may only use this channel's bound case — this channel has no binding.`);
  const guard = await guardCase(ctx, q.caseId);
  if (guard) return refuse(guard);
  const actor = `${userId} via telegram`; // the same actor `/dfir ask` writes
  const text = q.text.slice(0, WATSON_TURN_TEXT_MAX);
  ctx.watsonMirror?.()?.expectEcho(channelId, q.caseId, actor, text);
  const inCase = captureCaseScope(ctx.store.casesRoot, q.caseId);
  const settle = await acceptQuestion(ctx, { caseId: q.caseId, text, actor, key: q.seenKey });
  return {
    reply: card("Asking Watson…"),
    ephemeral: true,
    background: () =>
      inCase(async () => {
        try {
          await runQuestion(input, q.caseId, text, actor, q.seenKey);
        } finally {
          await settle();
        }
      }),
  };
}

/**
 * #3938: the accepted question is saved before Telegram is told it was delivered. Rounds on a case
 * run one at a time, so in a batch most questions wait; a hard stop meanwhile would lose them
 * silently. The startup sweep writes any still on disk into the chat with the lost-answer note. The
 * returned function clears the record once the round ended, however it ended (a refusal included).
 */
async function acceptQuestion(
  ctx: RouteContext,
  q: { caseId: string; text: string; actor: string; key?: string },
): Promise<() => Promise<void>> {
  const mirrors = ctx.options.watsonMirrorStore;
  const key = q.key;
  if (!mirrors || !key) return async () => {};
  const warn = (what: string) => (err: unknown) =>
    ctx.serverLogger.warn(`[watson-mirror] ${q.caseId}: could not ${what} ${key}: ${(err as Error).message}`);
  const at = new Date().toISOString();
  await mirrors
    .acceptInbound({ key, caseId: q.caseId, text: q.text, actor: q.actor, at })
    .catch(warn("save accepted question"));
  return () => mirrors.settleInbound(key).catch(warn("clear accepted question"));
}

/** One accepted question's round, and a refusal said in the chat (it never becomes a Watson turn). */
async function runQuestion(
  input: DispatchInput,
  caseId: string,
  text: string,
  actor: string,
  seenKey: string | undefined,
): Promise<void> {
  const { ctx, channelId, userId } = input;
  const result = await runWatsonSlash(ctx, caseId, text, actor, seenKey);
  if (!result.ok) {
    await sendTelegramMessage({
      botToken: telegramBotToken,
      apiBase: telegramApiBase(),
      chatId: channelId,
      text: flat(result.reply),
      log: ctx.serverLogger,
      limiters: sharedTelegramLimiters, // #2711
    });
  }
  mirrorAudit(ctx, `telegram:${userId}`)(
    caseId,
    "slash-command-ask",
    `Watson question from Telegram chat ${channelId} → ${result.ok ? "Watson answered" : result.reply.title.slice(0, 200)}`,
    ...(result.ok ? [] : (["error"] as const)),
  );
}
