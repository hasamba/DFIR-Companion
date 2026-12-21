import { timingSafeEqual } from "node:crypto";
import { mkdir, readFile } from "node:fs/promises";
import { dirname } from "node:path";
import { z } from "zod";
import { StateLock } from "../../analysis/stateLock.js";
import { atomicWrite } from "../../storage/atomicWrite.js";
import { isCurrentActionToken, newActionToken } from "./watsonMirrorActions.js";

// #2647: the Telegram mirror's durable state, one GLOBAL JSON file beside the chat bindings
// (notifications/watson-mirror.json) — never under cases/. Older code ignores it, so a rollback is
// safe. An absent entry means mirroring is off for that chat; turning it on again starts fresh (no
// history replay).
//
// Delivery is at-least-once per chat: enqueue (persist) → send → markSent (persist). A crash between
// the send and the mark re-sends one message; nothing is lost. A malformed file reads as empty, so a
// damaged file fails closed: no chat mirrors until someone turns it on again.

export const MIRROR_SENT_MAX = 500;
export const MIRROR_MESSAGE_IDS_MAX = 200;
export const MIRROR_SEEN_MAX = 1000;
/** A held chat collects turn ids; past this many the oldest are dropped (about 100 KB of ids). */
export const MIRROR_PENDING_MAX = 5000;
/** #2712: button tokens kept per chat; the oldest buttons stop working past this many. */
export const MIRROR_ACTIONS_MAX = 300;

/** #2897: constant-time token comparison; unequal lengths never reach timingSafeEqual (it would throw). */
function tokensEqual(stored: string, candidate: string): boolean {
  const a = Buffer.from(stored, "utf8");
  const b = Buffer.from(candidate, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

const retrySchema = z.object({ attempt: z.number().int().nonnegative(), nextAt: z.string() });
const actionSchema = z.object({ token: z.string().min(1), proposalId: z.string().min(1) });

const chatSchema = z.object({
  caseId: z.string().min(1),
  chatType: z.string().catch("private"),
  enabledAt: z.string(),
  enabledBy: z.string().catch(""),
  /** The binding's boundAt when mirroring was turned on: a rebind changes it, which stops the mirror. */
  boundAt: z.string().catch(""),
  /** The newest turn id ever enqueued: the scan resumes after it, from the history when it rotated. */
  cursor: z.string().optional().catch(undefined),
  pending: z.array(z.string()).catch([]),
  sent: z.array(z.string()).catch([]),
  messageIds: z.array(z.number()).catch([]),
  held: z.boolean().optional().catch(undefined),
  /** When the last batch went out (the 60 s Auto window). */
  lastBatchAt: z.string().optional().catch(undefined),
  retry: retrySchema.optional().catch(undefined),
  /** #2710: turns beyond the history window were skipped; the one-line notice is still owed. */
  gapPending: z.boolean().optional().catch(undefined),
  /**
   * #2712: the Apply / Reject buttons' opaque tokens, one per proposal. Kept inside the chat's entry,
   * so switching mirroring off (or off and on again) kills every button sent before.
   */
  actions: z.array(actionSchema).catch([]),
});

export type WatsonMirrorChat = z.infer<typeof chatSchema>;
export type WatsonMirrorEntry = WatsonMirrorChat & { chatId: string };

// #3971: generous caps on the saved records, far above anything the writers produce (a record over a
// cap would be dropped at read). Defence in depth against a corrupted or hand-edited file.
const KEY_MAX = 256;
const ID_MAX = 64;
const TOKEN_MAX = 64;
const CASE_ID_MAX = 128;
const PROPOSAL_ID_MAX = 256;
const ACTOR_MAX = 256;
const AT_MAX = 64;
/** Matches WATSON_TURN_TEXT_MAX, the length a question is cut to before it is saved. */
const QUESTION_TEXT_MAX = 8000;

/** #3938: a question accepted from Telegram whose round has not ended yet. */
const acceptedSchema = z.object({
  key: z.string().min(1).max(KEY_MAX),
  caseId: z.string().min(1).max(CASE_ID_MAX),
  text: z.string().max(QUESTION_TEXT_MAX),
  actor: z.string().max(ACTOR_MAX),
  at: z.string().max(AT_MAX),
});

export type AcceptedInbound = z.infer<typeof acceptedSchema>;

/**
 * #3941: an Apply / Reject press accepted from Telegram that has not been handled yet. It keeps what
 * the live checks need (token, chat, user), so a restart decides it through the same path.
 */
const pressSchema = z.object({
  key: z.string().min(1).max(KEY_MAX),
  chatId: z.string().min(1).max(ID_MAX),
  userId: z.string().min(1).max(ID_MAX),
  token: z.string().min(1).max(TOKEN_MAX),
  action: z.enum(["apply", "reject"]),
  caseId: z.string().min(1).max(CASE_ID_MAX),
  proposalId: z.string().min(1).max(PROPOSAL_ID_MAX),
  actor: z.string().max(ACTOR_MAX),
  at: z.string().max(AT_MAX),
});

export type AcceptedPress = z.infer<typeof pressSchema>;

const fileSchema = z.object({
  chats: z.record(z.string(), z.unknown()).catch({}),
  seen: z.array(z.string()).catch([]),
  accepted: z.array(z.unknown()).catch([]),
  presses: z.array(z.unknown()).catch([]),
});

interface MirrorFile {
  chats: Record<string, WatsonMirrorChat>;
  seen: string[];
  accepted: AcceptedInbound[];
  presses: AcceptedPress[];
}

const EMPTY: MirrorFile = { chats: {}, seen: [], accepted: [], presses: [] };

const validOnly = <T>(schema: z.ZodType<T>, list: readonly unknown[]): T[] =>
  list.flatMap((a) => {
    const r = schema.safeParse(a);
    return r.success ? [r.data] : [];
  });

function parseFile(raw: unknown): MirrorFile {
  const f = fileSchema.safeParse(raw);
  if (!f.success) return EMPTY;
  const chats: Record<string, WatsonMirrorChat> = {};
  for (const [id, v] of Object.entries(f.data.chats)) {
    const c = chatSchema.safeParse(v);
    if (c.success) chats[id] = c.data;
  }
  const accepted = validOnly(acceptedSchema, f.data.accepted);
  const presses = validOnly(pressSchema, f.data.presses);
  return { chats, seen: f.data.seen, accepted, presses };
}

const tail = <T>(list: readonly T[], max: number): T[] => list.slice(Math.max(0, list.length - max));

/** What patch() may change; the queue, sets and identity go through their own methods. */
export type WatsonMirrorPatch = Partial<
  Pick<WatsonMirrorChat, "held" | "lastBatchAt" | "retry" | "gapPending">
>;

export class WatsonMirrorStore {
  private readonly lock = new StateLock();
  /** #3934: inbound keys this process has taken on. Memory only and never released; bounded like `seen`. */
  private readonly claimed = new Set<string>();

  constructor(readonly file: string) {}

  private async read(): Promise<MirrorFile> {
    let text: string;
    try {
      text = await readFile(this.file, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return EMPTY;
      throw err;
    }
    try {
      return parseFile(JSON.parse(text));
    } catch {
      return EMPTY; // malformed: fail closed
    }
  }

  private async write(f: MirrorFile): Promise<void> {
    await mkdir(dirname(this.file), { recursive: true });
    await atomicWrite(this.file, JSON.stringify(f, null, 2));
  }

  private mutate<T>(fn: (f: MirrorFile) => { next?: MirrorFile; out: T }): Promise<T> {
    return this.lock.runExclusive(this.file, async () => {
      const { next, out } = fn(await this.read());
      if (next) await this.write(next);
      return out;
    });
  }

  /** Change one chat's entry; a chat switched off in the meantime stays off. */
  private updateChat(chatId: string, fn: (c: WatsonMirrorChat) => WatsonMirrorChat): Promise<void> {
    return this.mutate((f) => {
      const cur = f.chats[chatId];
      if (!cur) return { out: undefined };
      return { next: { ...f, chats: { ...f.chats, [chatId]: fn(cur) } }, out: undefined };
    });
  }

  async get(chatId: string): Promise<WatsonMirrorEntry | undefined> {
    const c = (await this.read()).chats[chatId];
    return c ? { ...c, chatId } : undefined;
  }

  async list(): Promise<WatsonMirrorEntry[]> {
    return Object.entries((await this.read()).chats).map(([chatId, c]) => ({ ...c, chatId }));
  }

  async listCase(caseId: string): Promise<WatsonMirrorEntry[]> {
    return (await this.list()).filter((c) => c.caseId === caseId);
  }

  enable(
    chatId: string,
    input: { caseId: string; chatType: string; by: string; boundAt: string; at: string; cursor?: string },
  ): Promise<WatsonMirrorEntry> {
    const entry: WatsonMirrorChat = {
      caseId: input.caseId,
      chatType: input.chatType,
      enabledAt: input.at,
      enabledBy: input.by,
      boundAt: input.boundAt,
      ...(input.cursor ? { cursor: input.cursor } : {}),
      pending: [],
      sent: [],
      messageIds: [],
      actions: [],
    };
    return this.mutate((f) => ({
      next: { ...f, chats: { ...f.chats, [chatId]: entry } },
      out: { ...entry, chatId },
    }));
  }

  /** Switch one chat off. Returns the entry it had, or undefined when it was not mirroring. */
  disable(chatId: string): Promise<WatsonMirrorEntry | undefined> {
    return this.mutate((f) => {
      const cur = f.chats[chatId];
      if (!cur) return { out: undefined };
      const chats = { ...f.chats };
      delete chats[chatId];
      return { next: { ...f, chats }, out: { ...cur, chatId } };
    });
  }

  /** Switch off every chat mirroring the case (deleted, or password-protected). */
  disableCase(caseId: string): Promise<WatsonMirrorEntry[]> {
    return this.mutate((f) => {
      const gone = Object.entries(f.chats).filter(([, c]) => c.caseId === caseId);
      if (gone.length === 0) return { out: [] };
      const chats = Object.fromEntries(Object.entries(f.chats).filter(([, c]) => c.caseId !== caseId));
      return { next: { ...f, chats }, out: gone.map(([chatId, c]) => ({ ...c, chatId })) };
    });
  }

  /** Add turn ids in chat order, skipping ones already pending or sent, and move the cursor. */
  enqueue(chatId: string, ids: readonly string[], cursor: string): Promise<void> {
    return this.updateChat(chatId, (c) => {
      const known = new Set([...c.pending, ...c.sent]);
      const fresh = ids.filter((id) => !known.has(id));
      return { ...c, pending: tail([...c.pending, ...fresh], MIRROR_PENDING_MAX), cursor };
    });
  }

  /** The turns went out: off the queue, into the sent set; the Telegram message ids are kept for replies. */
  markSent(chatId: string, ids: readonly string[], messageIds: readonly number[]): Promise<void> {
    return this.updateChat(chatId, (c) => {
      const done = new Set(ids);
      return {
        ...c,
        pending: c.pending.filter((id) => !done.has(id)),
        sent: tail([...c.sent.filter((id) => !done.has(id)), ...ids], MIRROR_SENT_MAX),
        messageIds: tail([...c.messageIds, ...messageIds], MIRROR_MESSAGE_IDS_MAX),
      };
    });
  }

  /** Remember a message the mirror sent that carries no turn (the hold notice, "Mirroring started"). */
  addMessageIds(chatId: string, messageIds: readonly number[]): Promise<void> {
    return this.updateChat(chatId, (c) => ({
      ...c,
      messageIds: tail([...c.messageIds, ...messageIds], MIRROR_MESSAGE_IDS_MAX),
    }));
  }

  patch(chatId: string, p: WatsonMirrorPatch): Promise<void> {
    return this.updateChat(chatId, (c) => {
      const next: WatsonMirrorChat = { ...c, ...p };
      if ("retry" in p && p.retry === undefined) delete next.retry;
      if ("held" in p && !p.held) delete next.held;
      return next;
    });
  }

  /**
   * #2712: the button token of each proposal, minted (and persisted) for the ones that have none, BEFORE
   * the message carrying the buttons is sent. Only for the enablement the caller read: a chat switched
   * off, or off and on again, in the meantime gets no tokens ({}), so an old batch never arms new buttons.
   */
  actionTokens(
    chatId: string,
    enabledAt: string,
    proposalIds: readonly string[],
  ): Promise<Record<string, string>> {
    return this.mutate((f) => {
      const cur = f.chats[chatId];
      if (!cur || cur.enabledAt !== enabledAt || proposalIds.length === 0) return { out: {} };
      // #2897: a pre-upgrade (96-bit) token is never re-used on a new button, and is dropped on this write.
      const current = cur.actions.filter((a) => isCurrentActionToken(a.token));
      const known = new Map(current.map((a) => [a.proposalId, a.token]));
      const fresh = [...new Set(proposalIds)]
        .filter((id) => !known.has(id))
        .map((proposalId) => ({ token: newActionToken(), proposalId }));
      const out = Object.fromEntries(
        proposalIds.map((id) => [id, known.get(id) ?? fresh.find((a) => a.proposalId === id)!.token]),
      );
      if (fresh.length === 0 && current.length === cur.actions.length) return { out };
      const actions = tail([...current, ...fresh], MIRROR_ACTIONS_MAX);
      return { next: { ...f, chats: { ...f.chats, [chatId]: { ...cur, actions } } }, out };
    });
  }

  /**
   * #2712: the chat entry and proposal a button token belongs to, or undefined (unknown or expired).
   * #2897: only a current-length token is honoured, compared in constant time, and every stored token
   * is compared (no early exit) so the response time does not depend on where a match sits.
   */
  async findAction(token: string): Promise<{ entry: WatsonMirrorEntry; proposalId: string } | undefined> {
    if (!isCurrentActionToken(token)) return undefined;
    let found: { entry: WatsonMirrorEntry; proposalId: string } | undefined;
    for (const [chatId, c] of Object.entries((await this.read()).chats)) {
      for (const a of c.actions) {
        if (tokensEqual(a.token, token) && !found)
          found = { entry: { ...c, chatId }, proposalId: a.proposalId };
      }
    }
    return found;
  }

  /** Has this inbound update been accepted already? Read-only: a replay is ignored before any rate limit. */
  async hasInbound(key: string): Promise<boolean> {
    return (await this.read()).seen.includes(key);
  }

  /** #3934: has this process already taken on this inbound update (running, or done)? */
  isClaimed(key: string): boolean {
    return this.claimed.has(key);
  }

  /**
   * #3934: true the first time this process takes on `key`, false for any repeat. Synchronous, so two
   * concurrent deliveries of one message cannot both win. Unlike `seen` it is not persisted: after a
   * restart only the Watson chat says whether a seen question was answered.
   */
  claimInbound(key: string): boolean {
    if (this.claimed.has(key)) return false;
    this.claimed.add(key);
    if (this.claimed.size > MIRROR_SEEN_MAX)
      this.claimed.delete(this.claimed.values().next().value as string);
    return true;
  }

  /** #3934: undo a claim whose question was never taken on (its seen mark could not be saved). */
  releaseInbound(key: string): void {
    this.claimed.delete(key);
  }

  /** Inbound dedup by `<chat>:<message_id>`: true the first time, false for a replay. Persisted. */
  markInbound(key: string): Promise<boolean> {
    return this.mutate((f) => {
      if (f.seen.includes(key)) return { out: false };
      return { next: { ...f, seen: tail([...f.seen, key], MIRROR_SEEN_MAX) }, out: true };
    });
  }

  /**
   * #3938: save a question accepted from Telegram before the update is confirmed, so a hard stop
   * before its round ends leaves a record the startup sweep can turn into a lost-answer note.
   */
  acceptInbound(record: AcceptedInbound): Promise<void> {
    return this.mutate((f) => {
      const rest = f.accepted.filter((a) => a.key !== record.key);
      return { next: { ...f, accepted: tail([...rest, record], MIRROR_SEEN_MAX) }, out: undefined };
    });
  }

  /** #3938: the accepted questions whose round has not ended, oldest first. */
  async acceptedInbound(): Promise<AcceptedInbound[]> {
    return (await this.read()).accepted;
  }

  /** #3938: forget accepted questions (their round ended, or the startup sweep wrote them). */
  settleInbound(...keys: string[]): Promise<void> {
    const drop = new Set(keys);
    return this.mutate((f) => {
      if (!f.accepted.some((a) => drop.has(a.key))) return { out: undefined };
      return { next: { ...f, accepted: f.accepted.filter((a) => !drop.has(a.key)) }, out: undefined };
    });
  }

  /** #3941: save a press accepted from Telegram before the update is confirmed (cleared once handled). */
  acceptPress(record: AcceptedPress): Promise<void> {
    return this.mutate((f) => {
      const rest = f.presses.filter((p) => p.key !== record.key);
      return { next: { ...f, presses: tail([...rest, record], MIRROR_SEEN_MAX) }, out: undefined };
    });
  }

  /** #3941: the accepted presses not handled yet, oldest first. */
  async acceptedPresses(): Promise<AcceptedPress[]> {
    return (await this.read()).presses;
  }

  /** #3941: forget accepted presses (handled, whatever the outcome). */
  settlePress(...keys: string[]): Promise<void> {
    const drop = new Set(keys);
    return this.mutate((f) => {
      if (!f.presses.some((p) => drop.has(p.key))) return { out: undefined };
      return { next: { ...f, presses: f.presses.filter((p) => !drop.has(p.key)) }, out: undefined };
    });
  }
}
