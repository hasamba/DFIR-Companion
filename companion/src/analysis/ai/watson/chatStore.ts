import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import type { CaseStore } from "../../../storage/caseStore.js";
import { chainCountOf, chainMaxOf } from "./autoChain.js";
import { WATSON_AUTO_SEARCHES_KEPT, WATSON_AUTO_SET_ASIDE_MAX } from "./autoProgress.js";
import { WatsonHistoryStore } from "./historyStore.js";
import { proposalSchema } from "./proposalSchema.js";
import {
  isRosterFieldValid,
  keepRosterDurable,
  maskRosterOf,
  rosterSidecarReadable,
  watsonRosterReader,
  WatsonRosterUnreadable,
} from "./rosterRead.js";
import type { WatsonMaskRoster } from "./superRoster.js";
import { turnSchema } from "./turnSchema.js";
import {
  emptyWatsonChat,
  type WatsonCaseEvent,
  type WatsonChat,
  type WatsonProposal,
  type WatsonReactionsPaused,
  type WatsonTurn,
} from "./types.js";
import { isPlainObject, replaceStateFile } from "../../../storage/lenientRows.js";

// Per-case persistence for the Watson chat (state/watson-chat.json). A side file like
// hunt-outcomes.json: not part of InvestigationState, in SNAPSHOT_STATE_FILES so the chat travels
// with an exported case. Every writer goes through update(), which serializes per case. Every save
// also folds the chat's mask roster into the durable sidecar (rosterRead.ts), which a restore never
// rewinds.

export { maskRosterOf };

export const WATSON_MAX_TURNS = 400;
export const WATSON_TURN_TEXT_MAX = 8000;

const pasteSchema = z.object({
  id: z.string(),
  storedName: z.string(),
  filename: z.string(),
  bytes: z.number(),
  lines: z.number(),
  at: z.string(),
  parsed: z
    .union([
      z.object({ kind: z.literal("text"), reason: z.string() }),
      z.object({ kind: z.string(), rows: z.number(), held: z.number() }),
    ])
    .optional()
    .catch(undefined),
});

const caseEventSchema = z.object({
  kind: z.enum(["import", "notebook", "star", "hunt", "other", "continue"]).catch("other"),
  text: z.string(),
  at: z.string().catch(""),
  proposalIds: z.array(z.string()).optional().catch(undefined),
});

/** A phase-1 chat stored each case event as a bare line: it loads as kind "other", time unknown. */
const caseEventItem = z.union([
  z.string().transform((text): WatsonCaseEvent => ({ kind: "other", text, at: "" })),
  caseEventSchema,
]);

function lenientList<T>(raw: unknown, schema: z.ZodType<T, z.ZodTypeDef, unknown>): T[] {
  if (!Array.isArray(raw)) return [];
  const out: T[] = [];
  for (const item of raw) {
    const r = schema.safeParse(item);
    if (r.success) out.push(r.data);
  }
  return out;
}

const strings = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((e): e is string => typeof e === "string") : [];

const PAUSES: readonly string[] = ["presidio", "limit", "errors"];

/**
 * The reaction bookkeeping of a stored chat. A chat written before `analystEngaged` existed counts as
 * engaged when it still holds an analyst turn (the flag is then saved with it, so it survives the cap).
 */
function reactionFields(
  o: Record<string, unknown>,
  turns: readonly WatsonTurn[],
): Pick<
  WatsonChat,
  | "reactionsPaused"
  | "reactionFailures"
  | "analystEngaged"
  | "autoChainLaunches"
  | "autoChainMax"
  | "autoChainStopped"
  | "autoIdleRounds"
  | "autoSearchesRun"
  | "autoIdleFocus"
  | "autoSetAside"
> {
  const failures = o.reactionFailures;
  const chain = chainCountOf(o.autoChainLaunches);
  return {
    ...(typeof o.reactionsPaused === "string" && PAUSES.includes(o.reactionsPaused)
      ? { reactionsPaused: o.reactionsPaused as WatsonReactionsPaused }
      : {}),
    ...(typeof failures === "number" && Number.isInteger(failures) && failures > 0
      ? { reactionFailures: failures }
      : {}),
    ...(o.analystEngaged === true || turns.some((t) => t.role === "analyst") ? { analystEngaged: true } : {}),
    // The Auto chain count, read fail-closed: a malformed value reads as the cap (autoChain.ts).
    ...(chain !== undefined ? { autoChainLaunches: chain } : {}),
    // The analyst's chain limit (a bad value reads as the default) and Stop chain.
    ...(o.autoChainMax !== undefined ? { autoChainMax: chainMaxOf(o.autoChainMax) } : {}),
    ...(o.autoChainStopped === true ? { autoChainStopped: true } : {}),
    ...(typeof o.autoIdleRounds === "number" && Number.isInteger(o.autoIdleRounds) && o.autoIdleRounds > 0
      ? { autoIdleRounds: o.autoIdleRounds }
      : {}),
    ...idList("autoSearchesRun", o.autoSearchesRun, WATSON_AUTO_SEARCHES_KEPT),
    ...idList("autoSetAside", o.autoSetAside, WATSON_AUTO_SET_ASIDE_MAX),
    ...idList("autoIdleFocus", o.autoIdleFocus, WATSON_AUTO_SET_ASIDE_MAX),
  };
}

/** A saved list of strings, cut to its cap; anything else reads as absent (autoProgress.ts). */
function idList<K extends string>(key: K, raw: unknown, max: number): Partial<Record<K, string[]>> {
  if (!Array.isArray(raw)) return {};
  const list = raw.filter((x): x is string => typeof x === "string").slice(0, max);
  return list.length ? ({ [key]: list } as Partial<Record<K, string[]>>) : {};
}

function parseChat(raw: unknown): WatsonChat {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return emptyWatsonChat();
  const o = raw as Record<string, unknown>;
  const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);
  const turns = lenientList<WatsonTurn>(o.turns, turnSchema);
  const maskRoster = maskRosterOf(o.maskRoster);
  return {
    turns,
    proposals: lenientList<WatsonProposal>(o.proposals, proposalSchema),
    pastes: lenientList(o.pastes, pasteSchema),
    unreadPasteIds: strings(o.unreadPasteIds),
    memory: typeof o.memory === "string" ? o.memory : "",
    pendingCaseEvents: lenientList<WatsonCaseEvent>(o.pendingCaseEvents, caseEventItem),
    ...reactionFields(o, turns),
    costUSD: num(o.costUSD),
    tokens: num(o.tokens),
    calls: num(o.calls),
    ...(typeof o.threadStartAt === "string" && o.threadStartAt ? { threadStartAt: o.threadStartAt } : {}),
    // The persisted mask roster, read leniently (an older chat has none). No host or user is dropped (H5).
    ...(maskRoster ? { maskRoster } : {}),
  };
}

// A decided-against proposal (rejected, undone) whose turn left the chat is dropped; every pending and
// applied proposal stays, since apply and undo need them.
const SETTLED: ReadonlySet<WatsonProposal["status"]> = new Set(["rejected", "undone"]);

// New object: oldest turns dropped past the cap, over-long text trimmed, settled proposals of dropped
// turns removed. The input is not mutated.
function normalize(chat: WatsonChat): WatsonChat {
  const turns = chat.turns
    .slice(-WATSON_MAX_TURNS)
    .map((t) =>
      t.text.length > WATSON_TURN_TEXT_MAX ? { ...t, text: t.text.slice(0, WATSON_TURN_TEXT_MAX) } : t,
    );
  const kept = new Set(turns.map((t) => t.id));
  const proposals = chat.proposals.filter((p) => !SETTLED.has(p.status) || kept.has(p.turnId));
  return { ...chat, turns, proposals };
}

export class WatsonChatStore {
  private readonly chains = new Map<string, Promise<unknown>>();
  // Per case: the background note being written right now, which a Close waits for.
  private readonly noting = new Map<string, Promise<void>>();

  /** Every turn ever, append-only; update() is its only writer. */
  readonly history: WatsonHistoryStore;

  constructor(private readonly cases: CaseStore) {
    this.history = new WatsonHistoryStore(cases);
  }

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "watson-chat.json");
  }

  // Empty chat when the file is absent or malformed, so a corrupt side file never sinks a request.
  async load(caseId: string): Promise<WatsonChat> {
    return (await this.read(caseId)).chat;
  }

  /** The chat, and whether the file is corrupt: bad JSON, the wrong shape, or a malformed roster (F4). */
  private async read(caseId: string): Promise<{ chat: WatsonChat; corrupt: boolean }> {
    let raw: unknown;
    try {
      raw = JSON.parse(await readFile(this.path(caseId), "utf8")) as unknown;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT")
        return { chat: emptyWatsonChat(), corrupt: false };
      if (err instanceof SyntaxError) return { chat: emptyWatsonChat(), corrupt: true };
      throw err;
    }
    const notChat = typeof raw !== "object" || raw === null || Array.isArray(raw);
    const corrupt = notChat || !isRosterFieldValid((raw as Record<string, unknown>).maskRoster);
    return { chat: parseChat(raw), corrupt };
  }

  // A corrupt chat's roster is unknown. Without a readable sidecar (the superset), a write would save a
  // clean chat with no roster and the roster read would stop failing closed, so the write is refused.
  private async refuseUnknownRoster(caseId: string, corrupt: boolean): Promise<void> {
    if (corrupt && !(await rosterSidecarReadable(this.cases.stateDir(caseId))))
      throw new WatsonRosterUnreadable();
  }

  /**
   * The case's mask roster: the chat's and the durable sidecar's, merged. Cheap (one shared, stat-
   * validated cache) and fail closed: an unreadable file throws WatsonRosterUnreadable. load() stays
   * lenient, for chat rendering.
   */
  loadRoster(caseId: string): Promise<WatsonMaskRoster | undefined> {
    return watsonRosterReader.read(this.cases.stateDir(caseId));
  }

  // The sidecar is written first, so it stays a superset of every roster the chat file ever held.
  async save(caseId: string, chat: WatsonChat): Promise<void> {
    const dir = this.cases.stateDir(caseId);
    try {
      await keepRosterDurable(dir, chat.maskRoster);
      // A chat file that cannot be read whole (bad JSON, wrong shape, bad roster) is kept first.
      await replaceStateFile(
        this.path(caseId),
        JSON.stringify(normalize(chat), null, 2),
        (v) => isPlainObject(v) && isRosterFieldValid(v.maskRoster),
      );
    } finally {
      watsonRosterReader.forget(dir);
    }
  }

  // Every turn the update added goes to the history file first, so a failed append fails the update
  // and the chat file never holds a turn the history lacks. A chat that has no history file yet
  // (it predates the history) seeds it with the turns it already holds.
  private async keepHistory(caseId: string, before: WatsonChat, after: WatsonChat): Promise<void> {
    const known = new Set(before.turns.map((t) => t.id));
    const added = after.turns.filter((t) => !known.has(t.id));
    const seed = (await this.history.exists(caseId)) ? [] : before.turns;
    await this.history.append(caseId, [...seed, ...added]);
  }

  /**
   * A background note on the chat (a case event): dropped when the case is closed or archived by the
   * time its turn comes. The status is read at the write itself, and `notesWritten` covers the note
   * that read it just before the Close was saved.
   */
  noteIfOpen(caseId: string, fn: (chat: WatsonChat) => WatsonChat): Promise<void> {
    return this.inTurn(caseId, async () => {
      let written = (): void => {};
      this.noting.set(caseId, new Promise<void>((done) => (written = done))); // before the status read
      try {
        const status = (await this.cases.getCaseMeta(caseId))?.status;
        if (status !== "closed" && status !== "archived") await this.apply(caseId, fn);
      } finally {
        this.noting.delete(caseId);
        written();
      }
    });
  }

  /** Resolves once no background note is being written. Queued notes are not waited for: they read the status later. */
  async notesWritten(caseId: string): Promise<void> {
    await this.noting.get(caseId);
  }

  // Load, apply fn, save, return the saved chat. Calls for one case run one at a time, so
  // concurrent writers never lose each other's writes. A throwing fn rejects only its own call.
  // Order (F3): the new roster goes to the durable sidecar first, then the turns to the history, then
  // the chat. A failed sidecar write stops the update, so history never holds a name both rosters lack.
  update(caseId: string, fn: (chat: WatsonChat) => WatsonChat | Promise<WatsonChat>): Promise<WatsonChat> {
    return this.inTurn(caseId, () => this.apply(caseId, fn));
  }

  private async apply(
    caseId: string,
    fn: (chat: WatsonChat) => WatsonChat | Promise<WatsonChat>,
  ): Promise<WatsonChat> {
    const { chat, corrupt } = await this.read(caseId);
    await this.refuseUnknownRoster(caseId, corrupt);
    const changed = await fn(chat);
    await keepRosterDurable(this.cases.stateDir(caseId), changed.maskRoster);
    await this.keepHistory(caseId, chat, changed);
    const next = normalize(changed);
    await this.save(caseId, next);
    return next;
  }

  private inTurn<T>(caseId: string, task: () => Promise<T>): Promise<T> {
    const prev = this.chains.get(caseId) ?? Promise.resolve();
    const run = prev.then(task);
    const tail = run.catch(() => undefined);
    this.chains.set(caseId, tail);
    void tail.then(() => {
      if (this.chains.get(caseId) === tail) this.chains.delete(caseId);
    });
    return run;
  }
}
