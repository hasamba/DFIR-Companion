import { readSiemLimits, siemConfigured } from "../../siemSearch.js";
import type { AIProvider } from "../../../providers/provider.js";
import { textKeyLines } from "../../keyRows.js";
import type { InvestigationState } from "../../stateTypes.js";
import { callAiJson } from "../aiContext.js";
import { getWatsonPrompt } from "../prompts/index.js";
import { withEvidenceRule } from "../evidenceRule.js";
import { assertCanContinue } from "./guardedCall.js";
import { WATSON_HISTORY_ID, WATSON_HISTORY_NAME } from "./historyStore.js";
import { promptEntities } from "./pasteEntities.js";
import { pasteHead, searchPaste } from "./pasteSearch.js";
import { buildWatsonUserPrompt, watsonCachePrefix, type WatsonPromptInput } from "./promptBuilder.js";
import { halvedRowBudget } from "../../promptBudget.js";
import { WATSON_TIMELINE_MIN, watsonTimelineBudget } from "./watsonBudget.js";
import { watsonTimelineBlock } from "./watsonTimeline.js";
import { watsonModelReplySchema, type WatsonReply } from "./replySchema.js";
import {
  buildWatsonCaseHead,
  coverageOf,
  hasStandardQuestions,
  mainLanguages,
  readPasteText,
  type WatsonRoundContext,
} from "./roundContext.js";
import { shownVeloHosts } from "./velo/veloPrompt.js";
import { loadVeloFleet } from "./velo/veloFleet.js";
import { ensureStandardQuestions } from "./standardQuestions.js";
import { excerptRoster } from "./rowTextHosts.js";
import { mergeMaskRoster } from "./superRoster.js";
import type { WatsonChat, WatsonCoverage, WatsonPaste, WatsonTurn } from "./types.js";

// How a Watson request is built, shared by the round (round.ts) and "Preview what the AI will see"
// (preview.ts), so the preview shows exactly the request a round sends: the same prompt inputs, the
// same paste attached, and the same callAiJson call with the same prompt entities for masking.

export const WATSON_LABEL = "watson";

/** The state a round reads after it seeds the standard questions, built in memory (nothing saved). */
export function withStandardQuestions(state: InvestigationState): InvestigationState {
  return hasStandardQuestions(state)
    ? state
    : { ...state, keyQuestions: ensureStandardQuestions(state.keyQuestions) };
}

/** A paste counts as shown only once a Watson turn answered the turn that carried it. */
function pasteAnswered(turns: readonly WatsonTurn[], pasteId: string): boolean {
  return turns.some((t, i) => t.pasteId === pasteId && turns[i + 1]?.role === "watson");
}

/** Which paste a message carries, and whether its head is attached to the prompt. */
export interface PasteChoice {
  /** The paste the message names, else the newest one no successful round has read yet. */
  paste: WatsonPaste | undefined;
  /** The paste whose head goes into the prompt, when it was not read or not answered yet. */
  newPaste: WatsonPaste | undefined;
  /** The head is attached on its own (the message named no paste). */
  auto: boolean;
}

export function choosePaste(chat: WatsonChat, pasteId: string | undefined): PasteChoice {
  const id = pasteId ?? chat.unreadPasteIds.at(-1);
  const paste = id ? chat.pastes.find((p) => p.id === id) : undefined;
  const unread = paste && chat.unreadPasteIds.includes(paste.id);
  const newPaste = paste && (unread || !pasteAnswered(chat.turns, paste.id)) ? paste : undefined;
  return { paste, newPaste, auto: !pasteId && !!newPaste };
}

/** The first lines of a stored paste, as the prompt's PASTE block. */
export async function headExcerpt(
  ctx: WatsonRoundContext,
  caseId: string,
  paste: WatsonPaste,
): Promise<NonNullable<WatsonPromptInput["pasteExcerpt"]>> {
  const text = await readPasteText(ctx.cases, caseId, paste);
  const head = pasteHead(text);
  const shownLines = head ? head.split("\n").length : 0;
  return {
    pasteId: paste.id,
    filename: paste.filename,
    text: head,
    truncated: shownLines < paste.lines,
    keyLines: textKeyLines(text), // #4284: from the whole paste, the head can cut the BEGIN or END line
  };
}

/** A search's excerpt, plus its honest counts: every matching line, and the ones written to `text`. */
export type SearchExcerpt = NonNullable<WatsonPromptInput["pasteExcerpt"]> & {
  matchedLines: number;
  emittedMatchLines: number[];
};

/**
 * What a search hop shows: the lines of a stored paste, or (pasteId "history") of the full chat
 * history, that match the terms. Undefined for a paste id the chat does not hold.
 */
export async function searchExcerpt(
  ctx: WatsonRoundContext,
  caseId: string,
  chat: WatsonChat,
  search: { pasteId: string; terms: readonly string[] },
): Promise<SearchExcerpt | undefined> {
  const none = `(no line matched: ${search.terms.join(", ")})`;
  if (search.pasteId === WATSON_HISTORY_ID) {
    const history = await ctx.chatStore.history.text(caseId);
    const found = searchPaste(history.text, search.terms);
    return {
      pasteId: WATSON_HISTORY_ID,
      filename: WATSON_HISTORY_NAME,
      text: found.excerpt || none,
      truncated: found.truncated || history.truncated,
      keyLines: history.sources.flatMap(textKeyLines),
      matchedLines: found.matchedLines,
      emittedMatchLines: found.emittedMatchLines,
    };
  }
  const target = chat.pastes.find((p) => p.id === search.pasteId);
  if (!target) return undefined;
  const whole = await readPasteText(ctx.cases, caseId, target);
  const found = searchPaste(whole, search.terms);
  return {
    pasteId: target.id,
    filename: target.filename,
    text: found.excerpt || none,
    truncated: found.truncated,
    keyLines: textKeyLines(whole),
    matchedLines: found.matchedLines,
    emittedMatchLines: found.emittedMatchLines,
  };
}

/**
 * The turns the history search can reach, not counting the message being answered (that is the
 * ANALYST block). A chat that predates the history file counts its own turns: a round seeds the
 * file from them, so the preview, which writes nothing, shows the same number.
 */
async function historyTurnCount(
  ctx: WatsonRoundContext,
  caseId: string,
  chat: WatsonChat,
  analystSaved: boolean,
): Promise<number> {
  const store = ctx.chatStore.history;
  if (!(await store.exists(caseId))) return chat.turns.length;
  return Math.max(0, (await store.count(caseId)) - (analystSaved ? 1 : 0));
}

/** #4421: a cut budget is rounded down to this, so later cut rounds tend to share a cached prefix. */
const SHRINK_STEP_CHARS = 4_000;

/** A round's smaller timeline, and what it covers (#4421). */
export interface WatsonSmallerTimeline {
  caseTimeline: string;
  cover: WatsonCoverage | undefined;
}

/**
 * The prompt inputs every request of a round shares. `chat` is the chat WITHOUT the message being
 * answered: that message is the ANALYST block and is not repeated as recent chat.
 */
export async function watsonBaseInput(
  ctx: WatsonRoundContext,
  caseId: string,
  state: InvestigationState,
  chat: WatsonChat,
  analystText: string,
  analystSaved = false,
  toolCap = 0, // #2658: tool mode reserves room for its biggest batch of results (watsonBudget.ts)
): Promise<{
  base: WatsonPromptInput;
  cover: WatsonCoverage | undefined;
  /** The timeline at about half the prompt's size; undefined when no event could be left out. */
  shrink(): WatsonSmallerTimeline | undefined;
}> {
  const head = await buildWatsonCaseHead(ctx, caseId, state);
  const rest: WatsonPromptInput = {
    state,
    chat,
    analystText,
    caseContext: head.text,
    mainLanguages: await mainLanguages(ctx, caseId, state),
    historyTurns: await historyTurnCount(ctx, caseId, chat, analystSaved),
    ...(await loadVeloFleet(ctx, caseId).then((f) => (f ? { velo: f.prompt } : {}))),
    ...(siemConfigured(process.env) ? { crowdstrike: readSiemLimits(process.env) } : {}), // #2666
  };
  // #2658: the timeline takes what the model's window leaves once the system prompt and the rest of
  // THIS prompt are measured (watsonBudget.ts), and it goes first so a provider can cache it.
  // #3238: measure the system prompt as sent, with the evidence rule the AI-call gate adds.
  const systemChars = withEvidenceRule(getWatsonPrompt()).length;
  const budget = watsonTimelineBudget(systemChars, buildWatsonUserPrompt(rest).length, toolCap);
  const timeline = watsonTimelineBlock(state, head.scoped, budget, head.aliasIndex);
  const shrink = (): WatsonSmallerTimeline | undefined => {
    const overhead = systemChars + buildWatsonUserPrompt(rest).length;
    const half = halvedRowBudget(overhead, timeline.text.length);
    const cut = Math.max(WATSON_TIMELINE_MIN, half - (half % SHRINK_STEP_CHARS));
    const smaller = watsonTimelineBlock(state, head.scoped, cut, head.aliasIndex);
    if (smaller.used >= timeline.used) return undefined;
    return { caseTimeline: smaller.text, cover: coverageOf(head, smaller) };
  };
  return { base: { ...rest, caseTimeline: timeline.text }, cover: coverageOf(head, timeline), shrink };
}

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
/** A name's first label, unconditionally (a trusted inventory name); none for an IP or a bare name. */
const firstLabel = (n: string): string[] => (n.includes(".") && !IPV4.test(n) ? [n.split(".")[0]] : []);

/**
 * Every inventory hostname and FQDN the VELOCIRAPTOR block shows, and each one's first label: all of
 * them go to masking. promptEntities labels only machine-like roster names (the raw-row rule), so the
 * inventory's labels are added here, as they always were.
 */
export const veloHostNames = (input: Pick<WatsonPromptInput, "velo">): string[] =>
  shownVeloHosts(input.velo?.hosts ?? []).flatMap((h) => [
    h.hostname,
    h.fqdn,
    ...firstLabel(h.hostname),
    ...firstLabel(h.fqdn),
  ]);

/**
 * The raw-only names masking must know: this call's super-timeline rows plus every name an earlier
 * search showed (the chat's persisted roster), on EVERY call — the round's, a hop's and the preview's.
 * The paste excerpt's free-text host names join them (rowTextHosts.ts).
 */
const maskNames = (input: WatsonPromptInput) =>
  mergeMaskRoster(
    mergeMaskRoster(input.chat.maskRoster, input.rawRoster),
    excerptRoster(input.pasteExcerpt?.text),
  );

/**
 * The key lines of what the analyst pasted (#4284), from the unclipped texts: the message being
 * answered, the earlier turns and the whole paste behind an excerpt. The prompt clips all of them.
 */
export const watsonKeyLines = (
  input: Pick<WatsonPromptInput, "analystText" | "chat" | "pasteExcerpt">,
): string[] => [
  ...[input.analystText, ...input.chat.turns.map((t) => t.text)].flatMap(textKeyLines),
  ...(input.pasteExcerpt?.keyLines ?? []),
];

/** One Watson model call: the user prompt and its entities, through callAiJson (anonymizer, Presidio). */
export function callWatson(
  ctx: WatsonRoundContext,
  caseId: string,
  state: InvestigationState,
  provider: AIProvider,
  input: WatsonPromptInput,
): Promise<WatsonReply> {
  const prompt = buildWatsonUserPrompt(input);
  const roster = maskNames(input);
  return callAiJson(
    ctx,
    caseId,
    state,
    provider,
    WATSON_LABEL,
    getWatsonPrompt,
    prompt,
    (r) => watsonModelReplySchema.parse(r),
    {
      promptEntities: promptEntities(prompt, [...veloHostNames(input), ...roster.hosts], roster.users),
      cachePrefix: watsonCachePrefix(input), // #2658: the timeline block, cached between calls
      maskKeyLines: watsonKeyLines(input),
      beforeSend: () => assertCanContinue(ctx, caseId),
      ...(ctx.signal ? { signal: ctx.signal } : {}),
    },
  );
}
