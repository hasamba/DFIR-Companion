import { z } from "zod";
import { getServerLogger } from "../../../logging/serverLogger.js";
import { questionStatusSchema } from "../../responseSchema.js";
import type { QuestionStatus } from "../../stateTypes.js";
import { MAX_VQL_BYTES } from "../../vqlInput.js";
import { WATSON_TURN_TEXT_MAX } from "./chatStore.js";
import { WATSON_HISTORY_ID } from "./historyStore.js";
import { lookupFieldSchema, type WatsonLookupAsk } from "./lookupSchema.js";
import { ANSWER_MAX, POINTER_MAX, QUESTION_MAX } from "./roundProposals.js";
import type { WatsonAnswer, WatsonRequest } from "./types.js";
import {
  lenientArray,
  sanitizeWrites,
  writesSchema,
  type WatsonCitationSets,
  type WatsonWrites,
} from "./writesSchema.js";

export type {
  WatsonCitationSets,
  WatsonFindingDraft,
  WatsonStepDraft,
  WatsonWrites,
} from "./writesSchema.js";

// Boundary for the model's JSON reply. The reply is untrusted: every field is lenient (.catch),
// and sanitizeWatsonReply clamps lengths and drops references to ids that do not exist.

const MAX_NEW_QUESTIONS = 3;
export const MAX_SEARCH_TERMS = 8;
export const MAX_TERM_CHARS = 200;
const MAX_MEMORY_CHARS = 4000;
// A copy-ready query card over this cap is dropped, never cut into a broken query (#3207).
const MAX_QUERY_CHARS = 20000;
const MAX_ANSWER_EVENTS = 20;
// Kept whole well past MAX_VQL_BYTES so checkLaunch sees the real size and refuses it: never cut a query
// into a proposal. Beyond this bound the cut text is still over the size cap, so it is refused too.
const MAX_VELO_VQL_CHARS = MAX_VQL_BYTES * 4;
const MAX_VELO_TITLE = 200;
const MAX_VELO_WHY = 1000;
const MAX_VELO_HOST = 255;
// #2667 adds the main-source languages of Carbon Black, Wazuh, SentinelOne, Cortex XDR and QRadar;
// "sql" stays for replies written before them.
const LANGUAGES = [
  "vql",
  "kql",
  "spl",
  "cql",
  "esql",
  "cbc",
  "wazuh-dql",
  "s1-pq",
  "xql",
  "aql",
  "sql",
  "other",
];

const str = z.string().catch("");

const requestSchema = z
  .union([
    z.object({ kind: z.literal("query"), language: str, query: str, why: str }),
    z.object({ kind: z.literal("import"), what: str, why: str }),
    z.object({
      kind: z.literal("velociraptor"),
      mode: z.enum(["hunt", "collection"]).catch("collection"),
      hostname: z.string().optional().catch(undefined),
      title: str,
      vql: str,
      why: str,
    }),
    z.object({
      kind: z.literal("crowdstrike_search"),
      title: str,
      query: str,
      start: z.string().optional().catch(undefined),
      end: z.string().optional().catch(undefined),
      why: str,
    }),
  ])
  .nullable()
  .catch(null);

const answerSchema = z
  .object({
    question: str,
    status: questionStatusSchema,
    answer: str,
    pointer: str,
    relatedEventIds: lenientArray(z.string()),
    matchesQuestionId: z.string().optional().catch(undefined),
  })
  .nullable()
  .catch(null);

export const watsonReplySchema = z.object({
  message: str,
  workingOn: str,
  learned: str,
  questionUpdates: lenientArray(
    z.object({ questionId: str, status: questionStatusSchema, answer: str, pointer: str }),
  ),
  newQuestions: lenientArray(z.object({ question: str, why: str })),
  request: requestSchema,
  search: z
    .object({ pasteId: str, terms: lenientArray(z.string()) })
    .nullable()
    .catch(null),
  lookup: lookupFieldSchema,
  memory: str,
  /** Watson can take its next step itself (no request): Auto may start its next round. */
  continue: z.boolean().optional().catch(undefined),
  /** Why Watson stops in Auto mode: what it needs, and from whom (shown on the turn). */
  waitingFor: str.optional().catch(undefined),
  /** The Key Question and next-step ids this round works on (Auto sets an item aside on no progress). */
  focusIds: lenientArray(z.string()).optional().catch(undefined),
  answer: answerSchema,
  writes: writesSchema,
});

const filled = (s: string | undefined): boolean => !!s?.trim();

type ParsedReply = z.infer<typeof watsonReplySchema>;

/** #3788: the reply shows or proposes something; memory alone shows nothing. */
function hasUsableContent(r: ParsedReply): boolean {
  const w = r.writes;
  return (
    [r.message, r.workingOn, r.learned, r.waitingFor].some(filled) ||
    [r.request, r.search, r.lookup, r.answer].some((v) => v != null) ||
    [r.questionUpdates, r.newQuestions, w.findings, w.nextSteps, w.report].some((l) => l.length > 0) ||
    [w.stepUpdates, w.findingReviews].some((l) => (l?.length ?? 0) > 0)
  );
}

/**
 * The parse for a whole model reply (#3788). A reply with no usable content fails here, so the round
 * shows the unreadable-reply error turn rather than a blank Watson bubble. Fragments keep the lenient
 * watsonReplySchema, where {} parses to defaults.
 */
export const watsonModelReplySchema = watsonReplySchema.superRefine((r, ctx) => {
  if (!hasUsableContent(r)) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ["message"],
      message: "the reply has no usable content",
    });
  }
});

export interface WatsonReply {
  message: string;
  workingOn: string;
  learned: string;
  questionUpdates: { questionId: string; status: QuestionStatus; answer: string; pointer: string }[];
  newQuestions: { question: string; why: string }[];
  request: WatsonRequest | null;
  search: { pasteId: string; terms: string[] } | null;
  /** A forensic-timeline lookup (Task 11), checked, or why it was dropped. One hop: search wins. */
  lookup?: WatsonLookupAsk | null;
  memory: string;
  /** Watson can take its next step itself: Auto may start its next round (never with a request). */
  continue?: boolean;
  /** Only with continue false: what Watson needs, and from whom. */
  waitingFor?: string;
  /** The Key Question and next-step ids this round works on. */
  focusIds?: string[];
  /** Set only when the analyst asked a question about the case. */
  answer: WatsonAnswer | null;
  /** Findings, next steps and report text Watson proposes; each becomes a pending proposal. */
  writes: WatsonWrites;
}

const MAX_CS_TIME = 40;

/** A copy-ready query card, or null when the query is over the cap (#3207: dropped, never cut). */
function queryCard(language: string, query: string, why: string): WatsonRequest | null {
  return query.length > MAX_QUERY_CHARS ? null : { kind: "query", language, query, why };
}

// #3266: a withheld card is never silent — the reply says so and the server logs it once.
const WITHHELD_QUERY_NOTE = "a query longer than 20,000 characters was withheld — ask for a narrower one";

/** The reply text cut to the turn cap, with room kept at its end for the withheld-card note. */
function messageWithNote(message: string, withheld: boolean): string {
  if (!withheld) return message.slice(0, WATSON_TURN_TEXT_MAX);
  const room = WATSON_TURN_TEXT_MAX - WITHHELD_QUERY_NOTE.length - 2;
  const base = message.slice(0, room).trimEnd();
  return base ? `${base}\n\n${WITHHELD_QUERY_NOTE}` : WITHHELD_QUERY_NOTE;
}

/** The length of the query a card was built from (never its text: it is model output). */
function requestQueryLength(req: WatsonRequest): number {
  if (req.kind === "velociraptor") return req.vql.length;
  return req.kind === "import" ? 0 : req.query.length;
}

/** #2666: a CrowdStrike search; with no SIEM client set up, the same CQL is a copy-ready query. */
function sanitizeCsRequest(
  req: Extract<WatsonRequest, { kind: "crowdstrike_search" }>,
  csOn: boolean,
): WatsonRequest | null {
  const why = req.why.slice(0, MAX_VELO_WHY);
  if (!csOn) return queryCard("cql", req.query, why);
  const start = req.start?.trim().slice(0, MAX_CS_TIME);
  const end = req.end?.trim().slice(0, MAX_CS_TIME);
  return {
    kind: "crowdstrike_search",
    title: req.title.slice(0, MAX_VELO_TITLE),
    // One past the cap: the launch check sees an over-long query and refuses it; it is never cut into a card.
    query: req.query.slice(0, MAX_QUERY_CHARS + 1),
    ...(start ? { start } : {}),
    ...(end ? { end } : {}),
    why,
  };
}

function sanitizeRequest(
  req: WatsonRequest | null,
  veloConnected: boolean,
  csOn = false,
): WatsonRequest | null {
  if (!req) return null;
  if (req.kind === "import") return req;
  if (req.kind === "crowdstrike_search") return sanitizeCsRequest(req, csOn);
  if (req.kind === "velociraptor") {
    const why = req.why.slice(0, MAX_VELO_WHY);
    // No Velociraptor on the case: the same VQL is a copy-ready query for the analyst to run.
    if (!veloConnected) return queryCard("vql", req.vql, why);
    const host = req.hostname?.trim().slice(0, MAX_VELO_HOST);
    return {
      kind: "velociraptor",
      mode: req.mode,
      ...(host ? { hostname: host } : {}),
      title: req.title.slice(0, MAX_VELO_TITLE),
      vql: req.vql.slice(0, MAX_VELO_VQL_CHARS),
      why,
    };
  }
  const lang = req.language.trim().toLowerCase();
  return queryCard(LANGUAGES.includes(lang) ? lang : "other", req.query, req.why);
}

/**
 * The free-form answer: cited ids kept only when they are in the case's forensic timeline, texts
 * capped, and `unanswerable` turned into `unknown` (only an approved Watson proposal may set it).
 * An answer with no question is no answer. A link to a key question not on the board is dropped.
 */
export function sanitizeAnswer(
  answer: WatsonAnswer | null,
  knownEventIds: ReadonlySet<string>,
  knownQuestionIds: ReadonlySet<string> = new Set(),
): WatsonAnswer | null {
  if (!answer || answer.question.trim() === "") return null;
  const link = answer.matchesQuestionId;
  return {
    ...(link && knownQuestionIds.has(link) ? { matchesQuestionId: link } : {}),
    question: answer.question.slice(0, QUESTION_MAX),
    status: answer.status === "unanswerable" ? "unknown" : answer.status,
    answer: answer.answer.slice(0, ANSWER_MAX),
    pointer: answer.pointer.slice(0, POINTER_MAX),
    relatedEventIds: [...new Set(answer.relatedEventIds.filter((id) => knownEventIds.has(id)))].slice(
      0,
      MAX_ANSWER_EVENTS,
    ),
  };
}

export function sanitizeWatsonReply(
  reply: WatsonReply,
  knownQuestionIds: ReadonlySet<string>,
  knownPasteIds: ReadonlySet<string>,
  knownEventIds: ReadonlySet<string>,
  citations?: WatsonCitationSets,
  veloConnected = false,
  /** #2666: the CrowdStrike Next-Gen SIEM search client is set up. */
  csOn = false,
): WatsonReply {
  const search =
    reply.search && (reply.search.pasteId === WATSON_HISTORY_ID || knownPasteIds.has(reply.search.pasteId))
      ? {
          pasteId: reply.search.pasteId,
          terms: reply.search.terms
            .filter((t) => t.trim() !== "")
            .slice(0, MAX_SEARCH_TERMS)
            .map((t) => t.slice(0, MAX_TERM_CHARS)),
        }
      : null;
  // One hop per round: a valid search and a lookup together keep the search (Task 11).
  const lookup: WatsonLookupAsk | null =
    search && reply.lookup
      ? { ok: false, why: "Watson can do only one search or lookup in each round" }
      : (reply.lookup ?? null);
  const request = sanitizeRequest(reply.request, veloConnected, csOn);
  // Only the query-card cap turns a non-null request into null.
  const withheld = reply.request !== null && request === null;
  if (withheld && reply.request) {
    getServerLogger().warn(
      `[watson] a ${reply.request.kind} query card of ${requestQueryLength(reply.request)} characters was withheld (over ${MAX_QUERY_CHARS})`,
    );
  }
  return {
    ...reply,
    lookup,
    message: messageWithNote(reply.message, withheld),
    memory: reply.memory.slice(0, MAX_MEMORY_CHARS),
    questionUpdates: reply.questionUpdates.filter((u) => knownQuestionIds.has(u.questionId)),
    newQuestions: reply.newQuestions.filter((q) => q.question.trim() !== "").slice(0, MAX_NEW_QUESTIONS),
    request,
    search,
    answer: sanitizeAnswer(reply.answer, knownEventIds, knownQuestionIds),
    writes: sanitizeWrites(reply.writes, knownEventIds, citations),
  };
}
