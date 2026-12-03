import type { CollectDirective, QuestionStatus } from "./stateTypes.js";

/**
 * An analyst edit to AI-written case text (#3215): the Attack Path, the Narrative Timeline, or one
 * key-question answer.
 *
 * The analyst's text lives in the ordinary field (`attackerPath`, `narrativeTimeline`, the question's
 * `answer`), so every reader — the reports, the AI context, the integrations — reads the analyst's
 * text with no change. This mark only says who wrote it and when, and holds what a later AI run
 * would have written instead. Synthesis never overwrites a marked section: it stores its own text in
 * `aiVersion`, and only the analyst's "Use AI version" puts that text in place and clears the mark.
 */
export interface AnalystEditMark {
  editedAt: string; // ISO time of the analyst's save
  editedBy: string; // the signed-in analyst's display name, or "analyst"
  aiVersion?: string; // a later AI run's different text, kept aside, never applied on its own
}

/** The text sections of the case the analyst can edit. */
export type AnalystTextField = "attackerPath" | "narrativeTimeline";

export type AnalystEditMarks = Partial<Record<AnalystTextField, AnalystEditMark>>;

/** What a later AI run would have answered for an analyst-edited key question. */
export interface AiAnswerVersion {
  status: QuestionStatus;
  answer: string;
  pointer: string;
  collect?: CollectDirective;
  relatedFindingIds?: string[];
}

/** The mark on a key question whose answer the analyst wrote. */
export interface AnalystAnswerEdit {
  editedAt: string;
  editedBy: string;
  aiVersion?: AiAnswerVersion;
}
