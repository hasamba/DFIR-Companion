import type { AnalystEditMark } from "../analysis/analystEditTypes.js";
import { blockMd, oneLineMd } from "./mdText.js";

/**
 * The report's AI-prose sections — the Attack Path and the Narrative Timeline — as Markdown lines
 * (#3215).
 *
 * The text is escaped as body prose (blockMd) whoever wrote it: the model writes it from attacker-
 * chosen evidence, and the analyst can now write it by hand, so neither may open a report section,
 * a code fence or live HTML. Paragraphs, lists and emphasis survive. A section the analyst edited
 * says so on one line under it, so a reader knows the text is a person's, not the model's.
 */
export function analystProseMd(
  text: string,
  mark: AnalystEditMark | undefined,
  placeholder: string,
): string[] {
  const body = text.trim();
  const lines = body ? [blockMd(body)] : [mark ? "_The analyst left this section empty._" : placeholder];
  return mark ? [...lines, "", analystAttributionMd(mark)] : lines;
}

/** "_Edited by the analyst (alice, 2026-12-01)._" — the name escaped as one line of text. */
export function analystAttributionMd(mark: AnalystEditMark): string {
  const who = oneLineMd(mark.editedBy || "analyst");
  const when = /^\d{4}-\d{2}-\d{2}/.exec(mark.editedAt)?.[0];
  return `_Edited by the analyst (${who}${when ? `, ${when}` : ""})._`;
}

/** The note a key-question answer the analyst wrote carries in the report table. */
export const ANALYST_ANSWER_NOTE = " (written by the analyst)";
