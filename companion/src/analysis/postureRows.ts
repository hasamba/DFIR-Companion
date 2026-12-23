// Configuration posture rows (#4042). A Microsoft Secure Score export has one row per recommendation:
// title, status, current and maximum score. It states how the tenant is configured, not that anything
// happened, yet synthesis raised separate High findings from single rows. The CSV import marks the rows
// (from the file's own header, never from model text), synthesis is told what they are, and
// findingGrounding.ts floors a finding that cites nothing else.

import type { ForensicEvent, Severity } from "./stateTypes.js";

/** Stored in `artifactName`. Only the CSV import may write it; a model's copy is stripped. */
export const SECURE_SCORE_ARTIFACT = "SecureScore.Recommendation";

export const POSTURE_ONLY_SEVERITY_CAP: Severity = "Low";
export const POSTURE_ONLY_CONFIDENCE_CAP = 40;
export const POSTURE_ONLY_REASON =
  "capped: every cited row is a Secure Score recommendation — configuration state, not activity; no event shows the weakness being used";

const SECURE_SCORE_COLUMNS = ["title", "status", "currentscore", "maxscore"];
const PROMPT_ID_LIMIT = 100;

export function isSecureScoreCsv(headers: readonly string[]): boolean {
  const names = new Set(headers.map((h) => h.toLowerCase().replace(/[^a-z]/g, "")));
  return SECURE_SCORE_COLUMNS.every((c) => names.has(c));
}

/** A model response never writes the marker: it would let injected text lower a real finding. */
export function withoutPostureClaim<T extends { artifactName?: string }>(e: T): T {
  if (e.artifactName !== SECURE_SCORE_ARTIFACT) return e;
  const { artifactName: _claimed, ...rest } = e;
  return rest as T;
}

export function isPostureRow(e: ForensicEvent): boolean {
  return e.artifactName === SECURE_SCORE_ARTIFACT;
}

/** True when there is evidence and all of it is posture. */
export function postureOnly(supporting: readonly ForensicEvent[]): boolean {
  return supporting.length > 0 && supporting.every(isPostureRow);
}

/** The synthesis prompt note naming the posture rows in scope, or "" when there are none. */
export function buildPostureBlock(events: readonly ForensicEvent[]): string {
  const ids = events.filter(isPostureRow).map((e) => e.id);
  if (!ids.length) return "";
  const more = ids.length > PROMPT_ID_LIMIT ? ` and ${ids.length - PROMPT_ID_LIMIT} more` : "";
  return (
    `CONFIGURATION POSTURE ROWS: ${ids.slice(0, PROMPT_ID_LIMIT).join(", ")}${more} are Microsoft Secure Score ` +
    `recommendations. They are configuration state with no event time, not activity. Never raise a High or ` +
    `Critical finding from them alone. When an event shows one of these weaknesses being used, cite the row ` +
    `inside that attack finding; otherwise mention it as a Low finding or a recommendation.\n\n`
  );
}
