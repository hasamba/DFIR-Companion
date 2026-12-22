import type { Finding } from "../analysis/stateTypes.js";
import { isDeterministicFindingId } from "../analysis/responseSchema.js";
import { isRuleFindingReason } from "../analysis/ruleFindingReasons.js";
import { isWatsonItem } from "../analysis/timeline/watsonItems.js";
import { WATSON_AUTO_NAME } from "./watsonFindingMd.js";
import { cellMd } from "./mdText.js";

// Who wrote a finding's text, for a report that leaves the building (#3227). Derived on read — no
// stored field, so it applies to old cases too. A wrong label is worse than none, so a finding whose
// author the case cannot prove gets NO label:
//   - Watson is identified by `author`, never by the `f-watson-` prefix. Auto mode is not a person,
//     so a finding it applied is never called analyst-approved.
//   - A reserved backfill id alone does not prove a rule wrote the text: the model is shown every
//     finding by id and told to update it by id. Only the rule's own confidence reason, which the
//     model never sees, proves it (ruleFindingReasons.ts). A reserved id without it gets no label.
//   - An adopted second-opinion finding (`so:…`) is model B's finding or B's own backfill, and the
//     saved second opinion keeps no confidence reason to tell them apart: no label.
//   - A backfill that copied an AI-written event's text carries no rule mark (highSeverityFindings).
//   - Every other id is model output: synthesis, screenshot extraction, a forged id renamed into
//     `f-model-`, and the MCP agent (an AI agent driving the tools).
//     No importer creates findings, so nothing today is labelled "Imported".

export type FindingOrigin = "rule" | "ai" | "watson" | "watson-auto";

export const FINDING_ORIGIN_LABELS: Readonly<Record<FindingOrigin, string>> = {
  rule: "Rule-based",
  ai: "AI synthesis",
  watson: "Watson (analyst-approved)",
  "watson-auto": "Watson (Auto mode)",
};

/** The user-approved disclaimer sentence (#3227), shown only when AI analysis ran on the case. */
export const AI_ASSISTANCE_SENTENCE = "Findings marked AI synthesis were produced with AI assistance.";

const WATSON_ID_PREFIX = "f-watson-";
const SECOND_OPINION_ID_PREFIX = "so:";

/** Who wrote the finding, or null when the case cannot prove it. Pure. */
export function findingOrigin(f: Finding): FindingOrigin | null {
  if (isWatsonItem(f)) return f.approvedBy === WATSON_AUTO_NAME ? "watson-auto" : "watson";
  if (f.id.startsWith(WATSON_ID_PREFIX)) return null;
  if (isDeterministicFindingId(f.id)) return isRuleFindingReason(f.confidenceReason) ? "rule" : null;
  if (f.id.startsWith(SECOND_OPINION_ID_PREFIX)) return null;
  return "ai";
}

/** The label, or "" when there is none. */
export function findingOriginLabel(f: Finding): string {
  const origin = findingOrigin(f);
  return origin ? FINDING_ORIGIN_LABELS[origin] : "";
}

/** The Markdown bullet a finding carries in the report, or null. */
export function findingOriginLine(f: Finding): string | null {
  const label = findingOriginLabel(f);
  return label ? `- Origin: ${label}` : null;
}

/**
 * True when any finding the report shows was made by AI (synthesis or Watson) — those exist only if
 * AI analysis ran on the case. Rule-only and unlabelled findings never trigger the sentence.
 */
export function aiAnalysisRan(findings: readonly Finding[]): boolean {
  return findings.some((f) => {
    const origin = findingOrigin(f);
    return origin !== null && origin !== "rule";
  });
}

/** The origin bullet as a list for spreading into the finding block ([] when there is none). */
export function findingOriginLines(f: Finding): string[] {
  const line = findingOriginLine(f);
  // The Entra ID Protection risk of the accounts the finding names (#4012), under the same bullets.
  const risk = (f.identityRisk ?? []).map((l) => `- ${cellMd(l)}`);
  return [...(line ? [line] : []), ...risk];
}

/** The same lines appended to a key-question answer cell (the caller escapes the cell). */
export const answerRiskNote = (q: { identityRisk?: string[] }): string =>
  (q.identityRisk ?? []).map((l) => ` — ${l}`).join("");
