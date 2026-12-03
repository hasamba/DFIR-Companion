// A negative data-access answer resting on a permission-unknown cloud collection is not settled (#3231).
//
// On GCP, an account without the Private Logs Viewer role gets Data Access logs left out of its results
// with no error. When the collector could not even test that permission, an empty Data Access result
// says nothing: "no data access observed" may only mean the logs were hidden. Cloud Coverage marks such
// a collection "permission unknown"; this pass gives a negative answer resting on it the same
// qualification #1588's coverage backstop adds (status partial, a "Not settled — " sentence).
//
// It runs outside negativeAnswerCoverage's cloud-only early return on purpose: a GCP case is exactly
// the cloud-only case. PURE — no I/O; the caller passes the case's coverage summary in.

import { assertsAbsence } from "./answerContradiction.js";
import type { CloudCoverageSummary } from "./cloudCoverage.js";
import type { InvestigationQuestion } from "./stateTypes.js";

const MARK = "Not settled — ";
const OWN_SENTENCE = "GCP Data Access permission unknown";

// About data being read, accessed, downloaded or taken — not about logons or lateral movement.
const DATA_ACCESS_RE =
  /data[ _-]?access|exfiltrat|download|\b(read|accessed|access to|viewed|copied)\b[^.]{0,60}\b(data|bucket|object|file|storage|secret|record|document|table|dataset)s?\b|\b(data|bucket|object|file|storage|secret|dataset)s?\b[^.]{0,60}\b(read|accessed|viewed|copied)\b/i;
const GCP_RE = /\bgcp\b|google cloud|cloud storage|\bgcs\b|bigquery|cloud audit/i;
const OTHER_PROVIDER_RE =
  /\bm365\b|microsoft 365|office 365|exchange|sharepoint|onedrive|\baws\b|cloudtrail|\bs3\b|azure|entra|google workspace|gmail/i;

function qualification(projects: readonly string[]): string {
  const where = projects.length ? ` (project ${projects.join(", ")})` : "";
  return (
    `${MARK}${OWN_SENTENCE}${where}: the collector could not test whether this account may read Data ` +
    "Access logs, and Google hides them from an account without the Private Logs Viewer role, so an empty " +
    "result does not show that no data was accessed; grant roles/logging.privateLogViewer and collect again."
  );
}

function restsOnUnknown(
  q: InvestigationQuestion,
  summary: CloudCoverageSummary,
  projects: readonly string[],
): boolean {
  const text = `${q.question} ${q.answer}`;
  if (!DATA_ACCESS_RE.test(text)) return false;
  if (GCP_RE.test(text) || projects.some((p) => p && text.includes(p))) return true;
  if (OTHER_PROVIDER_RE.test(text)) return false;
  // Names no provider: it rests on the GCP collection only when the case holds no other cloud source.
  return summary.items.every((i) => i.provider === "gcp");
}

// An answered negative, or one an earlier pass already made partial with its own "Not settled" reason.
function isCandidate(q: InvestigationQuestion): boolean {
  if (!assertsAbsence(q.answer) || q.answer.includes(OWN_SENTENCE)) return false;
  return q.status === "answered" || (q.status === "partial" && q.answer.includes(MARK));
}

export function applyCloudAccessQualification(
  questions: readonly InvestigationQuestion[],
  summary: CloudCoverageSummary,
): InvestigationQuestion[] {
  const flagged = summary.items.filter((i) => i.provider === "gcp" && i.accessUnknown?.length);
  if (!flagged.length) return [...questions];
  const projects = [...new Set(flagged.map((i) => i.scope.value).filter(Boolean))];
  return questions.map((q) =>
    isCandidate(q) && restsOnUnknown(q, summary, projects)
      ? { ...q, status: "partial", answer: `${q.answer.trimEnd()} ${qualification(projects)}` }
      : q,
  );
}
