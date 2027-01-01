import type { ForensicEvent } from "../stateTypes.js";
import { renderStructuredTags } from "../synthEvidence.js";
import { renderFoldSuffix, renderRowSuffix, type DetectionGroup } from "../synthGroup.js";
import { promptRowText } from "../outcomeTag.js";
import { promptDescription, PROMPT_DESCRIPTION_MAX } from "./promptDescription.js";

const oneLine = (e: ForensicEvent): string => (e.description ?? "").replace(/\s+/g, " ").trim();

/**
 * One forensic event as a prompt line: `[id] timestamp [severity] <asset> description`.
 *
 * The gap-hypothesis prompt's shape. The description goes through the head-and-tail renderer
 * (#959) so a derived note past a long base survives (#991), and a shortened one shows its outcome (#4150).
 */
export function renderEventLine(e: ForensicEvent): string {
  const asset = e.asset ? ` <${e.asset}>` : "";
  return `[${e.id}] ${e.timestamp || "(undated)"} [${e.severity}]${asset} ${promptRowText(e, PROMPT_DESCRIPTION_MAX, oneLine(e))}`;
}

/**
 * One forensic event as the second-opinion referee reads it (#1960):
 * `[id] timestamp [severity] description <host:…> <proc:…> <net:…> <cmd:…> <build-time:…> …`.
 *
 * The same structured tags synthesis and the deep pass append (renderStructuredTags, the
 * deepPassRun shape), so the referee judges a disagreement with the facts both models saw. With an
 * asset, this line spells it `<host:…>` after the description, where renderEventLine puts `<asset>`
 * before it. The two lines are identical when renderStructuredTags(e) is empty: no asset,
 * and no tag-producing fact, including facts read from the description or message text (a URL, an
 * ip:port, a renamed-binary note). A row folded at import also says its count and last time (#4149).
 */
export function renderTaggedEventLine(e: ForensicEvent): string {
  return `[${e.id}] ${e.timestamp || "(undated)"} [${e.severity}] ${promptDescription(oneLine(e))}${renderStructuredTags(e)}${renderFoldSuffix(e)}`;
}

/**
 * A deep-pass batch row without the suffix that says what it stands for. Apart from renderDeepPassLine
 * so the preview can keep one row's length and add the suffix per floor (a group's differs, #4422).
 */
export function renderDeepPassBody(e: ForensicEvent): string {
  // No alias index here: the deep pass renders raw evidence excerpts, not the synthesis prompt.
  return `[${e.id}] ${e.timestamp || "(undated)"} [${e.severity}] ${promptDescription(e.description)}${renderStructuredTags(e)}`;
}

/**
 * One deep-pass batch row as sent; the preview measures the same text (#4422). A grouped row names its
 * hosts and its members' own commands, as in synthesis (#4423).
 */
export function renderDeepPassLine(e: ForensicEvent, group?: DetectionGroup): string {
  return `${renderDeepPassBody(e)}${renderRowSuffix(e, group)}`;
}
