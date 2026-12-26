// The decoded request of a web attack row as its own structured tag (#4153).
//
// A web importer names the attack shape and prints about 60 characters around the match; a gateway row
// prints only the encoded request. The part that says what the request did, such as the statement after
// a UNION, sits past that. The request is stored as the client sent it (`canonical.web.target`), so it
// is decoded here, when it is shown: URL encoding only, never base64 or an encoded PowerShell block.
//
// Only a Medium-or-higher row with T1190 gets the tag. T1190 is what every web importer puts on an
// attack label; a row that is Medium only because of a key in its URL has none.
//
// PURE — no I/O. Not a prompt constant: the eval change gate hashes only prompts/*.ts.

import { SEVERITY_RANK, type ForensicEvent } from "./stateTypes.js";
import { cleanTagText, maskThenClip, renderCommandLineTag } from "./commandLineTag.js";
import { plainPromptDescription } from "./ai/promptDescription.js";
import { decodeRequestTarget, escapeControlChars } from "./webRequestDecode.js";

/** Cap for the request; past it the start and the last REQUEST_TAG_TAIL characters are kept. */
export const REQUEST_TAG_MAX = 600;
const REQUEST_TAG_TAIL = 300;
const WEB_ATTACK_TECHNIQUE = "T1190";

/** A plus sign and a space are the same in a query, so they compare as equal. */
const sameSpacing = (text: string): string => cleanTagText(text.replace(/\+/gu, " "));

/** `<request:…>` for a web attack row; "" for any other row, or when `shown` already holds the request. */
export function renderRequestTag(
  e: ForensicEvent,
  shown: string = plainPromptDescription(e.description),
): string {
  const target = e.canonical?.web?.target;
  if (!target || SEVERITY_RANK[e.severity] > SEVERITY_RANK.Medium) return "";
  if (!e.mitreTechniques.includes(WEB_ATTACK_TECHNIQUE)) return "";
  const request = cleanTagText(escapeControlChars(decodeRequestTarget(target).decoded));
  if (!request || sameSpacing(shown).includes(sameSpacing(request))) return "";
  return `<request:${maskThenClip(request, REQUEST_TAG_MAX, REQUEST_TAG_TAIL)}>`;
}

/**
 * What was run or requested, each tag with a leading space; "" when the row has neither. For a reader
 * that does not append renderStructuredTags (which carries the same tags). `shown` is the description
 * text that reader prints.
 */
export function renderActionTags(
  e: ForensicEvent,
  shown: string = plainPromptDescription(e.description),
): string {
  return [renderCommandLineTag(e, shown), renderRequestTag(e, shown)]
    .filter(Boolean)
    .map((tag) => ` ${tag}`)
    .join("");
}
