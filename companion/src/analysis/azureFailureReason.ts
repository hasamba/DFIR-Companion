// Why Azure refused or failed a call (#4154), in the words of its own Activity Log record.
//
// A failed row said "[Failed]" and nothing else, and one sub-status word ("Conflict") covers several
// different reasons. The text comes from the record's error body, or from the policies that denied the
// call; a record that states none gets none, never one built from the sub-status. The text can quote
// what the caller sent, so it is neutralised and bounded like every other quoted value. Pure.

import { boundedTextTo, foldVolatileIds } from "./aggKey.js";
import { show } from "./azureComputeState.js";
import { azureStatusMessages } from "./azureRunCommandScript.js";
import { keyDigest } from "./recordIdentity.js";
import { getCI, isObject, str } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

const TEXT_READ_MAX = 4000;
const REASON_MAX = 200;
/** With less room than this, a cut reason would say nothing. */
const REASON_MIN = 20;
const REASON_LABEL = " — reason: ";
/** What Azure says of a script it could not read. The row already shows the script itself. */
const REJECTED_SCRIPT = "Error converting value";

export interface AzureFailureReason {
  words: string;
  /** One value per kind of reason: names, ids, paths and numbers do not split it. */
  key: string;
}

function parsed(v: unknown): unknown {
  if (typeof v !== "string") return v;
  try {
    return JSON.parse(v);
  } catch {
    return null; // not JSON: it lists no policy
  }
}

/** A Policy deny record has no error body: it lists the policies that refused the call. */
function deniedBy(rec: Row): string {
  const props = parsed(getCI(rec, "properties"));
  const list = isObject(props) ? parsed(getCI(props, "policies")) : null;
  if (!Array.isArray(list)) return "";
  const names = list
    .filter(isObject)
    .map((p) => str(getCI(p, "policyDefinitionDisplayName")) || str(getCI(p, "policyDefinitionName")));
  const unique = [...new Set(names.filter(Boolean))];
  return unique.length ? `disallowed by policy ${unique.join(", ")}` : "";
}

function kindOf(text: string): string {
  const folded = foldVolatileIds(text.toLowerCase().replace(/\b[0-9a-f]{32}\b/g, "<id>"))
    .replace(/(?<!\w)'[^']*'|"[^"]*"/g, "<q>") // not the apostrophe of "can't"
    .replace(/\/subscriptions\/\S+/g, "<id>");
  return keyDigest(folded.slice(0, REASON_MAX));
}

/** The reason one failed record states, or null. `scriptShown`: the row already quotes the rejected script. */
export function azureFailureReason(rec: Row, scriptShown: boolean): AzureFailureReason | null {
  const texts = azureStatusMessages(rec).filter((t) => t.trim());
  // The first detail says why; the message around it often says only that something failed.
  const stated = scriptShown ? REJECTED_SCRIPT : (texts[1] ?? texts[0] ?? deniedBy(rec));
  const text = stated.slice(0, TEXT_READ_MAX).replace(/\s+/g, " ").trim();
  return text ? { words: show(text, REASON_MAX), key: kindOf(text) } : null;
}

/**
 * A failed row's text: its words, the reason, then the outcome. The reason is cut to the room that is
 * left, and long words are cut before the outcome, so "[Failed]" is always whole and last.
 */
export function failedRowText(
  words: string,
  status: string,
  reason: AzureFailureReason | null,
  max: number,
): string {
  const outcome = ` [${status}]`;
  const left = max - words.length - outcome.length - REASON_LABEL.length;
  const why = reason && left >= REASON_MIN ? `${REASON_LABEL}${show(reason.words, left)}` : "";
  return `${boundedTextTo(`${words}${why}`, Math.max(0, max - outcome.length))}${outcome}`;
}
