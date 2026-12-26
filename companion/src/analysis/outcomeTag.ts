// The outcome of a record as its own structured tag on a shortened prompt row (#4150).
//
// promptDescription() keeps the start and the end of a long description. An importer writes the
// result ("[FAILED 50126: …]", "res=failed") somewhere in between, so the cut could take the one word
// that said the action did not succeed, and the model reported a failed sign-in as a successful one.
//
// So a row whose text is shortened shows its STORED outcome in `<outcome:…>`. A row that fits keeps
// its line unchanged. The tag states only what a record established: a stored word outside the list
// below gives no tag, and so does a stored "success" that only means "no failure word was read".
//
// PURE — no I/O. Not a prompt constant: the eval change gate hashes only prompts/*.ts.

import type { ForensicEvent } from "./stateTypes.js";
import { splitDerivedNotes } from "./derivedNote.js";
import { promptDescription, PROMPT_DESCRIPTION_MAX } from "./ai/promptDescription.js";

const FAILED = "failed";
const SUCCEEDED = "succeeded";

/** Stored outcome word -> the word shown. A Map: the stored word is free text ("constructor"). */
const SHOWN = new Map<string, string>([
  ["failed", FAILED],
  ["failure", FAILED],
  ["error", FAILED],
  ["other-failure", FAILED],
  ["credential-failure", "failed, credentials rejected"],
  ["denied", "denied"],
  ["refused", "refused"],
  ["blocked", "blocked"],
  ["timeout", "timeout"],
  ["partial", "partial"],
  ["unknown", "unknown"],
  ["success", SUCCEEDED],
  ["succeeded", SUCCEEDED],
]);

/**
 * Rows the product derives from many records. Their stored outcome is a constant, or says how much of
 * a chain was seen ("partial"), so it is not the outcome of any one action.
 */
const SUMMARY_TYPES: ReadonlySet<string> = new Set([
  "compute-lifecycle",
  "credential-lineage",
  "drive-exposure",
  "mailbox-chain",
  "oauth-lifecycle",
  "privilege-path",
  "service-account-join",
  "storage-key-use",
]);

/**
 * These importers store "success" for every record that names no failure: an Azure "Started", the first
 * record of a long Google Cloud operation, an audit row with no result.
 */
const ASSUMED_SUCCESS_IMPORTERS: ReadonlySet<string> = new Set([
  "azure-activity",
  "gcp-audit",
  "google-workspace",
]);
const successIsOnlyAssumed = (producer: { importer: string; mappingVersion: string } | undefined): boolean =>
  producer?.mappingVersion === "m365-ual-v1" || ASSUMED_SUCCESS_IMPORTERS.has(producer?.importer ?? "");

function storedOutcome(e: ForensicEvent): string {
  const c = e.canonical;
  // A Defender record's outcome is the outcome of Defender's own action: "success" on a blocked threat.
  // Its text opens with "[control: …]", which the cut never reaches.
  if (!c || c.defender || SUMMARY_TYPES.has(c.event.type)) return "";
  const shown = SHOWN.get((c.event.outcome ?? "").trim().toLowerCase()) ?? "";
  return shown === SUCCEEDED && successIsOnlyAssumed(c.producer) ? "" : shown;
}

const OKTA_FAILED_END = / \[FAILED(?:: .{1,80})?\]$/u;
const UPLOAD_PROBE_END = / rejected, \d+ rejected script\/executable uploads from \S+ within a minute$/u;
const UPLOAD_PROBE_TECHNIQUE = "T1505.003";

/**
 * Two kinds of row have the result only in the text: an upload probe, and an Okta row that stores none (a
 * skipped step, or a row imported before #4178). It is read at the END of the base text, where the
 * importer puts it, and only on that importer's rows: a name in the middle is attacker-chosen.
 */
function writtenOutcome(e: ForensicEvent): string {
  const base = splitDerivedNotes(e.description).base.trimEnd();
  if (e.sources?.includes("Okta") && base.startsWith("Okta ") && OKTA_FAILED_END.test(base)) return FAILED;
  if (e.mitreTechniques.includes(UPLOAD_PROBE_TECHNIQUE) && UPLOAD_PROBE_END.test(base)) return "refused";
  return "";
}

/**
 * `<outcome:WORD>` for a row whose description a render of `max` characters shortens; "" when the text
 * fits, or when no record established an outcome.
 */
export function renderOutcomeTag(e: ForensicEvent, max: number = PROMPT_DESCRIPTION_MAX): string {
  if ((e.description ?? "").length <= max) return "";
  const word = e.canonical?.event.outcome ? storedOutcome(e) : writtenOutcome(e);
  return word ? `<outcome:${word}>` : "";
}

/**
 * The shortened description with its outcome tag, for a reader that does not append
 * renderStructuredTags (which carries the same tag). `text` is the description as that reader
 * normalises it.
 */
export function promptRowText(
  e: ForensicEvent,
  max: number = PROMPT_DESCRIPTION_MAX,
  text: string | undefined = e.description,
): string {
  const tag = renderOutcomeTag(e, max);
  return `${promptDescription(text, max)}${tag ? ` ${tag}` : ""}`;
}
