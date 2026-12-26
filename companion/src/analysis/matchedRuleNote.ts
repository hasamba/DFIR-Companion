// The names of the Sigma rules a joined row does not show (#4196). Pure.
//
// Correlation joins the rows several tools wrote for one process and shows the text of one of them. A
// Sigma rule's name is stored nowhere but in its own row's text, so the join dropped the name of every
// other rule: two rules and a Sysmon row left one name, and a CrowdStrike text of the same grade left
// none. The joined row now carries one note for each rule its text does not name.

import { splitDerivedNotes } from "./derivedNote.js";
import type { ForensicEvent } from "./stateTypes.js";

/** Registered in derivedNoteNames.ts; written by mergeDerivedNotes (buildTimeMerge.ts). */
export const MATCHED_RULE_MARKER = "[also matched rule:";

// A rule name is text from the imported file. The notes are not limited in number (a cut list would
// lose names again), and the AI prompt shows notes uncut, so each name is bounded.
const MAX_RULE_NAME = 200;

// How our own importers open a rule's row, at the start of the text only. "Sigma: " alone is not one
// of them: Velociraptor's rows name the tool or the artifact before it.
const PREFIX = /^(Velociraptor )?(\[[^\]]*\] )?/;
const CHAINSAW = /^Chainsaw(?:\/[^:]*)?: /;
const HAYABUSA = "Hayabusa: ";
const SIGMA = "Sigma: ";
const SECURITY_ONION = "Security Onion alert: ";
// What an importer writes for a detection that names no rule.
const NO_NAME = /^(?:detection|event|Event \S*)$/;

const before = (text: string, end: number): string => (end < 0 ? text : text.slice(0, end));

/**
 * "<name> - <Windows event text> (EID <n>) …". A Chainsaw name can hold " - " itself ("HackTool - X"),
 * so the cut is the last one before the event ID. Defender rows write a comma after the ID.
 */
function chainsawName(text: string): string {
  const eid = /\(EID \d+[),]/.exec(text)?.index ?? -1;
  return eid < 0 ? text : before(text, text.lastIndexOf(" - ", eid));
}

/** "<name> (EID <n> <channel>) …". The importer always writes the event ID after a rule title. */
function hayabusaName(text: string): string {
  const end = text.indexOf(" (EID ");
  return end < 0 ? "" : text.slice(0, end);
}

/** "[refused …] <name> [sigma] …": only a Sigma alert, not a Suricata or Zeek one. */
function securityOnionName(text: string): string {
  const end = text.indexOf(" [sigma]");
  return end < 0 ? "" : text.slice(0, end).replace(/^\[[^\]]*\] /, "");
}

function rawRuleName(base: string): string {
  if (base.startsWith(SECURITY_ONION)) return securityOnionName(base.slice(SECURITY_ONION.length));
  const prefix = PREFIX.exec(base)?.[0] ?? "";
  const text = base.slice(prefix.length);
  if (text.startsWith(HAYABUSA)) return hayabusaName(text.slice(HAYABUSA.length));
  if (prefix && text.startsWith(SIGMA)) return before(text, text.indexOf(" - ")).slice(SIGMA.length);
  const chainsaw = CHAINSAW.exec(text);
  return chainsaw ? chainsawName(text.slice(chainsaw[0].length)) : "";
}

/** The name as a note can hold it: no bracket that would close the note early, one line, bounded. */
const noteText = (name: string): string =>
  name.replace(/[[\]]/g, "").replace(/\s+/g, " ").trim().slice(0, MAX_RULE_NAME).trimEnd();

/** The Sigma rule a row's text names, or "" when the text is not a rule's row. */
export function shownRuleName(description: string): string {
  const name = noteText(rawRuleName(splitDerivedNotes(description).base));
  return NO_NAME.test(name) ? "" : name;
}

/** Two importers write one name with " - " and " — ": compare them as one, and without case. */
const nameKey = (name: string): string => name.toLowerCase().replace(/—/g, "-");

/** Is this one of the notes written here? */
export function isMatchedRuleNote(note: string): boolean {
  return note.startsWith(MATCHED_RULE_MARKER);
}

/** The text without the notes written here, for a reader that looks for a detection's own brackets. */
export function withoutMatchedRuleNotes(text: string): string {
  return text.includes(MATCHED_RULE_MARKER) ? text.replace(/ ?\[also matched rule: [^\]]*\]/g, "") : text;
}

const carriedName = (note: string): string => note.slice(MATCHED_RULE_MARKER.length, -1).trim();

/**
 * One note for each rule that matched and that `primary`, the row whose text is shown, does not name:
 * the rules of `carried` notes first, then those of the other members, each once.
 */
export function hiddenRuleNotes(
  primary: ForensicEvent,
  members: readonly ForensicEvent[],
  carried: readonly string[],
): string[] {
  const hidden = [
    ...carried.map(carriedName),
    ...members.filter((e) => e !== primary).map((e) => shownRuleName(e.description)),
  ].filter(Boolean);
  if (!hidden.length) return [];
  const shown = nameKey(shownRuleName(primary.description));
  // SOCRATES opens a Windows row with the bare "Sigma: <name> - ".
  const head = nameKey(primary.description.slice(0, SIGMA.length + MAX_RULE_NAME + 3));
  const byKey = new Map<string, string>();
  for (const name of hidden) {
    const key = nameKey(name);
    if (key === shown || head.startsWith(`sigma: ${key} - `) || byKey.has(key)) continue;
    byKey.set(key, name);
  }
  // " — " for " - " in a name: the dashboard cuts a row's title at the first " - " (velociraptorTitle.ts).
  return [...byKey.values()].map((name) => `${MATCHED_RULE_MARKER} ${name.replace(/ - /g, " — ")}]`);
}
