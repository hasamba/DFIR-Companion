// The names of the detection rules a joined row does not show (#4196). Pure.
//
// Correlation joins the rows written for one process or one file, of several tools or of one, and shows
// the text of one of them. A rule's name is stored nowhere but in its own row's text, so the join dropped
// the name of every other rule: two rules and a Sysmon row left one name, and a CrowdStrike text of the
// same grade left none. The joined row now carries one note for each rule its text does not name.
//
// Read: Sigma rules (Chainsaw, Hayabusa, Velociraptor, Security Onion, SO-CRATES, and since #4264 the
// product's own bundled ones, by the row's match record), and since #4249 the
// YARA rules, the THOR reasons, and the DetectRaptor and other Velociraptor detection packs.

import { splitDerivedNotes } from "./derivedNote.js";
import { sigmaHeadOf } from "./sigmaMatchRecord.js";
import type { ForensicEvent } from "./stateTypes.js";

/** Registered in derivedNoteNames.ts; written by mergeDerivedNotes (buildTimeMerge.ts). */
export const MATCHED_RULE_MARKER = "[also matched rule:";

// A rule name is text from the imported file. The notes are not limited in number (a cut list would
// lose names again), and the AI prompt shows notes uncut, so each name is bounded.
const MAX_RULE_NAME = 200;

// How our own importers open a rule's row, at the start of the text only. "Sigma: " alone needs more
// proof (soCratesName): Velociraptor's rows name the tool or the artifact before it.
const PREFIX = /^(Velociraptor )?(\[[^\]]*\] )?/;
const CHAINSAW = /^Chainsaw(?:\/[^:]*)?: /;
const HAYABUSA = "Hayabusa: ";
const SIGMA = "Sigma: ";
const SECURITY_ONION = "Security Onion alert: ";
// What an importer writes for a detection that names no rule.
const NO_NAME = /^(?:detection|event|Event \S*|Sigma rule)$/;
// "YARA: <rule> on|matched <file>". A YARA rule name is one word; "YARA rule" and "match" stand for none.
const YARA = /^YARA: (?!YARA rule\b|match(?: |$))(\S+)/;
const DETECTION = "detection: ";
const DETECT_RAPTOR = /^DetectRaptor \S+ detection: /;
const THOR = /^THOR [^[]*\[[^\]]*\]: /;
const THOR_WHY = " | "; // opens the reasons in the text of an imported THOR file
// One reason, at its start: a rule's own description can speak of another rule.
const THOR_RULE = /(?:^|; )(?:YARA|Sigma) rule (.+?)(?= \/ |;| \(| \[score |$)/g;
const THOR_DETAIL_REASON = /^reason \d+: /; // a line of the details thorRowMap.ts writes
const SO_CRATES = "SO-CRATES";
const DASHLESS_NAME = /^(?:Velociraptor|DetectRaptor) /;
const LOG_SOURCE_END = / \[[^\]]*\](?= - |$)/;

type MatchRecord = readonly { title: string; graded: boolean }[];

/** What the names are read from. */
export interface RuleRow {
  description: string;
  message?: string;
  sources?: readonly string[];
  /** The bundled Sigma rules that matched (sigmaMatchRecord.ts); the first graded one opens the text. */
  canonical?: { producer?: { sigmaMatches?: MatchRecord } };
}

const before = (text: string, end: number): string => (end < 0 ? text : text.slice(0, end));

/** Where the event ID of a Windows event text stands, or -1. Defender rows write a comma after the ID. */
const eventIdAt = (text: string): number => /\(EID \d+[),]/.exec(text)?.index ?? -1;

/**
 * Where the title of a row the bundled rules graded ends, or -1. Its rule name can hold " - ", so the
 * end is taken from the head the match record gives, and only when the text opens with that head.
 */
function bundledTitleEnd(text: string, record: MatchRecord | undefined): number {
  const head = record && sigmaHeadOf(record);
  return head && text.startsWith(head) ? head.length - " - ".length : -1;
}

/**
 * Where a row's title ends: at the end of a bundled rule's head, else at the first " - ", or -1. A Chainsaw rule name can hold " - " itself
 * ("HackTool - X - Sysmon Process created (EID 1) - …"), so when a Windows event ID follows the first
 * one, the title ends at the last one before that ID. An "=" before the ID means the ID is in a field's
 * value, such as a command line. Velociraptor's and DetectRaptor's own rows never hold " - " in a rule
 * name (velociraptorTitle.ts titleSafe), but the event's message before the ID can: they end at the first.
 * public/js/dashboard-text.js splitEventTitle holds the same rule (#4249).
 */
export function titleEnd(text: string, record?: MatchRecord): number {
  const bundled = bundledTitleEnd(text, record);
  if (bundled >= 0) return bundled;
  const first = text.indexOf(" - ");
  if (DASHLESS_NAME.test(text)) return first;
  const eid = eventIdAt(text);
  if (first < 0 || eid < first || text.slice(0, eid).includes("=")) return first;
  return text.lastIndexOf(" - ", eid);
}

/** "<name> - <Windows event text> (EID <n>) …": the name ends at the last " - " before the event ID. */
function chainsawName(text: string): string {
  const eid = eventIdAt(text);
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

/**
 * "<name> - <Windows event text> (EID <n>) …" or "<name> [<log source>] - …", of a SO-CRATES row only:
 * the product's own bundled rules open a row with the same "Sigma: ".
 */
function soCratesName(base: string, row: RuleRow): string {
  if (!row.sources?.includes(SO_CRATES)) return "";
  const bundled = row.canonical?.producer?.sigmaMatches?.find((m) => m.graded);
  if (bundled && [" - ", " (+"].some((end) => base.startsWith(`${SIGMA}${bundled.title}${end}`))) return "";
  const logSource = eventIdAt(base) >= 0 ? -1 : (LOG_SOURCE_END.exec(base)?.index ?? -1);
  return before(base, logSource >= 0 ? logSource : titleEnd(base)).slice(SIGMA.length);
}

/**
 * The rules among a THOR row's reasons. A THOR file's row writes them in its text; a row Velociraptor
 * collected writes them only in its details. The details are read only when the text has no reasons: a
 * joined row can hold the details of another member.
 */
function thorNames(text: string, details: string): string[] {
  const at = text.indexOf(THOR_WHY);
  const reasons =
    at >= 0
      ? [text.slice(at + THOR_WHY.length)]
      : details
          .split("\n")
          .filter((line) => THOR_DETAIL_REASON.test(line))
          .map((line) => line.replace(THOR_DETAIL_REASON, ""));
  return reasons.flatMap((reason) => Array.from(reason.matchAll(THOR_RULE), (m) => m[1]));
}

function rawRuleNames(base: string, row: RuleRow): string[] {
  if (base.startsWith(SECURITY_ONION)) return [securityOnionName(base.slice(SECURITY_ONION.length))];
  const thor = THOR.exec(base);
  if (thor) return thorNames(base.slice(thor[0].length), row.message ?? "");
  const pack = DETECT_RAPTOR.exec(base)?.[0];
  if (pack) return [before(base, base.indexOf(" - ")).slice(pack.length)];
  if (base.startsWith(SIGMA)) return [soCratesName(base, row)];
  const prefix = PREFIX.exec(base)?.[0] ?? "";
  const text = base.slice(prefix.length);
  const yara = YARA.exec(text);
  if (yara) return [yara[1]];
  if (text.startsWith(HAYABUSA)) return [hayabusaName(text.slice(HAYABUSA.length))];
  for (const head of [SIGMA, DETECTION])
    if (prefix && text.startsWith(head)) return [before(text, text.indexOf(" - ")).slice(head.length)];
  const chainsaw = CHAINSAW.exec(text);
  return chainsaw ? [chainsawName(text.slice(chainsaw[0].length))] : [];
}

/** The name as a note can hold it: no bracket that would close the note early, one line, bounded. */
const noteText = (name: string): string =>
  name.replace(/[[\]]/g, "").replace(/\s+/g, " ").trim().slice(0, MAX_RULE_NAME).trimEnd();

/** The rules a row names, in its own order; none when the row is not a rule's row. */
export function shownRuleNames(row: RuleRow): string[] {
  return rawRuleNames(splitDerivedNotes(row.description).base, row)
    .map(noteText)
    .filter((name) => name && !NO_NAME.test(name));
}

/** The rules of a row the bundled rules graded: its head names only the first, its record all of them. */
function bundledRuleNames(row: RuleRow): string[] {
  const record = row.canonical?.producer?.sigmaMatches;
  if (bundledTitleEnd(row.description, record) < 0) return [];
  return (record ?? []).map((m) => noteText(m.title)).filter(Boolean);
}

/** Every rule a row matched, whether or not its text names it. */
const matchedRuleNames = (row: RuleRow): string[] => [...shownRuleNames(row), ...bundledRuleNames(row)];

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
 * One note for each rule that matched and that `primary`, the row that is shown, does not name:
 * the rules of `carried` notes first, then those of the other members, each once.
 */
export function hiddenRuleNotes(
  primary: ForensicEvent,
  members: readonly ForensicEvent[],
  carried: readonly string[],
): string[] {
  const hidden = [
    ...carried.map(carriedName),
    // Never an Info row's words: nothing graded Info reaches a model.
    ...members.filter((e) => e !== primary && e.severity !== "Info").flatMap(matchedRuleNames),
  ].filter(Boolean);
  if (!hidden.length) return [];
  const shown = new Set(matchedRuleNames(primary).map(nameKey));
  // A row stored before the match record opens with the bare "Sigma: <name> - " all the same.
  const head = nameKey(primary.description.slice(0, SIGMA.length + MAX_RULE_NAME + 3));
  const byKey = new Map<string, string>();
  for (const name of hidden) {
    const key = nameKey(name);
    if (shown.has(key) || head.startsWith(`sigma: ${key} - `) || byKey.has(key)) continue;
    byKey.set(key, name);
  }
  // " — " for " - " in a name: the dashboard cuts a row's title at the first " - " (velociraptorTitle.ts).
  return [...byKey.values()].map((name) => `${MATCHED_RULE_MARKER} ${name.replace(/ - /g, " — ")}]`);
}
