import type { Finding, ForensicEvent } from "../analysis/stateTypes.js";
import { revisionSuffix } from "../analysis/eventRevision.js";
import { attackTechniqueMd, attackTechniqueUrl } from "../analysis/attack.js";
import { mdControlPictures } from "./controlChars.js";
import { findingCommands } from "./findingCommands.js";
import { TYPE_SEED_PREFIX } from "../analysis/incidentTypes.js";
import {
  breakAbsorbingAutolinksMd,
  breakLinkSyntaxMd,
  escapeHtmlMd,
  escapeRunBeforeChar,
  proseLineMd,
} from "./mdInline.js";

// One home for "untrusted text → safe Markdown fragment".
//
// Report text — finding titles and descriptions, hypothesis titles and reasons, analyst free-text,
// operator-supplied compliance control titles — is written from evidence the ATTACKER chose:
// filenames, command lines, registry values, service names. reports/html.ts already stops that text
// becoming live markup in the HTML export. These helpers stop it becoming report STRUCTURE: a title
// carrying a newline and "## 5 Conclusion" would otherwise forge a section inside a forensic
// deliverable, and reports/docx.ts classifies headings by their TEXT, so the forged section reaches
// the DOCX outline too. Report integrity is the product here, so structure is never borrowed from
// the data the report is about.

// A whole backslash run with the pipe that may follow it, or a bare pipe.
const BACKSLASH_RUN_OR_PIPE = /\\+\|?|\|/g;
// The same, for the HTML-significant characters (`<`, `>`, `&`) with or without the pipe.
const BACKSLASH_RUN_OR_HTML_OR_PIPE = /\\+[|<>&]?|[|<>&]/g;

/** Flattens text onto one line, without any escaping: for text placed inside a code span. */
export function flatLineMd(value: string): string {
  return mdControlPictures(value.replace(/[\r\n]+/g, " ").trim());
}

/**
 * Table-cell structure only — the pipe and newlines — for a cell whose content is already a code
 * span (codeSpanMd). A GFM cell still honours `\|` inside a code span; any other backslash there
 * would show as written, so the HTML escape cellMd adds must not run on it.
 */
export function cellCodeMd(codeSpan: string): string {
  return mdControlPictures(
    codeSpan.replace(BACKSLASH_RUN_OR_PIPE, escapeRunBeforeChar).replace(/[\r\n]+/g, " "),
  );
}

/**
 * Table-cell text. Escapes the pipe (the GFM cell separator) AND neutralizes newlines. A \n or \r
 * inside a GFM table cell ends the row; the text after the newline becomes spurious rows with empty
 * trailing cells, corrupting the table structure. The corrupted Markdown flows to the HTML export
 * (marked parses the broken table) and the DOCX export, producing broken tables in all three
 * deliverables. Other C0 controls and DEL become visible Control Pictures (#9). Newlines reach here from report-meta free-text fields (revisions[].comments,
 * distribution[].name, glossary entries) and from AI-generated descriptions that contain a literal
 * newline (#12).
 *
 * A backslash run directly before a pipe is doubled before the pipe is escaped (#2117). Otherwise
 * `alice\|FORGED` would become `alice\\|FORGED`, an even run that marked reads as an escaped
 * backslash followed by a LIVE separator: the row shifts and its last cell is dropped. Doubling
 * keeps every original backslash literal and the pipe escaped. Backslashes not before a pipe (a
 * Windows path) are left alone, so the raw .md stays readable.
 *
 * The match consumes each backslash run exactly once (greedy, with an optional pipe after it), so the
 * scan is linear. An unanchored `(\\*)\|` retried the rest of a pipe-less run from every position —
 * quadratic, and one long hostile evidence field blocked the event loop for seconds.
 *
 * `<`, `>` and `&` are escaped the same way (see escapeHtmlMd), in the same single pass, and link
 * syntax is broken (breakLinkSyntaxMd), so case text cannot make a live link in the table.
 */
export function cellMd(value: string): string {
  // Autolinks last: control pictures turn \v and \f into glyphs, joining the words around them.
  return breakAbsorbingAutolinksMd(
    mdControlPictures(
      breakLinkSyntaxMd(
        value.replace(BACKSLASH_RUN_OR_HTML_OR_PIPE, escapeRunBeforeChar).replace(/[\r\n]+/g, " "),
      ),
    ),
  );
}

/** A forensic-timeline row's Event cell: its text plus its "changed after first recorded" note (#2141). */
export function eventCellMd(
  e: Pick<ForensicEvent, "description" | "revisions" | "revisionsDropped">,
): string {
  return cellMd(e.description + revisionSuffix(e));
}

/**
 * Text interpolated INTO a line that already has a meaning — a heading, a list item, a bold label.
 * A newline would end that line and let the rest of the value start a construct of its own, so the
 * value is flattened onto the one line it was placed on. Nothing is dropped: the reader still sees
 * the whole string, attributed to the finding or hypothesis that carries it. `<`, `>` and `&` are
 * escaped (escapeHtmlMd), so a heading cannot carry live HTML, and link syntax is broken
 * (breakLinkSyntaxMd), so it cannot carry a live link. Text going inside a code span uses
 * flatLineMd instead, because a code span shows backslashes as written.
 */
export function oneLineMd(value: string): string {
  return breakLinkSyntaxMd(escapeHtmlMd(flatLineMd(value)));
}

// Indent, then any blockquote and list-item markers: the part of a line before its content. A
// heading may open inside a list item (`- # Forged`), so the check looks past those markers too.
const CONTAINER_PREFIX = "[ \\t]*(?:(?:>|[-*+][ \\t]|\\d{1,9}[.)][ \\t])[ \\t]*)*";
// Group 1 is the prefix the marker actually follows, so the backslash lands right before the marker.
const CONTAINER_PREFIX_RE = new RegExp(`^${CONTAINER_PREFIX}`);
const SECTION_MARKER_RE = new RegExp(`^(${CONTAINER_PREFIX})(?:#{1,6}(?:\\s|$)|=+[ \\t]*$|-+[ \\t]*$)`);

// A code fence, or a raw-HTML block of the kinds that only end at a closing marker (`</pre>`, `-->`,
// `?>`, `>`, `]]>`) or at the end of the document. Left open, either one turns every later report
// section into code or hidden markup (#1918). Group 2 is the opener, which is escaped in full: a
// fence with only its first character escaped would still leave a `` `` `` code-span opener.
const RUNAWAY_BLOCK_RE = new RegExp(
  `^(${CONTAINER_PREFIX})(\`{3,}|~{3,}|<(?=(?:script|pre|style|textarea)(?:[\\s>]|$)|!--|\\?|![A-Za-z]|!\\[CDATA\\[))`,
  "i",
);

function escapeSectionMarker(line: string): string {
  const block = RUNAWAY_BLOCK_RE.exec(line);
  if (block) {
    const [, prefix, opener] = block;
    return `${prefix}${opener.replace(/./g, "\\$&")}${line.slice(prefix.length + opener.length)}`;
  }
  const m = SECTION_MARKER_RE.exec(line);
  return m ? `${m[1]}\\${line.slice(m[1].length)}` : line;
}

/**
 * A block of prose emitted on its own lines. Paragraphs, lists, emphasis and code spans survive —
 * this is the report's body text and it should read as written. What does not survive is anything
 * that opens a SECTION: an ATX heading (`## …`) or a setext underline of ANY length (`===`, `---`,
 * and a single `-`, which CommonMark also accepts — #1898). Those are escaped with a backslash, so
 * the marker renders as the literal characters the author typed instead of restructuring the
 * document. The check looks past any indent (a list item's continuation can sit at four or more
 * spaces) and past blockquote and list-item markers, and the backslash goes after them, so a quote
 * stays a quote and a list stays a list.
 * The same holds for a block that never ends on its own: a code fence (```` ``` ````, `~~~`) or a raw
 * HTML block such as `<pre>` or `<!--` is escaped, so finding text cannot turn the rest of the report
 * into code (#1918). Inline code spans are untouched.
 * A line that only holds `-` is never a list item with text, so real bullets are untouched.
 * Thematic breaks of `*` or `_` are left alone: they render a rule, never a heading.
 * Inline, the text after each line's container prefix gets the same neutralisation as a heading or a
 * cell — `<`, `>` and `&` escaped, link and image syntax broken — except inside code spans, which
 * stay literal (proseLineMd).
 */
export function blockMd(value: string): string {
  return splitLines(value)
    .map((line) => escapeSectionMarker(proseLine(line)))
    .join("\n");
}

/**
 * blockMd's structure escapes only, with no inline neutralisation: for a caller that neutralises HTML
 * its own way afterwards (the handoff brief's pasteable copy turns `<` into an entity), where a
 * backslash escape as well would show twice.
 */
export function blockStructureMd(value: string): string {
  return splitLines(value).map(escapeSectionMarker).join("\n");
}

// A lone CR is a line break to marked, so it is split on here too — otherwise "benign\r## X" would
// slip past the per-line check and forge a heading.
function splitLines(value: string): string[] {
  return mdControlPictures(value).split(/\r\n|\r|\n/);
}

// The container prefix (indent, quote and list markers) is kept as written, so a quote's `>` is not
// escaped into text; only the content after it is neutralised. A leading run of three or more
// backticks would open a code fence, which escapeSectionMarker breaks, so it never opens a span
// here either: it is escaped first, and the prose pass sees the rest with that run gone.
function proseLine(line: string): string {
  const prefix = CONTAINER_PREFIX_RE.exec(line)?.[0] ?? "";
  const rest = line.slice(prefix.length);
  const fence = /^`{3,}/.exec(rest)?.[0] ?? "";
  return prefix + "\\`".repeat(fence.length) + proseLineMd(rest.slice(fence.length));
}

/**
 * A finding's "other commands in this session" note (#1594) as Markdown list lines.
 *
 * The command text is attacker-chosen, so each one goes in a code span whose backtick fence is longer
 * than any backtick run inside it (CommonMark), on one line — it can neither open a section nor
 * borrow emphasis or link syntax. Only entries whose row is in the report's projected timeline are
 * shown (scope and false positives already applied). The notes the synthesis capped (#1683) are
 * counted on a last line; the count is a number, never attacker text.
 */
export function sessionCommandsMd(f: Finding, visible: ReadonlyMap<string, unknown>): string[] {
  const shown = (f.sessionCommands ?? []).filter((c) => visible.has(c.eventId));
  if (!shown.length) return [];
  const more = Math.max(0, Math.floor(Number(f.sessionCommandsMore) || 0));
  return [
    "- Other commands in this session (not named above):",
    ...shown.map((c) => {
      const who = c.accounts?.length ? ` (${oneLineMd(c.accounts.join(", "))})` : "";
      return `  - ${oneLineMd(c.timestamp || "(undated)")} on ${codeSpanMd(c.host)}${who}: ${codeSpanMd(c.text)}`;
    }),
    ...(more ? [`  - … and ${more} more in the case timeline`] : []),
  ];
}

/**
 * The commands of the rows a finding cites (#4153) as Markdown list lines, one code span each like the
 * note above. `visible` holds the report's projected timeline, so a hidden row's command is not listed.
 */
export function findingCommandsMd(
  citedIds: readonly string[],
  visible: ReadonlyMap<string, ForensicEvent>,
): string[] {
  const { shown, more } = findingCommands(citedIds, visible);
  if (!shown.length) return [];
  return [
    "- Commands in this finding:",
    ...shown.map((command) => `  - ${codeSpanMd(command)}`),
    ...(more ? [`  - … and ${more} more`] : []),
  ];
}

/**
 * Inline code for untrusted text: flattened onto one line (flatLineMd), in a backtick fence longer
 * than any backtick run inside it (CommonMark), so the text can neither open a section nor close the
 * span early and borrow emphasis or link syntax (#1594, #2052).
 */
export function codeSpanMd(value: string): string {
  const text = flatLineMd(value);
  const longest = Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length));
  const fence = "`".repeat(longest + 1);
  return `${fence} ${text} ${fence}`;
}

/**
 * A finding's IOC lines: the ids it cites, then the indicators it cited that the IOC exclude list
 * removed (#2151), so the report says why a link is gone instead of printing an id that resolves to
 * nothing. Excluded values are untrusted text: code spans.
 */
export function findingIocsMd(f: Finding): string[] {
  const out = f.relatedIocs.length ? [`- IOCs: ${f.relatedIocs.join(", ")}`] : [];
  const refs = f.excludedIocRefs ?? [];
  if (refs.length)
    out.push(
      `- Indicators removed by the IOC exclude list: ${refs.map((r) => codeSpanMd(r.value)).join(", ")}`,
    );
  return out;
}

/**
 * A key question as one list-item line of prose: flattened, then blockMd's structure and inline
 * escapes, applied once (oneLineMd as well would escape `<` twice).
 */
export function goalLineMd(question: string): string {
  return blockMd(flatLineMd(displayQuestionText(question)));
}

/** The mark on a system-made coverage-check key question (#2681): not a finding, not an analyst's. */
export const SYSTEM_CHECK_LABEL = "[System coverage check]";

/** A key question's text for a report row: marked when it is a system coverage check (#2681). */
export function reportQuestionText(q: { question: string; coverageGap?: unknown }): string {
  return (q.coverageGap ? `${SYSTEM_CHECK_LABEL} ` : "") + displayQuestionText(q.question);
}

/**
 * A key question as a reader should see it. The "[type-seed]" prefix is internal bookkeeping on the
 * STORED question (merge-mode dedup matches the exact stored text), so reports, hand-offs and
 * exports strip it for display only (#2621). Only a leading marker is removed, once.
 */
export function displayQuestionText(question: string): string {
  return question.startsWith(TYPE_SEED_PREFIX)
    ? question.slice(TYPE_SEED_PREFIX.length).trimStart()
    : question;
}

/**
 * A technique tag as a link. A tag that is not a technique id (an importer's or a model's free text)
 * stays as text, escaped like a table cell: it holds whatever the evidence held.
 */
export function techniqueMd(id: string): string {
  return attackTechniqueUrl(id) ? attackTechniqueMd(id) : cellMd(id);
}
