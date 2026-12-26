// Linux audit records as `ausearch -i` prints them (#4237). Two things differ from the raw log. The header
// holds a date and time of the computer that ran the command, in the form of its language and without a
// zone. And every value is printed without quotes, so a command or an account name can hold words that
// look like fields: where such a text ends is known only from the field the tool prints after it.

import type { CreateCanonicalEventInput } from "./canonicalEvent.js";
import { exportCsvTime, fileDateOrder, type DateOrder } from "./m365ExportAdapters.js";

type Fields = Record<string, string>;

/** One record of an audit log. */
export interface AuditLine {
  type: string;
  serial: string;
  tsMs: number; // epoch ms; 0 when the record has no time that can be read
  stamp: string; // names the event the record belongs to
  printed?: string; // the local date and time of the readable form
  fields: Fields;
}

// The date is any text without a space, so that a form this reader does not know still gives a row. A type
// the tool has no name for is `UNKNOWN[1334]`.
const HEADER_RE =
  /^(?:node=(\S+) )?type=(\w+)(?:\[\d+\])? msg=audit\(([^\s()]{6,20}) (\d{2}:\d{2}:\d{2})\.(\d{1,3}):(\d+)\) :/;

// ───────────────────────────── time ─────────────────────────────

const SLASHED_RE = /^(\d{1,2})\/(\d{1,2})\/(\d{4}|\d{2})$/;
const DAY_FIRST_RE = /^(\d{1,2})([.-])(\d{1,2})\2(\d{4}|\d{2})$/;
const YEAR_FIRST_RE = /^(\d{4})-(\d{1,2})-(\d{1,2})$/;

const fullYear = (year: string): string => (year.length === 2 ? `20${year}` : year);

/** A date as `a/b/yyyy`, and its order when the form or the date itself has only one. */
function slashedDate(date: string): { text: string; order: DateOrder | null } | null {
  const slashed = SLASHED_RE.exec(date);
  if (slashed) {
    const [, a, b, year] = slashed;
    return { text: `${a}/${b}/${fullYear(year)}`, order: Number(a) === Number(b) ? "month-first" : null };
  }
  const dayFirst = DAY_FIRST_RE.exec(date);
  if (dayFirst) return { text: `${dayFirst[1]}/${dayFirst[3]}/${fullYear(dayFirst[4])}`, order: "day-first" };
  const yearFirst = YEAR_FIRST_RE.exec(date);
  if (yearFirst) return { text: `${yearFirst[2]}/${yearFirst[3]}/${yearFirst[1]}`, order: "month-first" };
  return null;
}

/** The date in the header of a readable record, or null for any other line. */
export function headerDate(line: string): string | null {
  return HEADER_RE.exec(line)?.[3] ?? null;
}

/** The order of day and month that these dates of one file show; null when none can, or both do. */
export function orderOfDates(dates: readonly string[]): DateOrder | null {
  const slashed = [...new Set(dates)].filter((date) => SLASHED_RE.test(date));
  return fileDateOrder(slashed.map((date) => `${slashedDate(date)?.text ?? ""} 00:00`)).order;
}

/** A local date and time of the audit tools, read as UTC, in epoch ms; 0 when it cannot be read. */
export function readableTime(
  date: string,
  time: string,
  millis: string,
  fileOrder: DateOrder | null,
): number {
  const known = slashedDate(date);
  const iso = known ? exportCsvTime(`${known.text} ${time}`, known.order ?? fileOrder) : "";
  return iso ? Date.parse(iso) + Number(millis) : 0;
}

/** What a row says in place of a time that could not be read: the date as it was printed (#4281). */
export const unreadDateNote = (date: string): string => `[date ${date}, time not read]`;

const LOCAL_CLOCK_ZONE = "unknown (host local clock)"; // as for a PowerShell transcript

/** The time of an audit event; `printed` is the local one of the readable form, which is read as UTC. */
export function auditTime(tsMs: number, printed?: string): CreateCanonicalEventInput["time"] {
  const dated = tsMs > 0;
  const normalized = dated ? new Date(tsMs).toISOString() : "";
  if (printed === undefined)
    return {
      observed: dated ? String(tsMs / 1000) : "",
      normalized,
      timezone: "UTC",
      precision: "millisecond",
    };
  return {
    observed: printed,
    normalized,
    timezone: LOCAL_CLOCK_ZONE,
    precision: "millisecond",
    clockConfidence: dated ? "inferred" : "unknown",
  };
}

// ───────────────────────────── fields ─────────────────────────────

// Old versions leave the quotes around some names.
const unquoted = (value: string): string => value.replace(/^"([^"]*)"$/, "$1");

/** Fields of a text with no free text in it: each value goes up to the next ` name=`. */
function plainFields(body: string): Fields {
  const out: Fields = {};
  const names = [...body.matchAll(/ ([A-Za-z0-9_-]+)=/g)];
  names.forEach((m, i) => {
    if (m[1] in out) return; // the first one counts, as in the raw log
    out[m[1]] = unquoted(body.slice(m.index + m[0].length, names[i + 1]?.index).trim());
  });
  return out;
}

// Each argument up to the next one. Nothing else in the record is a field.
function argumentFields(body: string): Fields {
  const argc = / argc=(\d+)/.exec(body)?.[1] ?? "";
  const out: Fields = { argc };
  let at = body.indexOf(" a0=");
  for (let n = 0; at >= 0; n += 1) {
    const start = at + ` a${n}=`.length;
    const isLast = argc !== "" && n + 1 >= Number(argc);
    at = isLast ? -1 : body.indexOf(` a${n + 1}=`, start);
    out[`a${n}`] = body.slice(start, at < 0 ? undefined : at);
  }
  return out;
}

// Only the name, and the two values that order the records (#4255): a file name can hold ` addr=`.
function pathField(body: string): Fields {
  const start = body.indexOf(" name=");
  if (start < 0) return {};
  const value = body.slice(start + " name=".length);
  const inode = value.lastIndexOf(" inode=");
  // A file that does not exist has no inode. `objtype` is the older name of `nametype`.
  const kind = Math.max(value.lastIndexOf(" nametype="), value.lastIndexOf(" objtype="));
  const end = inode >= 0 && /^ inode=\d+ dev=/.test(value.slice(inode, inode + 40)) ? inode : kind;
  // The item is read in front of the name and the kind behind it, so a file name sets neither.
  const item = /(?:^| )item=(\d+)/.exec(body.slice(0, start))?.[1];
  const nametype = kind >= 0 && kind >= end ? /^ \w+=(\w+)/.exec(value.slice(kind))?.[1] : undefined;
  return {
    name: unquoted(end < 0 ? value : value.slice(0, end)),
    ...(item ? { item } : {}),
    ...(nametype ? { nametype } : {}),
  };
}

// What sudo's record ends with. Versions differ in whether the program is there.
const SUDO_END_RE = /(?: exe=\S+)? terminal=\S+ res=\S+$/;

/** Where a free text ends: the LAST place where the tool's own next field stands; -1 when there is none. */
function textEnd(name: string, value: string): number {
  if (name !== "cmd") return value.lastIndexOf(" exe=");
  return SUDO_END_RE.exec(value)?.index ?? value.length;
}

function fieldsAroundText(body: string): Fields {
  const text = / (cmd|acct|comm)=/.exec(body);
  if (!text) return plainFields(body);
  const value = body.slice(text.index + text[0].length);
  const end = textEnd(text[1], value);
  if (end < 0) return plainFields(body);
  return {
    ...plainFields(value.slice(end)),
    ...plainFields(body.slice(0, text.index)),
    [text[1]]: unquoted(value.slice(0, end)),
  };
}

// The records whose last field is a text up to the end of the line.
const LAST_TEXT: ReadonlyMap<string, string> = new Map([
  ["PROCTITLE", "proctitle"],
  ["CWD", "cwd"],
  ["SOCKADDR", "saddr"],
  ["TTY", "data"],
  ["USER_TTY", "data"],
]);

const MESSAGE = " msg='";

function readableFields(type: string, body: string): Fields {
  if (type === "EXECVE") return argumentFields(body);
  if (type === "PATH") return pathField(body);
  const last = LAST_TEXT.get(type);
  const lastAt = last ? body.indexOf(` ${last}=`) : -1;
  if (last && lastAt >= 0)
    return { ...plainFields(body.slice(0, lastAt)), [last]: body.slice(lastAt + last.length + 2) };
  const message = body.endsWith("'") ? body.indexOf(MESSAGE) : -1;
  if (message < 0) return fieldsAroundText(body);
  // As in the raw log, what the program wrote counts before what the kernel put in front of it.
  return {
    ...plainFields(body.slice(0, message)),
    ...fieldsAroundText(` ${body.slice(message + MESSAGE.length, -1)}`),
  };
}

/** One record of the readable form, or null for any other line. */
export function parseReadableAuditLine(line: string, fileOrder: DateOrder | null): AuditLine | null {
  const header = HEADER_RE.exec(line);
  if (!header) return null;
  const [whole, node, type, date, time, millis, serial] = header;
  const tsMs = readableTime(date, time, millis, fileOrder);
  const printed = `${date} ${time}.${millis}`;
  // The machine is named only in front of the record: `node=` inside it is a word of some value.
  const { node: _word, ...fields } = readableFields(type, line.slice(whole.length));
  return {
    type,
    serial,
    tsMs,
    // With no time, the printed one keeps two days with the same serial number apart.
    stamp: `${tsMs > 0 ? tsMs : printed}:${serial}`,
    printed,
    fields: node ? { ...fields, node } : fields,
  };
}
