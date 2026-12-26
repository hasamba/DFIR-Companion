// Reads an IIS W3C extended log (u_ex*.log) into requests. Pure; iisLogRow.ts turns one into a row.
//
//   #Software: Microsoft Internet Information Services 10.0
//   #Date: 2026-03-01 08:00:00
//   #Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip ...
//   2026-03-01 08:00:00 192.0.2.10 GET /index.html - 443 - 203.0.113.5 ...
//
// What the format decides:
//   - The `#Fields:` line names the columns, and it is written again after a restart or a settings
//     change, so every one in the file is followed. A line before the first, or with another number of
//     columns, cannot be placed: it is counted, never guessed at.
//   - A column missing from `#Fields:` is NOT RECORDED (`get` gives undefined). `-` is a column the
//     server logged as empty. They are different facts, and a default log misses several columns.
//   - Times are UTC. `date` may be missing: the day then comes from the `#Date:` line and moves on
//     when the clock falls back past midnight.
//   - IIS writes a space inside a value as `+`.
//   - A log copied while IIS holds it open ends in a run of NUL bytes.
//
// Other programs write `#Fields:` files too. Only one with the web columns is claimed: HTTPERR,
// Windows Firewall and Exchange logs lack them, CloudFront is recognised by its own columns and its
// tabs, and an IIS FTP log, which shares the web columns, by its session columns or its verbs.

import { isRealUtcTime } from "./bsdTime.js";

export interface IisRequest {
  /** The record's identity: the exact line, after its day when the line itself does not state one. */
  identity: string;
  /** Its 1-based place in the file. */
  lineNumber: number;
  /** ISO time, or "" when the line states no real one. */
  time: string;
  /** One column's value by lower-case name; undefined when the log has no such column. */
  get(field: string): string | undefined;
  /** The lower-case names of the log's columns, each once. */
  columns: readonly string[];
}

export interface IisLog {
  requests: IisRequest[];
  /** Data lines that could not be placed against a column list. */
  unread: number;
}

const FIELDS_RE = /^#Fields:\s*(.*)$/i;
const DATE_RE = /^#Date:\s*(\d{4}-\d{2}-\d{2})\b/i;
const IIS_SOFTWARE_RE = /^#Software:\s*Microsoft Internet Information Services\b/i;
const REQUIRED = ["cs-method", "cs-uri-stem"] as const;
// Without IIS's own `#Software:` line the status column is asked for too, as the third sign.
const REQUIRED_UNNAMED = [...REQUIRED, "sc-status"] as const;
const FOREIGN_FIELD_RE = /^x-(?:edge-|session$|fullpath$)/;
const FTP_VERB_RE =
  /^(?:\[\d+\])?(?:USER|PASS|ACCT|CWD|CDUP|PWD|XPWD|QUIT|PORT|PASV|EPSV|EPRT|TYPE|RETR|STOR|STOU|APPE|RNFR|RNTO|DELE|RMD|MKD|LIST|NLST|SYST|FEAT|OPTS|NOOP|AUTH|PBSZ|PROT|SIZE|MDTM|sent|created|closed|(?:Control|Data)Channel\w+)$/i;
const DETECT_LINES = 200;
const DETECT_ROWS = 20;
const HALF_DAY_S = 43_200;
const DAY_MS = 86_400_000;

/** The column names of a `#Fields:` line when it describes web requests, else null. */
function webColumns(line: string, namedIis: boolean): string[] | null {
  const text = FIELDS_RE.exec(line)?.[1];
  if (text === undefined || text.includes("\t")) return null;
  const names = text
    .trim()
    .split(/ +/)
    .map((n) => n.toLowerCase());
  if (names.some((n) => FOREIGN_FIELD_RE.test(n))) return null;
  return (namedIis ? REQUIRED : REQUIRED_UNNAMED).every((r) => names.includes(r)) ? names : null;
}

const linesOf = (text: string): string[] => text.split(/\r?\n/).map((l) => l.replace(/\u0000+/g, "").trim());

export function looksLikeIisLog(text: string): boolean {
  // A bounded head: detection runs on every upload, and the header is at the top.
  const lines = linesOf(text.slice(0, 256 * 1024)).slice(0, DETECT_LINES);
  const namedIis = lines.some((l) => IIS_SOFTWARE_RE.test(l));
  const verbs: string[] = [];
  let method = -1;
  let web = false;
  for (const line of lines) {
    if (FIELDS_RE.test(line)) {
      method = webColumns(line, namedIis)?.indexOf("cs-method") ?? -1;
      web ||= method >= 0;
    } else if (line && !line.startsWith("#") && method >= 0 && verbs.length < DETECT_ROWS) {
      verbs.push(line.split(/ +/)[method] ?? "");
    }
  }
  if (!web) return false;
  const ftp = verbs.filter((v) => FTP_VERB_RE.test(v)).length;
  return ftp === 0 || ftp * 2 < verbs.length;
}

/** `2026-03-01` + `08:00:00` → ISO, "" for a date or time that does not exist. */
function isoTime(date: string, time: string): string {
  const d = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date);
  const t = /^(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?$/.exec(time);
  if (!d || !t) return "";
  const [y, mo, day, h, mi, s] = [d[1], d[2], d[3], t[1], t[2], t[3]].map(Number);
  return isRealUtcTime(y, mo, day, h, mi, s) ? `${date}T${t[1]}:${t[2]}:${t[3]}.000Z` : "";
}

const secondsOf = (time: string): number => {
  const t = /^(\d{2}):(\d{2}):(\d{2})/.exec(time);
  return t ? Number(t[1]) * 3600 + Number(t[2]) * 60 + Number(t[3]) : NaN;
};

const nextDay = (date: string): string => {
  const ms = Date.parse(`${date}T00:00:00Z`);
  return Number.isFinite(ms) ? new Date(ms + DAY_MS).toISOString().slice(0, 10) : date;
};

export function readIisLog(text: string): IisLog {
  const requests: IisRequest[] = [];
  let unread = 0;
  let columns: ReadonlyMap<string, number> | null = null;
  let width = 0;
  let fields: readonly string[] = [];
  let headerDay = "";
  let lastSecond = NaN;

  const lines = linesOf(text);
  const namedIis = lines.some((l) => IIS_SOFTWARE_RE.test(l));

  lines.forEach((line, i) => {
    if (!line) return;
    if (line.startsWith("#")) {
      const day = DATE_RE.exec(line)?.[1];
      if (day) {
        headerDay = day;
        lastSecond = NaN;
      }
      if (!FIELDS_RE.test(line)) return;
      const names = webColumns(line, namedIis);
      // The first of a repeated name wins; a custom column may borrow a standard one's name.
      columns = names && new Map(names.map((n, at): [string, number] => [n, at]).reverse());
      width = names?.length ?? 0;
      fields = [...new Set(names ?? [])];
      return;
    }
    const values = line.split(/ +/);
    const map = columns;
    if (!map || values.length !== width) {
      unread += 1;
      return;
    }
    const get = (field: string): string | undefined => {
      const at = map.get(field);
      return at === undefined ? undefined : values[at];
    };
    const clock = get("time") ?? "";
    let day = get("date");
    const dated = day !== undefined;
    if (day === undefined) {
      const second = secondsOf(clock);
      if (lastSecond - second > HALF_DAY_S) headerDay = nextDay(headerDay);
      if (Number.isFinite(second)) lastSecond = second;
      day = headerDay;
    }
    requests.push({
      identity: dated ? line : `${day} ${line}`,
      lineNumber: i + 1,
      time: isoTime(day, clock),
      get,
      columns: fields,
    });
  });
  return { requests, unread };
}
