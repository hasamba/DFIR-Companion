// Passwords that a database client takes after a SHORT option (#4243): mysql -p<password>,
// sqlcmd -P <password>, mongodump -p <password>. The option alone says nothing (ssh -p2222, mkdir -p),
// so it counts only in the command of a known client. Part of the one-way secret pass (anonSecrets.ts).
//
// One forward scan with a state, never a walk per client name: case text is attacker-influenced, and a
// scan that starts again at every name is quadratic. For the same reason nothing looks back over a run
// of backslashes.
//
// PURE — no I/O.

import { readBare, type Span, readValueQuoted } from "./anonSecretValues.js";

interface Client {
  names: string;
  /** Letter case matters: mysql -P is the port. */
  flag: string;
  /** True when the value can follow a space. After "mysql -p " comes the name of the database. */
  spaced: boolean;
}

// Exact names, never mysql*: "nmap --script mysql-info -p3306" keeps its port.
const CLIENTS: readonly Client[] = [
  {
    names:
      "mysql(?:dump|admin|import|check|show|binlog|slap|pump|sh|_upgrade|_secure_installation)?|" +
      "mariadb(?:-(?:dump|admin|import|check|show|binlog|slap|upgrade|backup|secure-installation))?|mariabackup",
    flag: "-p",
    spaced: false,
  },
  { names: "sqlcmd|osql|bcp", flag: "-P", spaced: true },
  { names: "mongo(?:sh|dump|restore|export|import|stat|top|files)?", flag: "-p", spaced: true },
];
const ANY_CLIENT = /mysql|maria|sqlcmd|osql|bcp|mongo/i;

// A name given to something else is no command: docker run --name mysql -p3306:3306, ssh mysql -p2222.
const NOT_A_NAME = `(?<!(?:--(?:name|hostname|network|net|link)[ =]|\\bssh )["']?)`;
const TOKEN_RE = new RegExp(
  "(?<continued>\\\\\\r?\\n)" +
    "|(?<lineEnd>\\n)" +
    "|(?<clauseEnd>[,.](?=\\s)|[;|&])" +
    "|(?<quote>\\\\?[\"'])" +
    // A client name after a JSON-escaped line break (\\nmysql) is a word of its own.
    `|(?:(?<![\\w.-])|(?<=\\\\[nrt]))${NOT_A_NAME}(?:${CLIENTS.map((c, i) => `(?<client${i}>${c.names})`).join("|")})` +
    "(?:\\.exe)?(?=(?:\\\\?[\"'])?[ \\t])" +
    "|(?<=[ \\t]|[ \\t]\\\\?[\"'])(?<flag>-[pP])",
  "gi",
);

/** The client whose command is being read, and how many quotes were open at its name. */
interface Command {
  client: Client;
  depth: number;
}

/** An open quote, and the command that goes on after it closes. */
interface OpenQuote {
  mark: string;
  outer: Command | null;
}

interface State {
  quotes: readonly OpenQuote[];
  command: Command | null;
}

const START: State = { quotes: [], command: null };
const MAX_QUOTES = 8;

/** After a separator: it ends the command, unless it stands in a quote opened after the client name. */
function afterClause(state: State): State {
  return state.command?.depth === state.quotes.length ? { ...state, command: null } : state;
}

function openAt(quotes: readonly OpenQuote[], mark: string): number {
  return quotes.map((q) => q.mark).lastIndexOf(mark);
}

// A quote opens after a space or a sign, or after a short option (-e"select 1"). In "it's" it does not.
function canOpen(text: string, at: number): boolean {
  return (
    !/[A-Za-z0-9]/.test(text[at - 1] ?? " ") || /(?:^|\s)-[A-Za-z]$/.test(text.slice(Math.max(0, at - 3), at))
  );
}

function afterQuote(state: State, text: string, at: number, mark: string): State {
  const open = openAt(state.quotes, mark);
  if (open >= 0) return { quotes: state.quotes.slice(0, open), command: state.quotes[open].outer };
  if (state.quotes.length >= MAX_QUOTES || !canOpen(text, at)) return state;
  return { ...state, quotes: [...state.quotes, { mark, outer: state.command }] };
}

/** The state after a client name that ends at `end`, and where the scan goes on. */
function afterClient(state: State, text: string, end: number, client: Client): [State, number] {
  // "C:\...\mysql.exe" -uroot: that quote ends the program name, and the command goes on after it.
  const closing = /^\\?["']/.exec(text.slice(end, end + 2))?.[0] ?? "";
  const open = closing ? openAt(state.quotes, closing) : -1;
  const quotes = open >= 0 ? state.quotes.slice(0, open) : state.quotes;
  return [{ quotes, command: { client, depth: quotes.length } }, end + closing.length];
}

/** The password after the option at [at, end), and where the scan goes on, or null when it has none. */
function readPassword(
  text: string,
  at: number,
  end: number,
  spaced: boolean,
  quotes: readonly OpenQuote[],
): { span: Span; after: number } | null {
  let from = end;
  if (/\s/.test(text[from] ?? "\n")) {
    if (!spaced) return null;
    while (text[from] === " " || text[from] === "\t") from += 1;
    if (text[from] === "-") return null; // the next option: this one has no value
  }
  // sh -c "mysql -psecret": a quote that is already open closes the command, it does not open a value.
  const outer = quotes[quotes.length - 1]?.mark;
  const quoted = outer && text.startsWith(outer, from) ? null : readValueQuoted(text, from);
  if (quoted) return quoted;
  // "-pmy secret": the whole argument stands in quotes.
  const lead = /[ \t](\\?["'])$/.exec(text.slice(Math.max(0, at - 3), at))?.[1];
  const whole = lead ? readValueQuoted(text, at - lead.length) : null;
  const span: Span | null = whole ? [from, whole.span[1]] : readBare(text, from, true);
  return span && { span, after: span[1] };
}

function passwordSpans(text: string, placeholder: string): Span[] {
  const re = new RegExp(TOKEN_RE.source, "gi");
  const spans: Span[] = [];
  let state = START;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const token = m.groups ?? {};
    if (token.continued) continue;
    if (token.lineEnd) state = START;
    else if (token.clauseEnd) state = afterClause(state);
    else if (token.quote) state = afterQuote(state, text, m.index, token.quote);
    else if (token.flag) {
      const client = state.command?.client;
      if (!client || token.flag !== client.flag) continue;
      const found = readPassword(text, m.index, re.lastIndex, client.spaced, state.quotes);
      if (!found || found.span[1] <= found.span[0] || text.startsWith(placeholder, found.span[0])) continue;
      spans.push(found.span);
      re.lastIndex = found.after;
    } else {
      const client = CLIENTS.find((_c, i) => token[`client${i}`]);
      if (client) [state, re.lastIndex] = afterClient(state, text, re.lastIndex, client);
    }
  }
  return spans;
}

/** Redact the password a database client gets after its short option; the option and quotes stay. */
export function redactDbClientPasswords(text: string, placeholder: string): string {
  if (!ANY_CLIENT.test(text)) return text;
  let out = "";
  let last = 0;
  for (const [start, end] of passwordSpans(text, placeholder)) {
    out += text.slice(last, start) + placeholder;
    last = end;
  }
  return out + text.slice(last);
}
