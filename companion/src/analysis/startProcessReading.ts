// Reads PowerShell's `Start-Process` and returns the command that Windows then runs (#4226).
//
//   Start-Process wbadmin -ArgumentList 'delete','catalog','-quiet'   ->   wbadmin.exe delete catalog -quiet
//
// The program and its arguments stand apart there, in quotes, in a list, over several lines or in the
// other order, so a rule written for the plain command misses the act. commandNormalize.ts gives each
// command from here to the rules as ONE MORE text, tested alone. For matching only: never shown or stored.
//
// It answers only when the text states the command. A program or list built by an expression, a quote
// that is not closed, or a command longer than MAX_COMMAND gives none; the rules still read the text itself.

/** The most characters read for one command, so a crafted text stays cheap. */
const MAX_COMMAND = 2000;
/** The most different commands returned for one text. */
const MAX_COMMANDS = 100;

const MENTIONED = /start-process|saps/i;
// `saps` is the alias. It is also a possible folder name, so no path separator may stand before it.
const NAME = /(?:(?<![\w$.-])Start-Process|(?<![\w$.\\/-])saps)(?=[\s`])/gi;

const BLANK = /(?:[^\S\r\n]|`(?:\r?\n|\s))*/y;
const BLANK_OR_LINE_END = /(?:\s|`(?=\s))*/y;
const OPTION = /-([a-z]\w*)(:?)/iy;
const COMMAND_END = /[\r\n;|&#)}<>]/;
// 'text', "text" and \"text\" (a quote inside a recorded command line). Each stays on one line.
const SINGLE = /'((?:[^'\r\n]|'')*)'/y;
const DOUBLE = /"((?:[^"`\r\n]|`[^\r\n]|"")*)"/y;
const ESCAPED = /\\"((?:[^"\\\r\n]|\\(?!"))*)\\"/y;
const BARE = /(?:[^\s`"'(){},;|&<>\\]|\\(?!")|`\S)+/y;

const GROUP_OPEN = /[@$]?[({]/y;
const BRACKET_OR_QUOTE = /["'(){}]/g;

const SWITCHES = [
  "wait",
  "nonewwindow",
  "nnw",
  "passthru",
  "loaduserprofile",
  "lup",
  "usenewenvironment",
  "verbose",
  "vb",
  "debug",
  "db",
  "whatif",
  "wi",
  "confirm",
  "cf",
];

interface Read<T> {
  value: T;
  end: number;
}

function matchAt(re: RegExp, text: string, at: number): RegExpExecArray | null {
  re.lastIndex = at;
  return re.exec(text);
}

const skip = (re: RegExp, text: string, at: number): number => at + (matchAt(re, text, at)?.[0].length ?? 0);

function readQuoted(text: string, at: number): Read<string> | null {
  const single = matchAt(SINGLE, text, at);
  if (single) return { value: single[1].replace(/''/g, "'"), end: at + single[0].length };
  const double = matchAt(DOUBLE, text, at);
  if (double)
    return { value: double[1].replace(/`(.)|""/g, (_m, c) => c ?? '"'), end: at + double[0].length };
  const escaped = matchAt(ESCAPED, text, at);
  return escaped && { value: escaped[1], end: at + escaped[0].length };
}

function readItem(text: string, at: number): Read<string> | null {
  if (/["']/.test(text[at] ?? "") || text.startsWith('\\"', at)) return readQuoted(text, at);
  const bare = matchAt(BARE, text, at);
  if (!bare) return null;
  const end = at + bare[0].length;
  // `$x.Trim(...)` or `$(...)`: an expression, so the text does not state the value.
  return /[({]/.test(text[end] ?? "") ? null : { value: bare[0].replace(/`(.)/g, "$1"), end };
}

/** `a,b` — a line may end after a comma. */
function readList(text: string, at: number): Read<string[]> | null {
  const value: string[] = [];
  let next = at;
  for (;;) {
    const item = readItem(text, next);
    if (!item) return null;
    value.push(item.value);
    const comma = skip(BLANK, text, item.end);
    if (text[comma] !== ",") return { value, end: item.end };
    next = skip(BLANK_OR_LINE_END, text, comma + 1);
  }
}

/** `@(...)` or `(...)`: lists separated by line ends. Any operator inside gives no answer. */
function readGroup(text: string, open: number): Read<string[]> | null {
  const value: string[] = [];
  let next = skip(BLANK_OR_LINE_END, text, open + 1);
  while (text[next] !== ")") {
    const list = readList(text, next);
    if (!list) return null;
    value.push(...list.value);
    const after = skip(BLANK, text, list.end);
    if (!/[\r\n)]/.test(text[after] ?? "")) return null;
    next = skip(BLANK_OR_LINE_END, text, after);
  }
  return { value, end: next + 1 };
}

function readArguments(text: string, at: number): Read<string[]> | null {
  if (text[at] === "(") return readGroup(text, at);
  return text.startsWith("@(", at) ? readGroup(text, at + 1) : readList(text, at);
}

/** The end of an option value that is of no interest: `Hidden`, `$cred`, `(Get-Credential 'bob')`. */
function skipValue(text: string, at: number): number | null {
  if (!matchAt(GROUP_OPEN, text, at)) return readList(text, at)?.end ?? null;
  let depth = 0;
  let next = at;
  for (;;) {
    BRACKET_OR_QUOTE.lastIndex = next;
    const found = BRACKET_OR_QUOTE.exec(text);
    if (!found) return null;
    next = found.index + 1;
    if (/["']/.test(found[0])) {
      const quoted = readQuoted(text, found.index);
      if (!quoted) return null;
      next = quoted.end;
    } else {
      depth += /[({]/.test(found[0]) ? 1 : -1;
      if (depth === 0) return next;
    }
  }
}

type OptionKind = "program" | "arguments" | "switch" | "other";

// PowerShell takes any beginning of an option name that fits one option only.
function optionKind(written: string): OptionKind {
  const name = written.toLowerCase();
  if ("argumentlist".startsWith(name) || name === "args") return "arguments";
  if ("filepath".startsWith(name) || name === "path" || name === "pspath") return "program";
  const isSwitch = SWITCHES.includes(name) || (name.length > 2 && SWITCHES.some((s) => s.startsWith(name)));
  return isSwitch ? "switch" : "other";
}

/** The program as Windows starts it, or null when only a variable names it. */
function programText(name: string): string | null {
  if (!name.trim() || /^(?:\$\{?[\w:]+\}?$|@)/.test(name)) return null;
  const file = /\.\w{1,4}$/.test(name) ? name : `${name}.exe`;
  return /\s/.test(file) ? `"${file}"` : file;
}

/** The command whose text starts right after the `Start-Process` name. */
function readCommand(text: string): string | null {
  let program: string | null = null;
  let args: string[] | null = null;
  let at = 0;
  while (program === null || args === null) {
    const next = skip(BLANK, text, at);
    // No space since the last value: the closing quote of the text around the command.
    if (next === at || next >= text.length || COMMAND_END.test(text[next])) return null;
    const option = matchAt(OPTION, text, next);
    const kind = option ? optionKind(option[1]) : program === null ? "program" : "arguments";
    const value = option ? skip(BLANK, text, next + option[0].length) : next;
    if (option && kind === "switch" && !option[2]) {
      at = next + option[0].length;
    } else if (kind === "program") {
      const item = readItem(text, value);
      program = item && programText(item.value);
      if (!item || program === null) return null;
      at = item.end;
    } else if (kind === "arguments") {
      const list = readArguments(text, value);
      if (!list) return null;
      args = list.value;
      at = list.end;
    } else {
      const end = skipValue(text, value);
      if (end === null) return null;
      at = end;
    }
  }
  // At the end of a cut text the last value may go on.
  if (at >= MAX_COMMAND) return null;
  const line = args.join(" ").trim();
  return line ? `${program} ${line}` : null;
}

/** Every different command that `text` starts through `Start-Process`, in the order written. */
export function startProcessCommands(text: string): string[] {
  if (!MENTIONED.test(text)) return [];
  const commands = new Set<string>();
  for (const name of text.matchAll(NAME)) {
    const from = name.index + name[0].length;
    const command = readCommand(text.slice(from, from + MAX_COMMAND));
    if (command) commands.add(command);
    if (commands.size >= MAX_COMMANDS) break;
  }
  return [...commands];
}
