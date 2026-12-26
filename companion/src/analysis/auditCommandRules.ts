// How the audit mapper (auditdImport.ts) reads a hex value, and which ordinary records it does not
// raise (#4164). Raw auditd, the Azure Syslog table and Elastic documents share that mapper, so one
// record gets one text and one grade whichever way it came.

import type { Severity } from "./stateTypes.js";

const HEX_RE = /^[0-9A-Fa-f]+$/;
const DECIMAL_RE = /^\d+$/;
// A control character other than NUL (between arguments), tab and line break: not text.
const CONTROL_RE = /[\u0001-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
// What makes the kernel write a value as hex: a space or lower, a quote, or a non-ASCII byte.
const NEEDED_ENCODING_RE = /[\u0000\s"]|[^\u0000-\u007f]/;

/**
 * A value the kernel wrote as hex, as text on one line; any other value unchanged. The kernel encodes
 * only text that holds a space, a quote or a special character, so `2049` is a port and a 40-digit
 * hash is a hash: neither decodes to such text.
 */
export function decodeAuditHex(value: string): string {
  return decodeHex(value, /\s+/g);
}

/** The same with its line breaks kept: a command ends at one, and only a grading rule reads this (#4288). */
export function decodeAuditHexLines(value: string): string {
  return decodeHex(value, /[^\S\n]+/g);
}

function decodeHex(value: string, space: RegExp): string {
  if (value.length < 2 || value.length % 2 !== 0) return value;
  if (!HEX_RE.test(value) || DECIMAL_RE.test(value)) return value;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.from(value, "hex"));
  } catch {
    return value; // not UTF-8, so not text
  }
  if (CONTROL_RE.test(text) || !NEEDED_ENCODING_RE.test(text)) return value;
  return text.replaceAll("\0", " ").replaceAll("\r\n", "\n").replace(space, " ").trim() || value;
}

/** The keys of a rule that has several: the kernel joins them with byte 0x01 and writes the result as hex. */
export function decodeAuditKey(value: string): string {
  if (value.length % 2 !== 0 || !HEX_RE.test(value)) return value;
  const parts = Buffer.from(value, "hex").toString("utf8").split("\u0001");
  return parts.length > 1 && parts.every((p) => /^[^\u0000-\u001f\u007f\ufffd]+$/.test(p))
    ? parts.join(",")
    : value;
}

// The last name counts, because the text can hold the name too. One \s: \s+ is slow on a long run of spaces.
const COMMAND_END = [/^(.*)"(?=\s+redactors=)/s, /^(.*)"(?=\s+containerid=)/s];
const TITLE_END = [/^(.*)(?=\sredactors=)/s, /^(.*)(?=\scontainerid=)/s];

/** The text of a collector record, the field it came from, and the record without it. */
export interface CollectorCommand {
  field: "cmdline" | "proctitle" | "cmd";
  text: string;
  rest: string;
}

/**
 * The command of an Azure Linux collector (AUOMS) record, or its process title when it has no command;
 * null when it has neither. The collector does not escape the command's own quotes and writes the title
 * without any, so a quote does not show where the text ends (#4207, #4219). It writes `redactors=`
 * straight after the text, and `containerid=` there in versions from before command redaction: the end
 * is the last place with that name after it. With neither, the record stops inside or right after the
 * text, so all of it counts. Read the other fields from `rest`: words of the text are not fields.
 */
export function collectorCommand(type: string, body: string): CollectorCommand | null {
  if (type === "USER_CMD") return collectorSudoCommand(body);
  // A raw PROCTITLE record has a field of the same name, in quotes or hex: another layout.
  const start = (type.startsWith("AUOMS_") ? /\s(?:cmdline="|proctitle=)/ : /\scmdline="/).exec(body);
  if (!start) return null;
  const isTitle = start[0].includes("proctitle");
  const value = body.slice(start.index + start[0].length);
  const closed = (isTitle ? TITLE_END : COMMAND_END).map((end) => end.exec(value)).find(Boolean);
  const raw = closed ? closed[1] : value.trimEnd();
  // A title that is one quoted argument is the only one in quotes.
  const text = isTitle ? raw.trim().replace(/^"([^"]*)"$/, "$1") : closed ? raw : raw.replace(/"$/, "");
  const rest = body.slice(0, start.index) + (closed ? value.slice(closed[0].length) : "");
  return { field: isTitle ? "proctitle" : "cmdline", text, rest };
}

/**
 * The command of a collector sudo record (#4238), whose quotes are not escaped either. A raw record has
 * no `redactors=`: it writes such a command as hex, and other fields follow it, so it is left alone.
 */
function collectorSudoCommand(body: string): CollectorCommand | null {
  const start = /\scmd="/.exec(body);
  if (!start) return null;
  const value = body.slice(start.index + start[0].length);
  const closed = COMMAND_END[0].exec(value);
  if (!closed) return null;
  const rest = body.slice(0, start.index) + value.slice(closed[0].length);
  return { field: "cmd", text: closed[1], rest };
}

// The calls that start a program: by name, on x86-64 and on ARM64.
const START_CALLS = new Set(["execve", "execveat", "59", "322", "221", "281"]);
// A caller that searches PATH tries one name in each of these folders and leaves a record for each.
const SYSTEM_FOLDER_RE = /^\/(?:(?:usr\/)?(?:local\/)?s?bin|usr\/(?:local\/)?games|snap\/bin)\/(?=[^/]+$)/;

/**
 * The program that a failed start could not run, on one line, or "" (#4238). A system program folder is
 * left out, so a search through those folders is one counted row. A record with a command of its own
 * already shows what failed.
 */
export function failedStartTarget(
  fields: Readonly<Record<string, string>>,
  argv: readonly string[],
  path = fields["name"] ?? "",
): string {
  if (argv.length || fields["cmdline"] !== undefined || path === "(null)") return "";
  if (fields["success"] !== "no" || !START_CALLS.has(fields["syscall"] ?? "")) return "";
  return path.replace(/\s+/g, " ").trim().replace(SYSTEM_FOLDER_RE, "");
}

/** True for a key a person gave a rule: the Azure collector adds its own to every rule it loads (#4238). */
export function hasWatchKey(type: string, key: string): boolean {
  const keys = type.startsWith("AUOMS_") ? key.split(",").filter((k) => k !== "auoms") : [key];
  return keys.some((k) => k !== "" && k !== "(null)");
}

const SHELL_EXE_RE = /^\/(?:usr\/)?bin\/(?:sh|dash|bash|run-parts)$/;
const FOLDER = "/etc/cron\\.(?:hourly|daily|weekly|monthly|yearly)";
const JOB_NAME = "[\\w.-]+";
const RUN_PARTS = `(?:/usr)?(?:/bin/)?run-parts (?:--report )?${FOLDER}`; // Red Hat has no --report
const NICE_RUN_PARTS = `(?:(?:/usr)?/bin/)?nice ${RUN_PARTS}`; // Red Hat's anacron
const SHELL = "(?:/usr)?(?:/bin/)?(?:sh|dash|bash)";
// Whole commands only: cron's and anacron's own lines from the system crontabs, the Red Hat run-parts
// script at its own path, and one job file.
const CRON_HOUSEKEEPING_RES = [
  new RegExp(`^(?:${SHELL} -c )?(?:cd / && )?${RUN_PARTS}$`),
  new RegExp(`^${SHELL} -c ${NICE_RUN_PARTS}$`),
  new RegExp(
    `^(?:${SHELL} -c )?test -x /usr/sbin/anacron \\|\\| (?:\\( ?cd / && ${RUN_PARTS} ?\\)|\\{ cd / && ${RUN_PARTS} ?; \\})$`,
  ),
  new RegExp(`^${SHELL} (?:/usr)?/bin/run-parts ${FOLDER}$`),
  new RegExp(`^${SHELL} (?:-e )?${FOLDER}/${JOB_NAME}$`),
];
const NICE_EXE_RE = /^\/(?:usr\/)?bin\/nice$/;
const NICE_RUN_PARTS_RE = new RegExp(`^${NICE_RUN_PARTS}$`);

// The programs the Red Hat run-parts script starts for every job (#4184), with the whole text its
// present and older versions give them. Each counts only when its own program is the one that ran.
const RUN_PARTS_HELPERS: readonly { exe: RegExp; command: RegExp }[] = [
  { exe: /^\/(?:usr\/)?bin\/basename$/, command: new RegExp(`^basename ${FOLDER}/${JOB_NAME}$`) },
  {
    exe: /^\/(?:usr\/)?bin\/logger$/,
    command: new RegExp(
      `^logger (?:-i )?-p cron\\.notice -t run-parts(?:(?:\\[\\d+\\])? \\(${FOLDER}\\)|\\(${FOLDER}\\)(?:\\[\\d+\\])?) (?:starting|finished) ${JOB_NAME}$`,
    ),
  },
  { exe: /^\/(?:usr\/)?bin\/sed$/, command: new RegExp(`^sed 1i\\\\ ${FOLDER}/${JOB_NAME}:\\\\$`) },
  {
    exe: /^\/(?:usr\/)?bin\/g?awk$/, // awk is a link to gawk there
    command: new RegExp(
      `^awk -v progname=${FOLDER}/${JOB_NAME} progname \\{ print progname ":(?:\\\\n| )" progname=""; \\} \\{ print; \\}$`,
    ),
  },
];

// The Azure Linux collector (AUOMS) quotes each argument that needs it: "..." for a space or a shell
// character, $'...' for a line break or tab, written \n and \t (#4197). An argument with an escaped
// quote keeps its quotes, so it matches nothing and the command is not taken for housekeeping.
const COLLECTOR_QUOTED_RE = /(?<=^|\s)(?:"([^"\\]*)"|\$'((?:[^'\\]|\\[^'])*)')(?=\s|$)/g;

/** The command without the collector's quotes, for the comparison below only: a row shows the record. */
function withoutCollectorQuotes(commandLine: string): string {
  return commandLine.replace(
    COLLECTOR_QUOTED_RE,
    (_whole, plain: string | undefined, escaped: string | undefined) =>
      plain ?? (escaped ?? "").replace(/\\[nt]/g, " "),
  );
}

// A collector argument that holds a line break or a tab: $'…', with `\'` for a quote.
const COLLECTOR_SCRIPT_RE = /(?<=^|\s)\$'((?:[^'\\]|\\[^])*)'(?=\s|$)/g;

/**
 * The command of a collector record as the command rules read it (#4289): each $'…' argument as the
 * text it stands for, so that a command on a later line is read. Outside $'…' nothing changes, so a
 * backslash before an `n` in a Windows path is no line break. A row shows the record, not this text.
 */
export function collectorScriptText(commandLine: string): string {
  return commandLine.replace(COLLECTOR_SCRIPT_RE, (_whole, body: string) =>
    body.replace(/\\([\\nt'])/g, (_escape, c: string) => (c === "n" ? "\n" : c === "t" ? " " : c)),
  );
}

/**
 * The same script on one line, its lines joined as a person would write them: `; ` between commands,
 * a space after a line that ends with a pipe, `&&` or a backslash. A rule that reads across spaces
 * then does not read across two commands.
 */
export function scriptOnOneLine(script: string): string {
  const lines = script
    .replace(/\\\r?\n/g, " ")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
  return lines
    .map((line, i) => (i === lines.length - 1 ? line : `${line}${/(?:\||&&)$/.test(line) ? " " : "; "}`))
    .join("");
}

/** True for cron running its own periodic folders: the whole command, by the system's own programs. */
export function isCronHousekeeping(exe: string, commandLine: string): boolean {
  const command = withoutCollectorQuotes(commandLine).replace(/\s+/g, " ").trim();
  if (!exe || SHELL_EXE_RE.test(exe)) return CRON_HOUSEKEEPING_RES.some((re) => re.test(command));
  if (NICE_EXE_RE.test(exe)) return NICE_RUN_PARTS_RE.test(command);
  return RUN_PARTS_HELPERS.some((helper) => helper.exe.test(exe) && helper.command.test(command));
}

/**
 * Scheduled or start-up persistence in a command line. `systemctl start` alone only starts a unit now;
 * it counts when the same command also enables one.
 */
export const PERSISTENCE_COMMAND_RE =
  /\bcrontab\b|\/etc\/cron|systemctl\s+(?:enable\b|start\b(?=[\s\S]*(?:\benable\b|--now\b)))/i;

export interface AuditTypeDef {
  label: string;
  severity: Severity;
  mitre?: string[];
}

// The programs that put a container's interface on a bridge, at the paths they are installed to.
const CONTAINER_NETWORK_EXE_RE =
  /^\/(?:(?:usr\/)?(?:local\/)?s?bin|opt\/cni\/bin|usr\/lib(?:exec)?\/cni|var\/lib\/rancher\/.*)\/(?:cni|bridge|dockerd|containerd)$/;
const CONTAINER_DEVICE_RE = /^veth[\w.-]*$/;

/**
 * The definition of a record that its type's own definition describes wrongly, or undefined: one that
 * only looks like its type's threat, or a failed program start. Low, never Info: the row stays on the
 * timeline.
 */
export function calmAuditType(
  type: string,
  fields: Readonly<Record<string, string>>,
): AuditTypeDef | undefined {
  // With no command of its own, the record describes only the program that made the attempt (#4219).
  if (type === "AUOMS_EXECVE" && fields["success"] === "no" && fields["cmdline"] === undefined)
    return { label: "Program failed to start another program", severity: "Low" };
  if (
    type === "AVC" &&
    fields["apparmor"] === "STATUS" &&
    /^profile_(?:load|replace)$/.test(fields["operation"] ?? "")
  )
    return { label: "AppArmor profile loaded", severity: "Low" };
  if (
    type === "ANOM_PROMISCUOUS" &&
    CONTAINER_DEVICE_RE.test(fields["dev"] ?? "") &&
    CONTAINER_NETWORK_EXE_RE.test(fields["exe"] ?? "")
  )
    return { label: "Container network interface entered promiscuous mode", severity: "Low" };
  return undefined;
}

// ── Numbers that change on each run (#4183) ──
//
// Two commands that share a row lose the second one's text, so every number counts as part of the
// command unless it stands in a place listed here. A place missed costs an extra visible row; a wrong
// one hides a target. Only whole numbers of three or more digits are ignored.

const ANY = /\b\d{3,}\b/g;
const PROC_PID_RE = /(?<=\/proc\/)\d{3,}\b/g;
// run-parts[4410], and the older run-parts(/etc/cron.daily)[4410]
const TAG_PID_RE = /(?<=(?:[A-Za-z]|run-parts\(\/etc\/cron\.[a-z]+\))\[)\d{3,}(?=\])/g;
const LONG_PID_OPTION_RE = /(?<=--pid[ =])\d{3,}\b/g; // tail --pid=4410
const ANSIBLE_FOLDER_RE = /ansible-tmp-[\d.-]+/g;
// Epoch time in seconds or milliseconds, but not an address written as one number in a URL.
const EPOCH_RE = /(?<![\w.]|\/\/)1[4-9]\d{8}(?:\d{3})?(?!\w)/g;

const TEMP_NAME_RE = /\/(?:tmp|dev\/shm)\/[^\s"'`;|&<>(),:]+/g;
// Not a CVE number, and not a name that starts with the number: `/tmp/50383.py` is a saved exploit.
const TEMP_NUMBER_RE = /(?<!\/|cve[-_]?\d{4}-)\b\d{5,}\b/gi;
const TEMP_SUFFIX_RE = /(?<=[A-Za-z]\.)\d{3,}$/; // the shell's name.$$

const KILL_RE = /(?<![\w.-])kill(?:\s+(?:(?:-s|--signal)[ =]\w+|-{1,2}\w*|\d+)(?![\w.:/-]))+/g;

// `-p` is a port for ssh and nmap, so only the options of a program that takes a process id are read, up
// to the first other word. That word can be a program it starts (`strace ssh -p 2222`), or the next line
// of a script, because the line breaks are already spaces here.
const pidOptions = (program: string, withValue: string, pid: string) => ({
  options: new RegExp(
    `(?<![\\w.-])${program}(?:\\s+${withValue}\\s+[^\\s;|&()-][^\\s;|&()]*` +
      `|\\s+-[^\\s;|&()]+(?:\\s+[\\d,]+(?![^\\s;|&()<>"'\`]))?)*`,
    "g",
  ),
  pid: new RegExp(`(?<=\\s${pid}[ =])\\d{3,}(?:,\\d{3,})*\\b`, "g"),
});
const PID_OPTIONS = [
  pidOptions("ps", "-[A-Za-z]*[oOCuUgGt]", "(?:-[A-Za-z]*p|--ppid)"),
  pidOptions("lsof", "-[A-Za-z]*[ucd]", "-[A-Za-z]*p"),
  pidOptions("strace", "-[abeEIoOPsSuUX]", "-[A-Za-z]*p"),
  pidOptions("gdb", "--?(?:ex|iex|x)", "-p"),
  pidOptions("nsenter", "-[SG]", "(?:-t|--target)"),
];

/** The command with `#` for each number that changes on every run. Call it before lower-casing. */
export function foldRunNumbers(command: string): string {
  const fold = (text: string): string => text.replace(ANY, "#");
  const placed = command
    .replace(PROC_PID_RE, "#")
    .replace(TAG_PID_RE, "#")
    .replace(LONG_PID_OPTION_RE, "#")
    .replace(ANSIBLE_FOLDER_RE, fold)
    .replace(TEMP_NAME_RE, (name) => name.replace(TEMP_NUMBER_RE, "#").replace(TEMP_SUFFIX_RE, "#"))
    .replace(EPOCH_RE, "#")
    .replace(KILL_RE, fold);
  return PID_OPTIONS.reduce(
    (text, { options, pid }) => text.replace(options, (part) => part.replace(pid, fold)),
    placed,
  );
}
