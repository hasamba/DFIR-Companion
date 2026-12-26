// PowerShell transcripts (#3694): detection and the line model, shared by the two input shapes.
//
// A transcript (`Start-Transcript`, or the "Turn on PowerShell Transcription" policy) is a text file,
// `PowerShell_transcript.<host>.<random>.<yyyyMMddHHmmss>.txt`, made of header blocks and commands:
//
//   **********************
//   Windows PowerShell transcript start
//   Start time: 20990102030405
//   Username: CONTOSO\alice
//   RunAs User: CONTOSO\alice
//   Machine: WS01 (Microsoft Windows NT 10.0.19045.0)
//   Host Application: powershell.exe -NoProfile
//   Process ID: 4242
//   …
//   **********************
//   **********************
//   Command start time: 20990102030406
//   **********************
//   PS C:\Users\alice> whoami
//   contoso\alice
//
// It arrives two ways:
//  - the file itself (ORDERED): read in sequence, so each command gets its own `Command start time`
//    and its `>>` continuation lines, and each header block starts a new session;
//  - a Log Analytics custom table (`PSTranscript_CL`; the name varies), one ROW per LINE with
//    `Computer`, `FilePath`, `RawData` and `TimeGenerated` (UNORDERED): the collector does not keep
//    line order — rows that share a TimeGenerated second arrive shuffled — so a line cannot be paired
//    with the one before it. Each prompt line is a command at its own row's time, and a header field
//    is used only when the whole file agrees on ONE value for it.

import { GroupPolicyPasswordScan, type GroupPolicyPasswords } from "./groupPolicyPassword.js";
import { PrivateKeyTextScan, printedSecrets, type PrintedSecret } from "./printedSecrets.js";
import { SavedPasswordScan, type SavedPasswordFolder } from "./savedPasswordListing.js";
import { getCI, isObject, str } from "./siemImport.js";

type Row = Record<string, unknown>;

export interface TranscriptHeader {
  user?: string;
  runAs?: string;
  machine?: string;
  hostApplication?: string;
  processId?: string;
}

export interface TranscriptCommand {
  command: string;
  /** ISO time, "" when none is known. */
  timestamp: string;
  /** The value as written: a transcript `yyyyMMddHHmmss`, or the row's TimeGenerated. */
  observed: string;
  /** True for a transcript's own clock: the host's local time, read as UTC (no zone is written). */
  localClock: boolean;
  /** Position of the command in its transcript, for the record locator. */
  index: number;
  /** The header of the session the command ran in (unordered rows: the fields the file agrees on). */
  header: TranscriptHeader;
}

export interface TranscriptSession {
  hostApplication: string;
  timestamp: string;
  observed: string;
  localClock: boolean;
  header: TranscriptHeader;
}

/** Where one output line stands. */
interface OutputPlace {
  /** The line's own time, not the transcript's first output. */
  timestamp: string;
  observed: string;
  /** The session it was printed in; absent for unordered rows. */
  header?: TranscriptHeader;
}

/** A secret one output line shows (#4162), or several for a key printed as text: kind and id, never the value. */
export interface TranscriptSecret extends PrintedSecret, OutputPlace {}

/** The saved-password files the output lists (#4185), at the place of the first one. */
export interface TranscriptSavedPasswords extends OutputPlace {
  folders: SavedPasswordFolder[];
}

/** The Group Policy password files and values the output shows (#4187), at the place of the first one. */
export interface TranscriptGroupPolicy extends OutputPlace, GroupPolicyPasswords {}

/**
 * What the transcript recorded besides commands and headers: command output and the engine's error
 * records. In a Log Analytics export it cannot be tied to the command that printed it, so it is kept
 * per transcript, distinct lines in first-seen order.
 */
export interface TranscriptOutput {
  lines: string[];
  /** Distinct lines past OUTPUT_LINES_CAP, not kept. */
  omitted: number;
  /** The secrets on every distinct line, also on those not kept. */
  secrets: TranscriptSecret[];
  /** From every line too; null when none lists such a file. */
  savedPasswords: TranscriptSavedPasswords | null;
  /** From every line too; null when none shows such a file or value. */
  groupPolicy: TranscriptGroupPolicy | null;
  timestamp: string;
  observed: string;
  localClock: boolean;
}

/** One transcript file, rebuilt: who ran it where, its commands, launches and output. */
export interface Transcript {
  file: string;
  host: string;
  header: TranscriptHeader;
  commands: TranscriptCommand[];
  sessions: TranscriptSession[];
  output: TranscriptOutput | null;
}

const BOM = /^\uFEFF/;
const SEPARATOR = /^\*{10,}\s*$/;
const START_LINE = /^(?:Windows )?PowerShell transcript start\s*$/i;
const HEADER_LINE = /^(Username|RunAs User|Machine|Host Application|Process ID|Start time):[ \t]?(.*)$/;
const COMMAND_START = /^Command start time:\s*(\d{14})\s*$/;
// Structure the engine writes around sessions — never output. The header keys beyond HEADER_LINE's
// are the version lines every header block carries.
const STRUCTURE =
  /^(?:(?:Windows )?PowerShell transcript end|End time: \d{14}|(?:Configuration Name|PSVersion|PSEdition|PSCompatibleVersions|BuildVersion|CLRVersion|WSManStackVersion|PSRemotingProtocolVersion|SerializationVersion|OS):.*)$/i;
// An engine error record: written behind a prompt, but it is output, not a command.
const ERROR_RECORD = /^(?:TerminatingError|NonTerminatingError)\(/;
// The prompt: `PS>` (non-interactive), `PS C:\path>` (interactive), `[server]: PS C:\>` (remoting).
const PROMPT = /^(?:\[[^\]\r\n]{1,255}\]: )?PS(?: [^>\r\n]{0,1024})?>[ \t]?(.*)$/;
const CONTINUATION = /^>>[ \t]?(.*)$/;
// Lines the host writes itself on every `-Command` run; never something a person typed.
const HOST_NOISE = new Set(["$global:?", 'CommandInvocation(Out-String): "Out-String"']);
const TRANSCRIPT_NAME = /^(?:\d+_)?PowerShell_transcript\.([^.\\/]+)\.[^\\/]*\.txt$/i;
const DETECT_LINES = 40;

/** The base name of a Windows or POSIX path. */
function baseName(p: string): string {
  return p.split(/[\\/]/).pop() ?? p;
}

/** True when a path or file name is a transcript file (`PowerShell_transcript.<host>.….txt`). */
export function isTranscriptFileName(path: string): boolean {
  return TRANSCRIPT_NAME.test(baseName(path.trim()));
}

/** The host a transcript file name carries, "" when the name is not one. */
export function hostFromTranscriptName(path: string): string {
  return TRANSCRIPT_NAME.exec(baseName(path.trim()))?.[1] ?? "";
}

/** A Log Analytics transcript row: one line in `RawData`, and the transcript file in `FilePath`. */
export function isTranscriptRow(row: Row): boolean {
  return typeof getCI(row, "RawData") === "string" && isTranscriptFileName(str(getCI(row, "FilePath")));
}

/** Detection signature for a JSON sample row (importDetect). */
export function looksLikePsTranscriptRow(sample: Row): boolean {
  return isObject(sample) && isTranscriptRow(sample);
}

/** Detection signature for a transcript file: a separator and the start line in its first lines. */
export function looksLikePsTranscriptText(text: string): boolean {
  const head = text.replace(BOM, "").split(/\r\n|\r|\n/, DETECT_LINES);
  return head.some((l) => SEPARATOR.test(l.trim())) && head.some((l) => START_LINE.test(l.trim()));
}

/** `yyyyMMddHHmmss` → ISO UTC; "" when it is not a real date. */
export function transcriptTime(stamp: string): string {
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$/.exec(stamp.trim());
  if (!m) return "";
  const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) || d.toISOString().slice(0, 19) !== iso.slice(0, 19) ? "" : iso;
}

type PromptLine = { kind: "command"; text: string } | { kind: "output"; text: string } | { kind: "noise" };

/** A prompt line's reading, or null when the line is not a prompt. */
function promptLine(line: string): PromptLine | null {
  const m = PROMPT.exec(line);
  if (!m) return null;
  const text = m[1].trim();
  if (!text || HOST_NOISE.has(text)) return { kind: "noise" };
  return ERROR_RECORD.test(text) ? { kind: "output", text } : { kind: "command", text };
}

const OUTPUT_LINES_CAP = 2000;

/**
 * Collects distinct output lines, first-seen order, with the time of the first one. Each distinct line is
 * read for secrets and Group Policy passwords HERE, before any limit: past this point lines are dropped, cut and lose their own time.
 * A listing of saved-password files is read here too, repeated lines included: a folder that is printed
 * again is the heading of the names below it. So is a private key (#4254): every key of one type has the
 * same first line.
 */
class OutputSink {
  private readonly seen = new Set<string>();
  private readonly over = new Set<string>();
  private readonly secrets: TranscriptSecret[] = [];
  private readonly privateKeys = new PrivateKeyTextScan<OutputPlace>();
  private readonly savedPasswords = new SavedPasswordScan();
  private firstListed: OutputPlace | null = null;
  private readonly groupPolicy = new GroupPolicyPasswordScan();
  private firstGroupPolicy: OutputPlace | null = null;
  private first: { time: string; observed: string } | null = null;
  constructor(private readonly localClock: boolean) {}
  add(line: string, time: string, observed: string, header?: TranscriptHeader): void {
    const l = line.trimEnd();
    if (!l.trim()) return;
    const place = () => ({ timestamp: time, observed, ...(header ? { header: { ...header } } : {}) });
    this.secrets.push(...this.privateKeys.read(l, place));
    if (this.savedPasswords.read(l)) this.firstListed ??= place();
    if (this.seen.has(l) || this.over.has(l)) return;
    for (const secret of printedSecrets(l)) this.secrets.push({ ...secret, ...place() });
    if (this.groupPolicy.read(l)) this.firstGroupPolicy ??= place();
    if (this.seen.size >= OUTPUT_LINES_CAP) {
      if (this.over.size < OUTPUT_LINES_CAP * 10) this.over.add(l); // counted, bounded
      return;
    }
    this.seen.add(l);
    this.first ??= { time, observed };
  }
  /** A new command or session: what it prints is not more of the key above it. */
  endKey(): void {
    this.secrets.push(...this.privateKeys.end());
  }
  result(): TranscriptOutput | null {
    if (!this.first) return null;
    this.endKey();
    return {
      lines: [...this.seen],
      omitted: this.over.size,
      secrets: this.secrets,
      savedPasswords: this.firstListed
        ? { ...this.firstListed, folders: this.savedPasswords.folders() }
        : null,
      groupPolicy: this.firstGroupPolicy ? { ...this.firstGroupPolicy, ...this.groupPolicy.result() } : null,
      timestamp: this.first.time,
      observed: this.first.observed,
      localClock: this.localClock,
    };
  }
}

function setHeaderField(h: TranscriptHeader, key: string, value: string): void {
  const v = value.trim();
  if (!v) return;
  if (key === "Username") h.user = v;
  else if (key === "RunAs User") h.runAs = v;
  else if (key === "Machine") h.machine = v.replace(/\s*\(.*$/, "").trim() || v;
  else if (key === "Host Application") h.hostApplication = v;
  else if (key === "Process ID") h.processId = v;
}

// ───────────────────────────── ORDERED: a transcript file ─────────────────────────────

interface OrderedState {
  header: TranscriptHeader;
  inHeader: boolean;
  sessionStart: string;
  pendingTime: string;
  open: TranscriptCommand | null;
  output: OutputSink;
  /** The time of the latest command (or session start), for the output that follows it. */
  lastTime: string;
  /** True after a host-noise prompt: what follows (`True` after `$global:?`) is its output. */
  muted: boolean;
}

function closeHeader(t: Transcript, s: OrderedState): void {
  s.inHeader = false;
  const app = s.header.hostApplication;
  const time = transcriptTime(s.sessionStart);
  if (app)
    t.sessions.push({
      hostApplication: app,
      timestamp: time,
      observed: s.sessionStart,
      localClock: true,
      header: { ...s.header },
    });
  if (!t.header.machine && s.header.machine) t.header = { ...s.header };
}

function orderedLine(t: Transcript, s: OrderedState, line: string): void {
  const trimmed = line.trim();
  if (START_LINE.test(trimmed)) {
    s.output.endKey();
    s.header = {};
    s.inHeader = true;
    s.sessionStart = "";
    s.open = null;
    return;
  }
  if (s.inHeader) {
    const h = HEADER_LINE.exec(trimmed);
    if (h) {
      if (h[1] === "Start time") s.sessionStart = s.lastTime = h[2].trim();
      else setHeaderField(s.header, h[1], h[2]);
    } else if (SEPARATOR.test(trimmed)) closeHeader(t, s);
    return;
  }
  if (SEPARATOR.test(trimmed) || STRUCTURE.test(trimmed)) {
    s.open = null;
    s.muted = false;
    return;
  }
  const start = COMMAND_START.exec(trimmed);
  if (start) {
    s.pendingTime = start[1];
    s.open = null;
    return;
  }
  const cont = s.open ? CONTINUATION.exec(line) : null;
  if (s.open && cont) {
    s.open.command = `${s.open.command}\n${cont[1]}`;
    return;
  }
  const p = promptLine(line);
  if (p?.kind !== "command") {
    if (p) s.pendingTime = ""; // host noise or an error record used this command's start time
    if (p?.kind === "noise") s.muted = true;
    else if (!s.muted || p) s.output.add(p?.text ?? line, transcriptTime(s.lastTime), s.lastTime, s.header);
    s.open = null; // output ends a command's continuation lines
    return;
  }
  s.output.endKey();
  const observed = s.pendingTime || s.sessionStart;
  s.lastTime = observed;
  s.muted = false;
  s.open = {
    command: p.text,
    timestamp: transcriptTime(observed),
    observed,
    localClock: true,
    index: t.commands.length,
    header: { ...s.header },
  };
  t.commands.push(s.open);
  s.pendingTime = "";
  if (!t.header.machine && s.header.machine) t.header = { ...s.header };
}

/** Rebuild one transcript file read in order. `filename` may carry an import sequence prefix. */
export function parseTranscriptText(text: string, filename: string): Transcript {
  const t: Transcript = {
    file: baseName(filename).replace(/^\d+_/, ""),
    host: "",
    header: {},
    commands: [],
    sessions: [],
    output: null,
  };
  const s: OrderedState = {
    header: {},
    inHeader: false,
    sessionStart: "",
    pendingTime: "",
    open: null,
    output: new OutputSink(true),
    lastTime: "",
    muted: false,
  };
  for (const raw of text.replace(BOM, "").split(/\r\n|\r|\n/)) orderedLine(t, s, raw.replace(BOM, ""));
  if (s.inHeader) closeHeader(t, s);
  return { ...t, host: t.header.machine || hostFromTranscriptName(filename), output: s.output.result() };
}

// ───────────────────────────── UNORDERED: Log Analytics rows ─────────────────────────────

interface RowLine {
  text: string;
  time: string;
  observed: string;
}

interface RowGroup {
  file: string;
  host: string;
  lines: RowLine[];
}

/** One value per field the whole file agrees on; a field with two values is left out. */
function agreedHeader(values: Map<string, Set<string>>): TranscriptHeader {
  const h: TranscriptHeader = {};
  for (const [key, set] of values) if (set.size === 1) setHeaderField(h, key, [...set][0]);
  return h;
}

function unorderedTranscript(g: RowGroup): Transcript {
  const values = new Map<string, Set<string>>();
  const launches = new Map<string, RowLine>(); // Host Application → its earliest row
  const typed: { command: string; line: RowLine }[] = [];
  const output = new OutputSink(false);
  for (const line of g.lines) {
    const text = line.text.replace(BOM, "");
    const trimmed = text.trim();
    const h = HEADER_LINE.exec(trimmed);
    if (h) {
      const v = h[2].trim();
      if (v && h[1] !== "Start time") values.set(h[1], (values.get(h[1]) ?? new Set()).add(v));
      const first = h[1] === "Host Application" && v ? launches.get(v) : undefined;
      if (h[1] === "Host Application" && v && (!first || line.time < first.time)) launches.set(v, line);
      continue;
    }
    if (
      SEPARATOR.test(trimmed) ||
      START_LINE.test(trimmed) ||
      STRUCTURE.test(trimmed) ||
      COMMAND_START.test(trimmed)
    )
      continue;
    const p = promptLine(text);
    if (p?.kind === "command") typed.push({ command: p.text, line });
    else if (p?.kind !== "noise") output.add(p?.text ?? text, line.time, line.observed);
  }
  const header = agreedHeader(values);
  const commands = typed.map(({ command, line }, index) => ({
    command,
    timestamp: line.time,
    observed: line.observed,
    localClock: false,
    index,
    header,
  }));
  const sessions = [...launches].map(([app, row]) => ({
    hostApplication: app,
    timestamp: row.time,
    observed: row.observed,
    localClock: false,
    header: { ...header, hostApplication: app },
  }));
  return {
    file: g.file,
    host: g.host || header.machine || hostFromTranscriptName(g.file),
    header,
    commands,
    sessions,
    output: output.result(),
  };
}

/** The time of a row: TimeGenerated, normalized to ISO; "" when it does not parse. */
function rowTime(raw: string): string {
  const d = new Date(raw);
  return raw && !Number.isNaN(d.getTime()) ? d.toISOString() : "";
}

/**
 * Rebuild every transcript in a Log Analytics export: rows grouped by Computer + FilePath, each group
 * sorted by TimeGenerated (stable, so ties keep their arrival order). Rows that are not transcript
 * rows are counted, never guessed at.
 */
export function parseTranscriptRows(records: readonly unknown[]): {
  transcripts: Transcript[];
  skipped: number;
} {
  const groups = new Map<string, RowGroup>();
  let skipped = 0;
  for (const rec of records) {
    if (!isObject(rec) || !isTranscriptRow(rec)) {
      skipped++;
      continue;
    }
    const file = str(getCI(rec, "FilePath")).trim();
    const host = str(getCI(rec, "Computer")).trim();
    const key = `${host}\u0000${file}`;
    const observed = str(getCI(rec, "TimeGenerated")).trim();
    const group = groups.get(key) ?? { file, host, lines: [] };
    group.lines.push({ text: str(getCI(rec, "RawData")), time: rowTime(observed), observed });
    groups.set(key, group);
  }
  const transcripts = [...groups.values()].map((g) =>
    unorderedTranscript({
      ...g,
      lines: [...g.lines].sort((a, b) => (a.time < b.time ? -1 : a.time > b.time ? 1 : 0)),
    }),
  );
  return { transcripts, skipped };
}
