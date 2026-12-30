// Deterministic importer for PowerShell transcripts (#3694) — a transcript `.txt` file, or a Log
// Analytics custom table (`PSTranscript_CL`) holding one transcript line per row. The line model and
// the two rebuilds live in psTranscriptParse.ts; this module turns a rebuilt transcript into events.
//
// Two kinds of graded event, each graded on its own text only:
//  - one per COMMAND typed at a prompt, graded exactly as a logged 4104 script block is in
//    siemImport.mapWindows: Info by default (the 4104 table's grade), raised by scriptBlockSignal
//    (strong → High, weak → Medium; discovery techniques tag without raising). The content tagger
//    then runs on these rows at the route seam like on every import (merge → tagger → demote), so an
//    Info command stays in the super-timeline unless a rule grades it up.
//  - one per POWERSHELL LAUNCH (the header's `Host Application`, the full powershell.exe command
//    line), graded by the same signal: this is where `-EncodedCommand`, a hidden window or a
//    download cradle on the command line shows. The launch line is never part of a command's text,
//    so a suspicious launch does not lend its grade to the ordinary commands that followed it.
//
// What the commands PRINTED is kept as Info output rows. A secret among it (#4162: a token, a private
// key, a Kerberos ticket) gets a row of its own, graded by its kind, that names the kind and never the
// value. The output row is not raised for it: it holds up to 12,000 characters, the secret among them.
// For a Kubernetes client key (#4176) that row carries a note, because a tag rule would raise it.
// A listing of the files Windows keeps saved passwords in (#4185) gets one Medium row per transcript, and
// the output rows that name the folder carry a note for the same reason. A Group Policy password, or the
// policy files that can hold one (#4187), get one High row per transcript in the same way.
//
// Not a script-block record: a transcript command is a line a person or script entered and the
// engine ran, so the rows carry their own source ("PowerShell transcript") and never the 4104 head
// that the script-block finding passes key on (scriptBlockCommands.isScriptRecord).
//
// Bundled Sigma rules cover cloud and web sources only (sigmaLogSources.ts); a Windows 4104 row is
// not Sigma-graded at import either, so there is no Sigma pass to share here.

import { createHash } from "node:crypto";
import {
  aggregateEvents,
  extractRecords,
  maxEventsDefault,
  oneLine,
  textIocs,
  type MappedEvent,
  type SiemImportOptions,
  type SiemIoc,
  type SiemParseResult,
} from "./siemImport.js";
import { recordMappedAggregation } from "./siemImportDebug.js";
import { scriptBlockSignal } from "./tradecraftRules.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { COLLECTOR_RUN_NOTE, PSTRANSCRIPT_SOURCE, isCollectorRun } from "./collectionTimeRows.js";
import { showsGroupPolicyPassword } from "./groupPolicyPassword.js";
import { KUBE_CLIENT_KEY, showsKubeClientKey } from "./printedSecrets.js";
import { namesSavedPasswordFolder } from "./savedPasswordListing.js";
import type { Severity } from "./stateTypes.js";
import {
  isTranscriptFileName,
  looksLikePsTranscriptText,
  parseTranscriptRows,
  parseTranscriptText,
  type Transcript,
  type TranscriptHeader,
  type TranscriptSecret,
} from "./psTranscriptParse.js";

export { looksLikePsTranscriptRow } from "./psTranscriptParse.js";

export { PSTRANSCRIPT_SOURCE };
const IMPORTER = "pstranscript";
const DESCRIPTION_CAP = 600;
const MESSAGE_CAP = 16_000;
const OUTPUT_CHUNK_CHARS = 12_000; // leaves room in MESSAGE_CAP for the context lines
/** Different values of one kind of printed secret that get their own row, per computer. */
const SECRET_ROWS_MAX = 5;
const SECRET_ID_SHOWN = 6;
/**
 * On the output row that holds a Kubernetes client key with its own event. The tag rule
 * transcript_kube_private_key leaves a row with this line alone: keep the two texts the same. It is not
 * in the description, which tells a row imported again from a new one.
 */
const KUBE_KEY_NOTE = "A Kubernetes client key printed in this transcript has its own event";
/** The same for a row that names the saved-password folder, and the rule transcript_saved_password_files. */
const SAVED_PASSWORD_NOTE = "Saved-password files listed in this transcript have their own event";
/** The same for a row that shows a Group Policy password or its file, and the two rules gpp_*. */
const GROUP_POLICY_NOTE = "Group Policy passwords in this transcript have their own event";
/** Folders or files the details of a listing name. */
const LISTED_SHOWN = 20;
const LOCAL_CLOCK_ZONE = "unknown (host local clock)";

export interface PsTranscriptParseResult extends SiemParseResult {
  /** Transcripts rebuilt (one per file). */
  transcripts: number;
  /** Rows of a Log Analytics export that were not transcript rows. */
  skipped: number;
  /** Distinct output lines past the per-transcript limit, not kept. */
  outputOmitted: number;
  /** True when any time came from a transcript's own (local, zone-less) clock. */
  localClock: boolean;
}

/** A transcript `.txt` file: by its content, or by its name when the content agrees. */
export function looksLikePsTranscriptFile(filename: string, text: string): boolean {
  return (
    looksLikePsTranscriptText(text) ||
    (isTranscriptFileName(filename) && /PowerShell transcript start/i.test(text.slice(0, 4096)))
  );
}

const digest = (s: string): string => createHash("sha1").update(s).digest("hex");

function grade(text: string): { severity: Severity; mitre: string[] } {
  const sbs = scriptBlockSignal(text);
  if (!sbs) return { severity: "Info", mitre: [] };
  const severity: Severity = sbs.weight === "strong" ? "High" : sbs.weight === "weak" ? "Medium" : "Info";
  return { severity, mitre: [...sbs.mitre] };
}

/** An output row's head: its first line, and how many distinct lines it holds. */
function outputSummary(text: string): string {
  const lines = text.split("\n");
  return `${oneLine(lines[0] ?? "")}${lines.length > 1 ? ` (+${lines.length - 1} more line(s))` : ""}`;
}

function userTag(h: TranscriptHeader): string {
  return h.user ? ` [${h.user}]` : "";
}

function contextLines(t: Transcript, h: TranscriptHeader): string[] {
  return [
    h.user ? `User: ${h.user}` : "",
    h.runAs && h.runAs !== h.user ? `Run as: ${h.runAs}` : "",
    h.processId ? `Process ID: ${h.processId}` : "",
    t.host ? `Host: ${t.host}` : "",
    `Transcript: ${t.file}`,
    isCollectorRun(t.commands.map((c) => c.command)) ? COLLECTOR_RUN_NOTE : "",
  ].filter(Boolean);
}

type EventKind = "command" | "launch" | "output" | "secret" | "savedPasswords" | "groupPolicy";

const HEADS: Record<EventKind, { head: string; lead: string; action: string }> = {
  command: { head: "PowerShell transcript command", lead: "Command", action: "powershell-command" },
  launch: {
    head: "PowerShell transcript session started",
    lead: "Host Application",
    action: "powershell-start",
  },
  output: { head: "PowerShell transcript output", lead: "Output", action: "powershell-output" },
  secret: {
    // No "secret:" in either text: the AI masking would hide the kind that follows it.
    head: "PowerShell transcript shows a secret in the output",
    lead: "Printed in the output",
    action: "powershell-secret-output",
  },
  savedPasswords: {
    head: "PowerShell transcript lists saved-password files",
    lead: "Folders in the listing",
    action: "powershell-saved-password-listing",
  },
  groupPolicy: {
    head: "PowerShell transcript shows a Group Policy password",
    lead: "Group Policy files in the output",
    action: "powershell-group-policy-password-output",
  },
};

interface EventInput {
  t: Transcript;
  kind: EventKind;
  text: string;
  timestamp: string;
  observed: string;
  localClock: boolean;
  locator: string;
  header: TranscriptHeader;
  /** Lines of the details, before the context lines. */
  notes?: string[];
}

function canonicalFor(e: EventInput, user: string) {
  return createCanonicalEvent({
    event: { category: "process", type: "info", action: HEADS[e.kind].action },
    ...(e.t.host ? { target: { kind: "host", name: e.t.host } } : {}),
    ...(user ? { account: { name: user } } : {}),
    time: {
      observed: e.observed || e.timestamp,
      normalized: e.timestamp,
      ...(e.localClock ? { timezone: LOCAL_CLOCK_ZONE, clockConfidence: "inferred" as const } : {}),
    },
    evidence: { rawRecords: [{ source: IMPORTER, locator: e.locator }] },
    producer: {
      importer: IMPORTER,
      parserVersion: "1",
      mappingVersion: "pstranscript-v1",
      ruleVersions: ["pstranscript-v1"],
    },
  });
}

// Output is what the engine printed, not something it ran: it is neither graded by the command tables
// nor scraped for IOCs (it is full of the vendor endpoints automation talks to). It is kept so search
// and the content tagger can read it.
function mapEvent(e: EventInput, sink: Map<string, SiemIoc>): MappedEvent {
  const ran = e.kind !== "output";
  if (ran) textIocs(e.text, sink);
  const { severity, mitre } = ran ? grade(e.text) : { severity: "Info" as const, mitre: [] };
  const h = e.header;
  const { head } = HEADS[e.kind];
  // A Log Analytics export does not keep line order, so its output is a set of lines, not a listing.
  const lead =
    e.kind === "output" && !e.localClock ? "Output (distinct lines, not in file order)" : HEADS[e.kind].lead;
  const shown = ran ? oneLine(e.text) : outputSummary(e.text);
  const message = [`${lead}: ${e.text}`, ...(e.notes ?? []), ...contextLines(e.t, h)]
    .join("\n")
    .slice(0, MESSAGE_CAP);
  return {
    timestamp: e.timestamp,
    description: `${head}${userTag(h)}: ${shown}`.slice(0, DESCRIPTION_CAP),
    severity,
    mitre,
    message,
    // Repeats of one text by one user on one host collapse into a counted row (first and last time
    // kept), across transcripts: automation re-runs the same launch and commands thousands of times.
    // The FULL text decides, case kept, so two commands that differ late or only in case stay apart.
    aggKey: `${IMPORTER}|${e.kind}|${e.t.host}|${h.user ?? ""}|${digest(e.text)}`,
    sources: [PSTRANSCRIPT_SOURCE],
    artifactName: e.t.file,
    ...(e.t.host ? { asset: e.t.host } : {}),
    canonical: canonicalFor(e, h.user ?? ""),
  };
}

function transcriptEvents(
  t: Transcript,
  sink: Map<string, SiemIoc>,
): { ran: MappedEvent[]; output: MappedEvent[] } {
  const commands = t.commands.map((c) =>
    mapEvent(
      {
        t,
        kind: "command",
        text: c.command,
        timestamp: c.timestamp,
        observed: c.observed,
        localClock: c.localClock,
        locator: `${t.file}#command${c.index + 1}`,
        header: c.header,
      },
      sink,
    ),
  );
  const launches = t.sessions.map((s, i) =>
    mapEvent(
      {
        t,
        kind: "launch",
        text: s.hostApplication,
        timestamp: s.timestamp,
        observed: s.observed,
        localClock: s.localClock,
        locator: `${t.file}#session${i + 1}`,
        header: s.header,
      },
      sink,
    ),
  );
  const o = t.output;
  const hasKubeKey = !!o?.secrets.some((s) => s.kind === KUBE_CLIENT_KEY);
  const output = (o ? outputChunks(o.lines) : []).map((text, i) =>
    mapEvent(
      {
        t,
        kind: "output",
        text,
        timestamp: o!.timestamp,
        observed: o!.observed,
        localClock: o!.localClock,
        locator: `${t.file}#output${i + 1}`,
        header: t.commands[0]?.header ?? t.header,
        notes: [
          ...(hasKubeKey && showsKubeClientKey(text) ? [KUBE_KEY_NOTE] : []),
          ...(o!.savedPasswords && namesSavedPasswordFolder(text) ? [SAVED_PASSWORD_NOTE] : []),
          ...(o!.groupPolicy && showsGroupPolicyPassword(text) ? [GROUP_POLICY_NOTE] : []),
        ],
      },
      sink,
    ),
  );
  return { ran: [...launches, ...commands], output };
}

interface SecretSighting {
  t: Transcript;
  secret: TranscriptSecret;
  locator: string;
  /** The values of this kind on this computer, in time order: value id → its place. */
  places: Map<string, number>;
  /** The computer and the kind. */
  group: string;
}

/** Every line that shows a secret, in time order, each knowing the values seen on its computer. */
function secretSightings(transcripts: readonly Transcript[]): SecretSighting[] {
  const key = (s: SecretSighting) => s.secret.timestamp || "~";
  const groups = new Map<string, Map<string, number>>();
  const all = transcripts.flatMap((t) =>
    (t.output?.secrets ?? []).map((secret, i) => {
      const group = `${t.host.toLowerCase()}|${secret.kind}`;
      const places = groups.get(group) ?? new Map<string, number>();
      groups.set(group, places);
      return { t, secret, locator: `${t.file}#secret${i + 1}`, places, group };
    }),
  );
  const sorted = [...all].sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
  for (const { secret, places } of sorted) if (!places.has(secret.id)) places.set(secret.id, places.size);
  return sorted;
}

/**
 * The rows of the printed secrets: one per computer, kind and different value, and one more that counts
 * the values past SECRET_ROWS_MAX. The aggregator folds the lines that share a row into its count. The id
 * in the text keeps two values printed in one second apart (the merge compares time, text and host), and
 * is the same when the file is imported again.
 */
function secretEvents(transcripts: readonly Transcript[]): MappedEvent[] {
  return secretSightings(transcripts).map(({ t, secret, locator, places, group }) => {
    const h = secret.header ?? t.commands[0]?.header ?? t.header;
    const { timestamp, observed, label, severity, mitre, id } = secret;
    const further = (places.get(id) ?? 0) >= SECRET_ROWS_MAX ? places.size - SECRET_ROWS_MAX : 0;
    const { head, lead } = HEADS.secret;
    const shown = id ? `value not shown, id ${id.slice(0, SECRET_ID_SHOWN)}` : "value not shown";
    const message = [
      `${lead}: ${label}`,
      further ? `Further different values: ${further}, after the first ${SECRET_ROWS_MAX}` : "",
      "The value is in this transcript's output rows, or in the transcript itself where output was cut",
      ...contextLines(t, h),
    ];
    const localClock = t.output?.localClock ?? false;
    const input = {
      t,
      kind: "secret" as const,
      text: label,
      timestamp,
      observed,
      localClock,
      locator,
      header: h,
    };
    return {
      timestamp,
      description: (further
        ? `PowerShell transcript shows ${further} further different printed value${further === 1 ? "" : "s"}: ${label} (not shown)`
        : `${head}${userTag(h)}: ${label} (${shown})`
      ).slice(0, DESCRIPTION_CAP),
      severity,
      mitre: [...mitre],
      message: message.filter(Boolean).join("\n").slice(0, MESSAGE_CAP),
      aggKey: `${IMPORTER}|secret|${group}|${further ? "further" : id}`,
      sources: [PSTRANSCRIPT_SOURCE],
      artifactName: t.file,
      ...(t.host ? { asset: t.host } : {}),
      canonical: canonicalFor(input, h.user ?? ""),
    };
  });
}

interface ListingInput {
  t: Transcript;
  kind: "savedPasswords" | "groupPolicy";
  /** Where the first line of the listing stands. */
  place: { timestamp: string; observed: string; header?: TranscriptHeader };
  head: string;
  /** What the listing names, in first-seen order. */
  paths: string[];
  noun: "folder" | "file";
  severity: Severity;
  mitre: string;
  /** Lines of the details, before the context lines; empty ones are left out. */
  details: string[];
  /** With the computer and the user: rows that share it fold into a count. */
  fold: string;
}

/** The one row of a transcript whose output lists password files of one sort. */
function listingEvent(e: ListingInput): MappedEvent {
  const { t, kind, paths, noun } = e;
  const { timestamp, observed } = e.place;
  const h = e.place.header ?? t.commands[0]?.header ?? t.header;
  const others = paths.length - 1;
  const more = others > 0 ? ` (+${others} more ${noun}${others === 1 ? "" : "s"})` : "";
  const input = {
    t,
    kind,
    text: e.fold,
    timestamp,
    observed,
    localClock: t.output?.localClock ?? false,
    locator: `${t.file}#${kind.toLowerCase()}`,
    header: h,
  };
  return {
    timestamp,
    description: `${e.head}${userTag(h)}${paths.length ? `: ${paths[0]}${more}` : ""}`.slice(
      0,
      DESCRIPTION_CAP,
    ),
    severity: e.severity,
    mitre: [e.mitre],
    message: [...e.details, ...contextLines(t, h)].filter(Boolean).join("\n").slice(0, MESSAGE_CAP),
    aggKey: `${IMPORTER}|${kind.toLowerCase()}|${t.host}|${h.user ?? ""}|${digest(e.fold)}`,
    sources: [PSTRANSCRIPT_SOURCE],
    artifactName: t.file,
    ...(t.host ? { asset: t.host } : {}),
    canonical: canonicalFor(input, h.user ?? ""),
  };
}

const foldPaths = (paths: readonly string[]): string =>
  paths
    .map((p) => p.toLowerCase())
    .sort()
    .join("\n");

/**
 * One row per transcript that lists saved-password files, not one per folder: a server can hold the
 * profile of every administrator. The same listing by one user on one computer folds into a count.
 */
function savedPasswordEvents(transcripts: readonly Transcript[]): MappedEvent[] {
  return transcripts.flatMap((t) => {
    const listing = t.output?.savedPasswords;
    if (!listing) return [];
    const { folders } = listing;
    const paths = folders.map((f) => f.path);
    const { head, lead } = HEADS.savedPasswords;
    return [
      listingEvent({
        t,
        kind: "savedPasswords",
        place: listing,
        head,
        paths,
        noun: "folder",
        severity: "Medium",
        mitre: "T1555.004",
        details: [
          `${lead}:`,
          ...folders
            .slice(0, LISTED_SHOWN)
            .map((f) => `${f.path} (${f.files} file${f.files === 1 ? "" : "s"})`),
          folders.length > LISTED_SHOWN ? `Further folders: ${folders.length - LISTED_SHOWN}` : "",
          "Windows keeps saved passwords in these files, encrypted. The file names are in this transcript's output rows, or in the transcript itself where output was cut",
        ],
        fold: foldPaths(paths),
      }),
    ];
  });
}

/**
 * One row per transcript that shows Group Policy passwords or the policy files that can hold one: a search
 * of the domain share prints every one of them. The number of values is given, never a value.
 */
function groupPolicyEvents(transcripts: readonly Transcript[]): MappedEvent[] {
  return transcripts.flatMap((t) => {
    const found = t.output?.groupPolicy;
    if (!found) return [];
    const { files, values } = found;
    const { head, lead } = HEADS.groupPolicy;
    // Without a user the path would follow "password:", and the AI masking would hide it.
    const user = (found.header ?? t.commands[0]?.header ?? t.header).user;
    const shows = user || !files.length ? head : `${head} (not shown)`;
    return [
      listingEvent({
        t,
        kind: "groupPolicy",
        place: found,
        head: values ? shows : "PowerShell transcript lists Group Policy password files",
        paths: files,
        noun: "file",
        severity: "High",
        mitre: "T1552.006",
        details: [
          values
            ? `Encrypted Group Policy passwords in the output: ${values} different value${values === 1 ? "" : "s"}, not shown here. The key is public, so anyone who has a value can read the password. The value is in this transcript's output rows, or in the transcript itself where output was cut`
            : "Such a file can hold a password that anyone can decrypt; none was seen in this output",
          files.length ? `${lead}:` : "",
          ...files.slice(0, LISTED_SHOWN),
          files.length > LISTED_SHOWN ? `Further files: ${files.length - LISTED_SHOWN}` : "",
        ],
        fold: `${values ? "value" : "files"}\n${foldPaths(files)}`,
      }),
    ];
  });
}

/** Whole lines, packed into chunks that each fit one event's message — nothing is cut off. */
function outputChunks(lines: readonly string[]): string[] {
  const chunks: string[] = [];
  let cur: string[] = [];
  let size = 0;
  for (const raw of lines) {
    const line = raw.slice(0, OUTPUT_CHUNK_CHARS);
    if (cur.length && size + line.length + 1 > OUTPUT_CHUNK_CHARS) {
      chunks.push(cur.join("\n"));
      cur = [];
      size = 0;
    }
    cur.push(line);
    size += line.length + 1;
  }
  if (cur.length) chunks.push(cur.join("\n"));
  return chunks;
}

// Sorted by time (stable, timeless last) so a group collapsed across transcripts shows the identity
// — file, process ID, locator — of its EARLIEST occurrence, matching the group's start time.
function byTime(events: MappedEvent[]): MappedEvent[] {
  const key = (e: MappedEvent) => e.timestamp || "~";
  return [...events].sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
}

function buildResult(
  transcripts: Transcript[],
  total: number,
  skipped: number,
  format: string,
  opts: SiemImportOptions,
): PsTranscriptParseResult {
  const sink = new Map<string, SiemIoc>();
  const parts = transcripts.map((t) => transcriptEvents(t, sink));
  const ranMapped = byTime([
    ...parts.flatMap((p) => p.ran),
    ...secretEvents(transcripts),
    ...savedPasswordEvents(transcripts),
    ...groupPolicyEvents(transcripts),
  ]);
  const outMapped = byTime(parts.flatMap((p) => p.output));
  const mapped = [...ranMapped, ...outMapped];
  // Commands, launches, printed secrets and the two password listings take the event budget first; output
  // fills what is left, so a long run of printed lines can never push a typed command out of the import.
  const cap = opts.maxEvents ?? maxEventsDefault();
  const agg = { aggregate: opts.aggregate, minSeverity: opts.minSeverity };
  const ran = aggregateEvents(ranMapped, { ...agg, maxEvents: cap });
  const out = aggregateEvents(outMapped, {
    ...agg,
    maxEvents: Math.max(0, cap - ran.events.length),
    sourceCap: true,
  });
  const events = [...ran.events, ...out.events];
  const groups = ran.groups + out.groups;
  recordMappedAggregation(opts.debug, mapped, opts.minSeverity, { groups, kept: events.length });
  opts.debug?.skipped("unrecognized_record", skipped);
  const hosts = new Map<string, number>();
  for (const t of transcripts) if (t.host) hosts.set(t.host, (hosts.get(t.host) ?? 0) + 1);
  return {
    events,
    iocs: [...sink.values()].slice(0, opts.maxIocs ?? 5000),
    total,
    kept: events.length,
    dropped: Math.max(0, mapped.length - events.reduce((n, e) => n + (e.count ?? 1), 0)),
    groups,
    format: events.length ? format : "empty",
    hostname: [...hosts].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "",
    transcripts: transcripts.length,
    skipped,
    outputOmitted: transcripts.reduce((n, t) => n + (t.output?.omitted ?? 0), 0),
    localClock: transcripts.some((t) =>
      [...t.commands, ...t.sessions].some((c) => c.localClock && c.timestamp),
    ),
  };
}

/**
 * Parse a transcript upload: a Log Analytics export (JSON / JSON Lines rows with RawData + FilePath)
 * or the transcript file itself. `filename` is the stored name (an import sequence prefix is fine).
 */
export function parsePsTranscript(
  text: string,
  filename: string,
  opts: SiemImportOptions = {},
): PsTranscriptParseResult {
  const t = text.replace(/^\uFEFF/, "").trim();
  if (t[0] === "{" || t[0] === "[") {
    const { records } = extractRecords(t);
    const { transcripts, skipped } = parseTranscriptRows(records);
    return buildResult(transcripts, records.length, skipped, "log-analytics", opts);
  }
  const transcript = parseTranscriptText(text, filename);
  return buildResult([transcript], 1, 0, "transcript-file", opts);
}
