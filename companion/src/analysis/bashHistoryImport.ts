// Deterministic importer for shell history files — `.bash_history` (and the zsh /
// ash / ksh equivalents) and PowerShell's `ConsoleHost_history.txt`, whose lines are also graded like
// a transcript command (psConsoleHistory.ts). These are a high-signal IR artifact on a host: the
// exact commands an account ran, in order, and — when the shell was configured with
// `HISTTIMEFORMAT` (bash writes a `#<epoch>` comment line before each command) or zsh extended
// history (`: <epoch>:<elapsed>;<command>`) — WHEN. Like the other host-triage importers it is
// fully DETERMINISTIC (no AI call): one forensic event per command at the artifact's own time,
// Info by default (a shell history is mostly benign admin activity — over-flagging would drown
// real signal), with a CONSERVATIVE bump only on genuine attacker tradecraft (reverse shells,
// download-and-execute, credential access, log/history tampering, lateral SSH). IPs / URLs /
// domains in the command line become IOCs. Reuses siemImport's aggregation + IOC sink.

import { boundedAggKey, boundedDescription } from "./aggKey.js";
import { heredocInput } from "./anonSecretHeredoc.js";
import {
  addIoc,
  aggregateEvents,
  cleanIp,
  hasPlausibleTld,
  worst,
  type MappedEvent,
  type SiemImportOptions,
  type SiemIoc,
  type SiemParseResult,
  maxEventsDefault,
} from "./siemImport.js";
import { recordMappedAggregation } from "./siemImportDebug.js";
import type { Severity } from "./stateTypes.js";
import { reconTechniques, webUploadPattern } from "./reconTechniques.js";
import { isRemoteShell } from "./linuxPayload.js";
import { OneCommandRegExp } from "./oneCommand.js";
import { onePassRegex } from "./onePassRegex.js";
import { trimSentencePunctuation } from "../ingest/textUriTrim.js";
import { loggedSecretSignal } from "./loggedSecrets.js";
import { tradecraftSignal } from "./tradecraftRules.js";
import { psHistoryGrade } from "./psConsoleHistory.js";

export interface BashHistoryImportOptions extends SiemImportOptions {
  // The account the history belongs to (derived from the filename by the pipeline, e.g.
  // "nina.kapoor" from "nina.kapoor.bash_history"). Surfaced in each event's description.
  user?: string;
  // The file is a PowerShell console history: grade its lines like transcript commands too (#4220).
  powershell?: boolean;
}

// A parsed history line: the command + its own timestamp (ISO, "" when the shell stored none).
interface HistEntry {
  command: string;
  timestamp: string;
}

// Filename signatures: bash/zsh/sh/ash/ksh history, the generic `.history`, or PSReadLine's
// `ConsoleHost_history.txt` (PowerShell). The username is the stem before the suffix.
const SHELL_HISTORY_FILE_RE = /(?:^|[._-])(?:bash|zsh|sh|ash|ksh|fish)_history$|\.history$/i;
const HISTORY_FILE_RE = new RegExp(`${SHELL_HISTORY_FILE_RE.source}|consolehost_history\\.txt$`, "i");

// bash HISTTIMEFORMAT line: a comment that is ONLY a 9–13 digit epoch (`#1715688014`).
const BASH_TS_RE = /^#(\d{9,13})$/;
// zsh extended-history line: `: 1715688014:0;the command`.
const ZSH_LINE_RE = /^:\s*(\d{9,13}):\d+;(.*)$/s;

/** True for the path of a Unix shell history file. Not PowerShell, nor another program's history (#4229). */
export function isShellHistoryFile(path: string): boolean {
  return SHELL_HISTORY_FILE_RE.test(path.trim().split(/[\\/]/).pop() ?? "");
}

export function looksLikeBashHistory(filename: string, text: string): boolean {
  if (HISTORY_FILE_RE.test((filename ?? "").trim())) return true;
  // Content signature (filename-agnostic): ≥2 bash `#<epoch>` lines each followed by a command,
  // or ≥2 zsh extended-history lines. Distinctive enough to claim ahead of the generic log.
  const lines = text.split(/\r\n|\r|\n/).slice(0, 200);
  let bashTs = 0,
    zsh = 0;
  for (let i = 0; i < lines.length; i++) {
    if (BASH_TS_RE.test(lines[i].trim())) {
      const next = lines[i + 1]?.trim() ?? "";
      if (next && !next.startsWith("#")) bashTs++;
    }
    if (ZSH_LINE_RE.test(lines[i])) zsh++;
  }
  return bashTs >= 2 || zsh >= 2;
}

// Convert a bash/zsh epoch (seconds, or 13-digit milliseconds) to ISO "…Z"; "" if invalid.
export function epochToIso(epoch: string): string {
  const n = Number(epoch);
  if (!Number.isFinite(n) || n <= 0) return "";
  const ms = n >= 1e12 ? n : n * 1000;
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString();
}

// Parse a shell history file into ordered { command, timestamp } entries. Handles bash plain
// (commands only), bash HISTTIMEFORMAT (`#<epoch>` before each command), and zsh extended history.
export function parseShellHistory(text: string): HistEntry[] {
  const entries: HistEntry[] = [];
  let pendingTs = "";
  for (const raw of text.split(/\r\n|\r|\n/)) {
    const line = raw.replace(/\s+$/, "");
    if (!line.trim()) {
      continue;
    }

    const zsh = ZSH_LINE_RE.exec(line);
    if (zsh) {
      const cmd = zsh[2].trim();
      if (cmd) entries.push({ command: cmd, timestamp: epochToIso(zsh[1]) });
      continue;
    }

    const ts = BASH_TS_RE.exec(line.trim());
    if (ts) {
      pendingTs = epochToIso(ts[1]);
      continue;
    }

    // A real command line (a leading `#` that is not a pure-epoch line is treated as a typed
    // comment command — still evidence of what was entered).
    entries.push({ command: line.trim(), timestamp: pendingTs });
    pendingTs = "";
  }
  return entries;
}

// ───────────────────────────── suspicious-command classifier ─────────────────────────────

interface CmdRule {
  re: RegExp;
  severity: Severity;
  mitre: string[];
}

const NC_EXEC = /\bnc(?:at)?\b[^\n]*\s-[a-z]*e\b/i;

// Conservative, tradecraft-focused. Ordered worst-first; the FIRST match wins. Benign admin /
// recon commands intentionally match nothing → they stay Info (a shell history is mostly noise;
// flagging every `id`/`who`/`ip addr` would bury the real signal).
const CMD_RULES: CmdRule[] = [
  // Reverse / bind shells + remote code exec into a shell.
  {
    re: /\b(?:ba)?sh\s+-[a-z]*i\b.*(?:>&|\d>&)\s*\/dev\/(?:tcp|udp)\/|\/dev\/(?:tcp|udp)\/\d|mkfifo\b[^\n]*\bnc\b|socat\b[^\n]*exec|python[0-9.]*\s+-c\s+['"][^'"]*socket|perl\s+-e\s+['"][^'"]*socket/i,
    severity: "High",
    mitre: ["T1059.004", "T1071"],
  },
  // nc -e: read inside nc's own command, so `nc -z h 22 && echo -e ok` is not one (#4283).
  {
    re: new OneCommandRegExp(String.raw`\bnc(?:at)?\b`, onePassRegex(NC_EXEC), NC_EXEC.source),
    severity: "High",
    mitre: ["T1059.004", "T1071"],
  },
  // Download-and-execute (curl/wget piped to a shell, or fetched then run).
  {
    re: /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b/i,
    severity: "High",
    mitre: ["T1059.004", "T1105"],
  },
  // Credential access — reading/copying the shadow file, dumpers.
  {
    re: /\/etc\/shadow\b|\bunshadow\b|mimipenguin|gsecdump|\/etc\/gshadow\b|\bstrings\b[^\n]*\/dev\/mem/i,
    severity: "High",
    mitre: ["T1003.008"],
  },
  // History / log tampering — anti-forensics.
  {
    re: /\bhistory\s+-c\b|unset\s+HISTFILE|HISTFILE=\/dev\/null|HISTSIZE=0\b|\bshred\b|\b(?:rm|truncate|>\s*)\s*[^\n]*\/var\/log\b|\bjournalctl\b[^\n]*--rotate|\bln\s+-s\s+\/dev\/null\s+~\/\.bash_history/i,
    severity: "High",
    mitre: ["T1070.003", "T1070.002"],
  },
  // Persistence — cron, systemd unit, rc/profile, authorized_keys, ld.so.preload.
  {
    re: /\bcrontab\s+-|\/etc\/cron|systemctl\s+(?:enable|--now)\b|>>?\s*~?\/?\.?(?:bashrc|bash_profile|profile|zshrc)\b|authorized_keys\b|ld\.so\.preload|\/etc\/rc\.local/i,
    severity: "Medium",
    mitre: ["T1053.003", "T1543.002"],
  },
  // Privilege escalation tradecraft (setuid bits, pkexec, known sudo abuse) — NOT plain `sudo`.
  {
    re: /\bchmod\s+[0-7]*4[0-7]{3}\b|\bchmod\s+[ug]\+s\b|\bpkexec\b|\bsudo\s+-l\b|\bsetcap\b/i,
    severity: "Medium",
    mitre: ["T1548.001"],
  },
  // Staging a payload in a world-writable directory and running it, on one line. Graded first so
  // the combined form keeps BOTH the permission change and the execution; the two rules below
  // catch each half on its own. Grading this Info kept the execution off the forensic timeline
  // entirely, so a synthesis pass could see the download and never see that it ran. #877.
  {
    re: /\bchmod\s+(?:[+ugoa]*\+x|[0-7]?(?:[1357][0-7]{2}|[0-7][1357][0-7]|[0-7]{2}[1357]))\b[^\n]*[;&|]+\s*(?:\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)[^\s;&|]/i,
    severity: "Medium",
    mitre: ["T1222.002", "T1059.004"],
  },
  // Running a binary straight out of a world-writable directory. Anchored to command position
  // (line start or after a separator) so an ordinary `cat /tmp/notes.txt` or `curl -o /tmp/x`,
  // where the path is only an argument, stays untouched.
  {
    re: /(?:^|[;&|]+\s*)(?:\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)[^\s;&|]+/i,
    severity: "Medium",
    mitre: ["T1059.004"],
  },
  // Granting execute on a file in a world-writable directory, with nothing run on the same line.
  // A permission change is NOT execution, so this carries no T1059 tag — claiming one would let a
  // routine `chmod` manufacture an attacker-execution narrative in synthesis. The numeric form
  // must actually set an execute bit (an odd digit in one of the three permission positions), so
  // `chmod 644 /tmp/config` and `chmod 666 /tmp/sock` match nothing. A trailing character after
  // the directory is required too, so `chmod 1777 /tmp/` — sticky-bitting the directory itself,
  // routine administration — is left alone.
  {
    re: /\bchmod\s+(?:[+ugoa]*\+x|[0-7]?(?:[1357][0-7]{2}|[0-7][1357][0-7]|[0-7]{2}[1357]))\b[^\n]*(?:\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)[^\s;&|]/i,
    severity: "Medium",
    mitre: ["T1222.002"],
  },
  // Exfiltration over web — curl/wget UPLOADING a file (POST form / --upload-file / --data-binary),
  // distinct from (and worse than) a plain download below. #199. T1567.002 (Exfiltration to Cloud
  // Storage) is the historically-accurate label for an HTTP(S) upload; T1041 is kept alongside it
  // because exfilCorrelate.ts / stateMerge.ts key on T1041 to stitch a preceding archive-staging
  // event (T1560.001) into a first-class "confirmed exfiltration" finding — removing it would
  // silently break that correlation.
  {
    re: webUploadPattern(["--data"]),
    severity: "Medium",
    mitre: ["T1041", "T1567.002"],
  },
  // Collection — bulk database dump to a file (mysqldump/pg_dump/mongodump). #199.
  { re: /\b(?:mysqldump|pg_dump|pg_dumpall|mongodump)\b/i, severity: "Medium", mitre: ["T1005"] },
  // Ingress tool transfer — fetching files (not piped, so lower than download-and-exec above).
  { re: /\b(?:wget|curl|scp|sftp|tftp|ftp)\b/i, severity: "Low", mitre: ["T1105"] },
  // Lateral movement via SSH/SCP to another host.
  {
    re: /\bssh(?:\.exe["']?)?\s+[^\n]*@|\bscp(?:\.exe["']?)?\s+[^\n]*@[^\n]*:/i,
    severity: "Low",
    mitre: ["T1021.004"],
  },
  // Base64 decode (commonly used to stage payloads) — informative.
  { re: /\bbase64\s+(?:-d|--decode)\b|\bxxd\s+-r\b/i, severity: "Low", mitre: ["T1140"] },
];

function classify(command: string): { severity: Severity; mitre: string[] } {
  // Discovery / credential-access recon (id, uname, find -name *.env, cat .env, …) is tagged on
  // every command regardless of the severity rule, so the enumeration phase is identified even
  // though shell-history recon stays Info.
  const recon = reconTechniques("", command);
  // Two SHARED tables are consulted alongside the shell-history-specific CMD_RULES above, because
  // the same command must not score differently depending on which sensor reported it:
  //   - loggedSecretSignal: a secret typed into the shell (an AWS key, a PAT, a token) is at rest in
  //     this file, so it must reach at least Medium whichever CMD_RULE (if any) also matched.
  //   - tradecraftSignal: the table ECAR/osquery/SIEM/memory grade with. Consulting only CMD_RULES
  //     here was the same divergence tradecraftRules exists to end, pointing the other way.
  //   - isRemoteShell: the list osquery command rows are graded with, so `ncat --exec` is High
  //     here too (#4282).
  // Worst severity wins and techniques are unioned, so no table can soften another.
  const spill = loggedSecretSignal(command);
  const tc = tradecraftSignal("", command);
  const tcSeverity: Severity = tc ? (tc.weight === "strong" ? "High" : "Medium") : "Info";
  const remote = isRemoteShell(command);
  const spillSeverity: Severity = spill ? worst(tcSeverity, "Medium") : tcSeverity;
  const sharedSeverity: Severity = remote ? "High" : spillSeverity;
  const sharedMitre = [
    ...(spill?.mitre ?? []),
    ...(tc?.mitre ?? []),
    ...(remote ? ["T1059.004", "T1071"] : []),
  ];

  for (const rule of CMD_RULES) {
    if (rule.re.test(command)) {
      return {
        severity: worst(rule.severity, sharedSeverity),
        mitre: [...new Set([...rule.mitre, ...sharedMitre, ...recon])],
      };
    }
  }
  if (spill || tc || remote)
    return { severity: sharedSeverity, mitre: [...new Set([...sharedMitre, ...recon])] };
  return { severity: "Info", mitre: recon };
}

/** One history line without the zsh time before the command. */
export function typedCommand(line: string): string {
  return (ZSH_LINE_RE.exec(line.trim())?.[2] ?? line).trim();
}

/** True for the bash line that holds only the time of the next command (`#<epoch>`). */
export function isHistoryTimeLine(line: string): boolean {
  return BASH_TS_RE.test(line.trim());
}

/**
 * The time a history line holds itself (zsh, or bash's `#<epoch>` line), as this file's import reads it:
 * "" for a time it cannot read, so that the command stays undated. Undefined when the line holds none.
 */
export function historyLineTime(line: string): string | undefined {
  const epoch = (ZSH_LINE_RE.exec(line) ?? BASH_TS_RE.exec(line.trim()))?.[1];
  return epoch === undefined ? undefined : epochToIso(epoch);
}

/** The grade this file's import gives one history line, with or without the zsh time before the command. */
export function shellHistoryGrade(line: string): { severity: Severity; mitre: string[] } {
  return classify(typedCommand(line));
}

// The worse of the shell grade and the transcript grade, with the techniques of both.
function classifyPowerShell(command: string): { severity: Severity; mitre: string[] } {
  const shell = classify(command);
  const ps = psHistoryGrade(command);
  return { severity: worst(shell.severity, ps.severity), mitre: [...new Set([...shell.mitre, ...ps.mitre])] };
}

// ───────────────────────────── IOC extraction ─────────────────────────────

const IPV4_RE = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;
// Brackets and parens are ADMITTED and left to trimSentencePunctuation, which can tell the URI's
// own `)` from the sentence's. No match may CONTAIN `](`, which keeps a markdown-style link from
// becoming one match (#755) — see veloTextIocs.ts for why the guard sits on the `(`. The pipe and
// semicolon stay excluded because a shell command is often delimited by them.
const URL_RE = /\bhttps?:\/\/(?:[^\s'"|;>(]|(?<!\])\()+/gi;
// A bare hostname token (label.label.tld). Excluded when it's clearly a file path segment.
const DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/gi;
const FILE_EXT_RE =
  /\.(?:sh|conf|log|txt|json|xml|yml|yaml|cfg|service|py|pl|c|h|so|gz|tar|zip|tmp|bak|pid|sock|key|pem|crt)$/i;

function extractIocs(command: string, sink: Map<string, SiemIoc>): void {
  // The SHARED rule, not a private copy. This scraper kept the same unconditional strip #756
  // removed from siemImport, so a download URL in a shell history disagreed with the very same URL
  // read out of a Velociraptor row: the strip cut a quoted URL's trailing dot and a path's own
  // balanced `)`.
  for (const m of command.matchAll(URL_RE))
    addIoc(sink, "url", trimSentencePunctuation(m[0], command, m.index ?? 0).slice(0, 300));
  for (const m of command.match(IPV4_RE) ?? []) {
    const ip = cleanIp(m);
    if (ip) addIoc(sink, "ip", ip);
  }
  for (const m of command.matchAll(DOMAIN_RE)) {
    const d = m[0].toLowerCase();
    const after = command[(m.index ?? 0) + m[0].length] ?? "";
    // Skip IPs (caught above), pure file names, path-like tokens, and the local-part of a
    // user@host (e.g. "nina.kapoor" in `ssh nina.kapoor@10.44.30.10` is a username, not a domain).
    if (after === "@") continue;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(d) || FILE_EXT_RE.test(d)) continue;
    if (/\/[a-z0-9._-]*$/i.test(d)) continue;
    if (!hasPlausibleTld(d)) continue; // e.g. "config.yaml" args, package/module paths — not a real TLD
    addIoc(sink, "domain", d);
  }
}

// ───────────────────────────── top-level parse ─────────────────────────────

// Longest row text stored whole. A longer one ends in `#` and a 16-character digest.
const DESCRIPTION_MAX = 600;

export function parseShellHistoryFile(text: string, opts: BashHistoryImportOptions = {}): SiemParseResult {
  const entries = parseShellHistory(text);
  const iocSink = new Map<string, SiemIoc>();
  const user = (opts.user ?? "").trim();
  const userTag = user ? ` [${user}]` : "";

  const grade = opts.powershell ? classifyPowerShell : classify;

  // A password line of a chpasswd here-document says so: alone, nothing marks it for the AI mask (#4286).
  const inputOf = heredocInput(entries.map((e) => e.command));

  const mapped: MappedEvent[] = entries.map((e, i) => {
    extractIocs(e.command, iocSink);
    const { severity, mitre } = grade(e.command);
    const cmd = e.command.replace(/\s+/g, " ").trim();
    const shown = `Shell command${userTag}: ${inputOf[i]}${cmd}`;
    // The label takes none of the room of the command.
    const max = DESCRIPTION_MAX + inputOf[i].length;
    return {
      timestamp: e.timestamp,
      // Correlation joins two rows of one time that read the same, so a cut text ends in its digest (#4221).
      description: boundedDescription(shown, max),
      // Only when the row cannot show it: a short row stays as it is in cases already stored.
      // The copy keeps the label: a renderer prints it, and alone nothing marks the password (#4290).
      ...(shown.length > max ? { commandLine: `${inputOf[i]}${cmd}` } : {}),
      severity,
      mitre,
      // Aggregate identical commands by the same user into one counted row (a history often
      // repeats `cat /etc/fstab`, `ls`, …). The text is the discriminator.
      aggKey: boundedAggKey(`bash|${user}|${cmd}`.toLowerCase()),
    };
  });

  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
  });

  const maxIocs = opts.maxIocs ?? 5000;
  const represented = events.reduce((n, ev) => n + (ev.count ?? 1), 0);
  // A plain bash history stores no time: the row is kept and stays without one.
  opts.debug?.observed("no_timestamp", entries.filter((e) => !e.timestamp).length);
  recordMappedAggregation(opts.debug, mapped, opts.minSeverity, { groups, kept: events.length });

  return {
    events,
    iocs: [...iocSink.values()].slice(0, maxIocs),
    total: entries.length,
    kept: events.length,
    dropped: Math.max(0, entries.length - represented),
    groups,
    format: "shell-history",
    hostname: "",
  };
}

// Derive the account name from a stored history filename: strip a leading import sequence prefix
// ("0001_") and the history suffix. "0001_nina.kapoor.bash_history" → "nina.kapoor".
export function userFromHistoryFilename(filename: string): string {
  let n = (filename ?? "").trim().replace(/^\d+_/, "");
  n = n
    .replace(/(?:[._-](?:bash|zsh|sh|ash|ksh|fish))?_history$/i, "")
    .replace(/\.history$/i, "")
    .replace(/_?consolehost_history\.txt$/i, "");
  return n.trim();
}
