// Deterministic importer for Linux **auditd** logs — the raw `/var/log/audit/audit.log`
// record format and `ausearch` output (raw or `-i`/interpreted). The first Linux-host ingest
// path; no AI call (closes #62, alongside the journald + sysdig importers).
//
// auditd writes one logical security event as SEVERAL `type=… msg=audit(TS:SERIAL): …` lines
// that share the same SERIAL — e.g. a process exec is a SYSCALL + EXECVE + PATH + PROCTITLE +
// CWD quartet. This module:
//   1. PARSES each line into { type, ts, serial, fields } — a robust `key=value` tokenizer that
//      handles quoted values, the nested `msg='op=… acct="root" …'` blob USER_* records carry,
//      and hex-encoded values (PROCTITLE / EXECVE args / sockaddr the kernel hex-escapes).
//   2. GROUPS lines by SERIAL into one logical event, picks the most-significant record type, and
//      maps it DETERMINISTICALLY to a forensic event: a per-type severity/MITRE table (logins,
//      account/group management, sudo, SELinux/AppArmor denials, audit-config tampering, anomaly
//      records…), bumped on a failed authentication or a suspicious command line.
//   3. EXTRACTS IOCs — `exe`/`comm`/argv[0] → process + file, watched file `name=` → file, the
//      remote login `addr`/`hostname` and decoded SOCKADDR → ip/domain.
//   4. AGGREGATES repetitive identical events (shared with the SIEM importer) and caps the total.
//
// The event's OWN time is the epoch in `msg=audit(SECONDS.MILLIS:SERIAL)` — never the import time.
// A line-oriented `aureport` numbered table (no `type=`/`msg=audit`) is handled as Info evidence
// rows so a summary report still lands on the timeline rather than being dropped.

import { SEVERITY_RANK, type Severity } from "./stateTypes.js";
import type { ImportDebugRecorder } from "./importDebug.js";
import { recordMappedAggregation } from "./siemImportDebug.js";
import { createCanonicalEvent, stampSourceArtifactHash } from "./canonicalEvent.js";
import {
  aggregateEvents,
  cleanIp,
  addIoc,
  baseName,
  oneLine,
  worst,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import { interpreterTechniques } from "./processInterpreter.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateMappedRecords, type LineRecordLedger } from "./lineRecordGate.js";
import { createLineIdentifier } from "./logRecordIdentity.js";
import { auditdEventIdentity } from "./siemRecordIdentity.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import {
  calmAuditType,
  collectorCommand,
  decodeAuditHex,
  decodeAuditKey,
  failedStartTarget,
  foldRunNumbers,
  hasWatchKey,
  isCronHousekeeping,
  PERSISTENCE_COMMAND_RE,
  type AuditTypeDef,
} from "./auditCommandRules.js";
import {
  boundText,
  connectionAddress,
  refusedTableSignIn,
  socketRole,
  splitByCallerAddress,
  type AuditRow,
} from "./auditCallerRows.js";
import { foldPortTests } from "./auditPortTests.js";
import { auditTime, parseReadableAuditLine, readableDateOrder, type AuditLine } from "./auditReadable.js";
import { decodeSaddr } from "./auditSockaddr.js";
import { loggedSecretSignal } from "./loggedSecrets.js";
import type { DateOrder } from "./m365ExportAdapters.js";

type Fields = Record<string, string>;

export interface AuditdImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  debug?: ImportDebugRecorder; // #1736 — this attempt's import debug recorder
}

export interface AuditdParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number; // logical audit events found (grouped by serial) + aureport rows
  kept: number; // events emitted (after aggregation + cap)
  dropped: number; // events not represented (below floor / capped)
  groups: number; // distinct event groups before the cap
  format: string; // "auditd" | "aureport" | "empty"
  hostname: string; // best-effort dominant node/host
  localClock: boolean; // a time is the local, zone-less one of the readable form (#4237)
  untimed: number; // events of the readable form whose date could not be read
}

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;

// ───────────────────────────── per-type mapping ─────────────────────────────

// auditd record types worth surfacing. Anything else falls back to a generic Info event.
const AUDIT_TYPES: Record<string, AuditTypeDef> = {
  // Execution
  EXECVE: { label: "Command executed", severity: "Low" },
  // AUOMS (Azure Monitor auditd, #2098) folds SYSCALL+EXECVE+PATH into one record per process.
  AUOMS_EXECVE: { label: "Command executed", severity: "Low" },
  AUOMS_SYSCALL: { label: "System call", severity: "Info" },
  ANOM_EXEC: { label: "Anomalous program execution", severity: "High" },
  // Authentication / sessions
  USER_LOGIN: { label: "User login", severity: "Low", mitre: ["T1078"] },
  USER_AUTH: { label: "User authentication", severity: "Low" },
  USER_ACCT: { label: "User account validation", severity: "Info" },
  USER_ERR: { label: "User account error", severity: "Medium", mitre: ["T1110"] },
  CRED_ACQ: { label: "Credential acquired", severity: "Info" },
  CRED_REFR: { label: "Credential refreshed", severity: "Info" },
  CRED_DISP: { label: "Credential disposed", severity: "Info" },
  USER_START: { label: "Session started", severity: "Info" },
  USER_END: { label: "Session ended", severity: "Info" },
  LOGIN: { label: "Login UID assigned", severity: "Info" },
  ANOM_LOGIN_FAILURES: { label: "Excessive login failures", severity: "High", mitre: ["T1110"] },
  ANOM_LOGIN_LOCATION: { label: "Login from forbidden location", severity: "High", mitre: ["T1078"] },
  ANOM_LOGIN_TIME: { label: "Login at forbidden time", severity: "Medium", mitre: ["T1078"] },
  // Account / group management → persistence
  ADD_USER: { label: "User account created", severity: "High", mitre: ["T1136.001"] },
  DEL_USER: { label: "User account deleted", severity: "Medium" },
  ADD_GROUP: { label: "Group account created", severity: "Medium", mitre: ["T1136.002"] },
  DEL_GROUP: { label: "Group account deleted", severity: "Medium" },
  GRP_MGMT: { label: "Group management", severity: "Medium", mitre: ["T1098"] },
  USER_MGMT: { label: "User management", severity: "Medium", mitre: ["T1098"] },
  ACCT_LOCK: { label: "Account locked", severity: "Medium" },
  ACCT_UNLOCK: { label: "Account unlocked", severity: "Medium" },
  USER_CHAUTHTOK: { label: "Password / auth token changed", severity: "Medium", mitre: ["T1098"] },
  // Privilege escalation
  USER_CMD: { label: "User-run command (sudo)", severity: "Low", mitre: ["T1548.003"] },
  USER_ROLE_CHANGE: { label: "User role changed", severity: "Medium", mitre: ["T1548"] },
  ROLE_ASSIGN: { label: "SELinux role assigned to user", severity: "Medium", mitre: ["T1098"] },
  ROLE_REMOVE: { label: "SELinux role removed from user", severity: "Low" },
  // Defense evasion / policy
  CONFIG_CHANGE: { label: "Audit configuration changed", severity: "High", mitre: ["T1562.006"] },
  MAC_CONFIG_CHANGE: { label: "MAC policy configuration changed", severity: "Medium", mitre: ["T1562.001"] },
  MAC_STATUS: { label: "SELinux enforcing status changed", severity: "Medium", mitre: ["T1562.001"] },
  MAC_POLICY_LOAD: { label: "SELinux policy loaded", severity: "Low" },
  AVC: { label: "SELinux/AppArmor access denial", severity: "Medium", mitre: ["T1562.001"] },
  SECCOMP: { label: "Seccomp filter violation", severity: "Medium" },
  ANOM_ABEND: { label: "Process ended abnormally (crash)", severity: "Medium", mitre: ["T1499"] },
  ANOM_PROMISCUOUS: {
    label: "Network interface entered promiscuous mode",
    severity: "High",
    mitre: ["T1040"],
  },
  // Network / firewall
  NETFILTER_CFG: { label: "Netfilter (firewall) configuration", severity: "Low", mitre: ["T1562.004"] },
  // System lifecycle
  SERVICE_START: { label: "Service started", severity: "Info" },
  SERVICE_STOP: { label: "Service stopped", severity: "Info" },
  SYSTEM_BOOT: { label: "System boot", severity: "Info" },
  SYSTEM_SHUTDOWN: { label: "System shutdown", severity: "Info" },
  SYSTEM_RUNLEVEL: { label: "Runlevel changed", severity: "Info" },
  DAEMON_START: { label: "Audit daemon started", severity: "Info" },
  DAEMON_END: { label: "Audit daemon stopped", severity: "Low", mitre: ["T1562.001"] },
  DAEMON_ABORT: { label: "Audit daemon aborted", severity: "Medium", mitre: ["T1562.001"] },
  // Keystroke logging
  TTY: { label: "TTY input recorded", severity: "Low" },
  USER_TTY: { label: "TTY input recorded", severity: "Low" },
};

// Record types that only add CONTEXT to a logical event (they are never the "primary" type).
export const CONTEXT_TYPES: ReadonlySet<string> = new Set([
  "SYSCALL",
  "PATH",
  "CWD",
  "PROCTITLE",
  "SOCKADDR",
  "EXECVE_ARGS",
  "ARGS",
  "OBJ_PID",
  "BPRM_FCAPS",
  "FD_PAIR",
  "IPC",
]);

// Linux attacker tradecraft in a command line → bump severity + add MITRE.
const SUSP_CMD: { re: RegExp; mitre: string[] }[] = [
  {
    re: /(?:\bnc\b|\bncat\b|\bnetcat\b)[^|]*\s-e\b|\bbash\s+-i\b|\bsh\s+-i\b|\/dev\/tcp\//i,
    mitre: ["T1059.004", "T1571"],
  },
  {
    re: /\b(?:curl|wget)\b[^|]*\|\s*(?:ba)?sh\b|base64\s+(?:-d|--decode)[^|]*\|\s*(?:ba)?sh\b/i,
    mitre: ["T1059.004", "T1105"],
  },
  { re: /\/etc\/(?:shadow|gshadow)\b/i, mitre: ["T1003.008"] },
  { re: /\bchmod\s+(?:[0-7]*[4-7][0-7]{3}|u?\+s)\b|\bchattr\s+[+]i\b/i, mitre: ["T1548.001"] },
  { re: /\b(?:insmod|modprobe|rmmod)\b/i, mitre: ["T1547.006"] },
  { re: PERSISTENCE_COMMAND_RE, mitre: ["T1053.003"] },
  {
    re: /\bhistory\s+-c\b|\bunset\s+HISTFILE\b|>\s*\/var\/log\/|\btruncate\b[^|]*\/var\/log/i,
    mitre: ["T1070.003"],
  },
  { re: /\bnmap\b|\bmasscan\b|\bmimikatz\b|\bhashcat\b|\bjohn\b/i, mitre: ["T1046"] },
];

// ───────────────────────────── line parsing ─────────────────────────────

// `msg=` is optional: AUOMS writes `type=AUOMS_EXECVE audit(…): …` with no prefix (#2098).
const RE_MSG_AUDIT = /(?:msg=)?audit\((\d+)\.(\d+):(\d+)\)/;
const RE_TYPE = /(?:^|\s)type=(\w+)/;
// `name_format` / audisp-remote write `node=<host> ` ahead of `type=` on every record (#3369).
const RE_LEADING_NODE = /^node=(\S+)\s+type=/;
// One key=value pair: bareword, "double", or 'single' quoted.
const RE_PAIR = /([A-Za-z0-9_-]+)=("(?:[^"\\]|\\.)*"|'[^']*'|\S+)/g;

function unquote(v: string): string {
  if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
    return v.slice(1, -1);
  }
  return v;
}

// Names the kernel and programs write without quotes, as hex, when they hold a space (#4231). In quotes, a
// value such as `c3a9` is the name itself.
const ENCODED_NAMES = new Set(["acct", "exe", "comm"]);

// Tokenize the `key=value` pairs of one record. The nested `msg='op=… acct="x" …'` blob USER_*
// records carry is recursed into and merged. Uses `matchAll` (which scans on a clone of the regex)
// so the recursion is reentrancy-safe — `.exec()` on the shared global regex would corrupt lastIndex.
function parseFields(body: string): Fields {
  const out: Fields = {};
  for (const m of body.matchAll(RE_PAIR)) {
    const key = m[1];
    const rawVal = m[2];
    if (key === "msg" && (rawVal.startsWith("'") || rawVal.startsWith('"'))) {
      const inner = parseFields(rawVal.slice(1, -1));
      for (const [k, v] of Object.entries(inner)) out[k] = v; // inner (interpreted) keys win
      continue;
    }
    if (key in out) continue; // first occurrence wins (kernel duplicates are identical)
    const bare = !/^["']/.test(rawVal);
    if (key === "key" && bare) out[key] = decodeAuditKey(rawVal);
    else out[key] = ENCODED_NAMES.has(key) && bare ? decodeAuditHex(rawVal) : unquote(rawVal);
  }
  return out;
}

// After this byte an enriched log repeats the record's values in readable form. The copies are not read:
// they would join the last value, and a socket path in them can hold words that look like fields (#4231).
const ENRICHED_MARK = "\u001d";

function parseAuditLine(text: string, dateOrder: DateOrder | null): AuditLine | null {
  const line = text.split(ENRICHED_MARK, 1)[0];
  const readable = parseReadableAuditLine(line, dateOrder);
  if (readable) return readable;
  const typeM = RE_TYPE.exec(line);
  if (!typeM) return null;
  const auditM = RE_MSG_AUDIT.exec(line);
  if (!auditM) return null;
  const tsMs = Number(auditM[1]) * 1000 + Number(auditM[2]);
  const serial = auditM[3];
  // Parse pairs from after the "msg=audit(...):" header so we don't re-capture it.
  const headerEnd = line.indexOf("):", auditM.index);
  const body = headerEnd >= 0 ? line.slice(headerEnd + 2) : line;
  const command = collectorCommand(typeM[1], body);
  const parsed = parseFields(command ? command.rest : body);
  // The header is skipped above, so a leading node= would be lost; a body node (AUOMS) still wins.
  const leadNode = RE_LEADING_NODE.exec(line)?.[1];
  const fields = leadNode && !parsed["node"] ? { ...parsed, node: leadNode } : parsed;
  return {
    type: typeM[1],
    serial,
    tsMs,
    stamp: `${tsMs}:${serial}`,
    fields: command ? { ...fields, [command.field]: command.text } : fields,
  };
}

// ───────────────────────────── grouping + mapping ─────────────────────────────

/** One logical audit event. Exported for documents that hold the same records in another layout (#4164). */
export interface AuditEvent {
  serial: string;
  tsMs: number;
  printed?: string; // the local time of the readable form (#4237)
  types: string[];
  fields: Fields; // merged across records (context types fill in exe/argv/path/addr)
  argv: string[]; // EXECVE args, hex-decoded
  pathNames: string[]; // PATH name= entries
  saddr?: string; // SOCKADDR saddr=, or the collector's saddr_r=
}

// EXECVE arguments are a0,a1,…; each may be hex-encoded (spaces / quotes) or quoted.
function execveArgv(f: Fields): string[] {
  const argc = Number(f["argc"]);
  const n = Number.isFinite(argc) && argc > 0 && argc < 512 ? argc : 64;
  const argv: string[] = [];
  for (let i = 0; i < n; i++) {
    const v = f[`a${i}`];
    if (v == null) {
      if (i >= argc) break;
      else continue;
    }
    argv.push(decodeAuditHex(v));
  }
  return argv;
}

// Pick the primary (most security-significant) record type of a logical event.
function primaryType(types: string[]): string {
  let best: string | undefined;
  let bestRank = Infinity;
  for (const t of types) {
    if (CONTEXT_TYPES.has(t)) continue;
    const def = AUDIT_TYPES[t];
    const r = def ? SEVERITY_RANK[def.severity] : 3.5; // an unknown non-context type ranks just below Low
    if (r < bestRank) {
      bestRank = r;
      best = t;
    }
  }
  if (best) return best;
  if (types.includes("SYSCALL")) return "SYSCALL";
  return types[0] ?? "UNKNOWN";
}

// Programs write the result as a word. The kernel writes its own records with a number, 0 for a
// failure, and `ausearch -i` prints that 0 as "no" (#4177).
const FAILED_RESULTS = new Set(["failed", "fail", "0", "no"]);

function isFailure(f: Fields): boolean {
  const res = (f["res"] ?? "").toLowerCase();
  const success = (f["success"] ?? "").toLowerCase();
  return FAILED_RESULTS.has(res) || success === "no";
}

// Account reference for the description / asset graph (the acct username, else uid/auid).
function account(f: Fields): string {
  const acct = (f["acct"] ?? f["uid"] ?? f["auid"] ?? "").trim();
  return acct && acct !== "-" && acct !== "unset" && acct !== "4294967295" ? acct : "";
}

export function mapAuditEvent(ev: AuditEvent, iocSink: Map<string, SiemIoc>): AuditRow {
  const f = ev.fields;
  const ptype = primaryType(ev.types);
  const def = calmAuditType(ptype, f) ??
    AUDIT_TYPES[ptype] ?? { label: ptype.replace(/_/g, " ").toLowerCase(), severity: "Info" };

  const exe = (f["exe"] ?? "").trim();
  const comm = (f["comm"] ?? "").trim();
  // AUOMS resolves the uid to a name in `user=`, in its sudo records too; prefer it over the number.
  const sudoUser = ptype === "USER_CMD" && !ev.printed && !f["user"]?.startsWith("unknown-uid(");
  const auomsUser = ptype.startsWith("AUOMS_") || sudoUser ? (f["user"] ?? "").trim() : "";
  const acct = auomsUser && auomsUser !== "unset" ? auomsUser : account(f);
  const node = (f["node"] ?? "").trim();
  const cmdLine = ev.argv.length
    ? ev.argv.join(" ")
    : decodeAuditHex(f["cmdline"] ?? f["proctitle"] ?? f["cmd"] ?? "");
  const key = (f["key"] ?? "").trim();
  const failed = isFailure(f);

  let severity = def.severity;
  const mitre = [...(def.mitre ?? [])];

  // T1059 only when the program that ran is a shell or script interpreter. EXECVE and ANOM_EXEC
  // used to carry it for every program, which made every executed command read as scripting.
  if (ptype === "EXECVE" || ptype === "AUOMS_EXECVE" || ptype === "ANOM_EXEC") {
    for (const t of interpreterTechniques(exe || ev.argv[0] || comm)) if (!mitre.includes(t)) mitre.push(t);
  }

  // Failed authentication → brute-force signal.
  if (failed && (ptype === "USER_LOGIN" || ptype === "USER_AUTH" || ptype === "USER_ACCT")) {
    severity = worst(severity, "Medium");
    if (!mitre.includes("T1110")) mitre.push("T1110");
  }
  // A watched-rule hit (admin assigned an audit key) on an otherwise-context event is worth a floor.
  if (hasWatchKey(ptype, key) && (CONTEXT_TYPES.has(ptype) || ptype === "AUOMS_SYSCALL")) {
    severity = worst(severity, "Low");
  }
  // Suspicious command line → bump + MITRE.
  const cmdBlob = `${exe} ${cmdLine}`;
  const housekeeping = isCronHousekeeping(exe, cmdLine);
  for (const s of SUSP_CMD) {
    if (housekeeping && s.re === PERSISTENCE_COMMAND_RE) continue;
    if (s.re.test(cmdBlob)) {
      severity = worst(severity, "Medium");
      for (const t of s.mitre) if (!mitre.includes(t)) mitre.push(t);
    }
  }
  // A secret in the command is graded as in the shell history (#4254).
  const spill = loggedSecretSignal(cmdLine);
  if (spill) severity = worst(severity, "Medium");
  for (const t of spill?.mitre ?? []) if (!mitre.includes(t)) mitre.push(t);

  // ── IOCs ──
  if (exe && exe !== "(null)") {
    addIoc(iocSink, "process", baseName(exe));
    if (exe.includes("/")) addIoc(iocSink, "file", exe.slice(0, 300));
  }
  if (comm && comm !== "(null)" && comm !== baseName(exe)) addIoc(iocSink, "process", comm);
  if (ev.argv[0] && ev.argv[0].includes("/")) addIoc(iocSink, "file", ev.argv[0].slice(0, 300));
  for (const name of ev.pathNames) if (name.includes("/")) addIoc(iocSink, "file", name.slice(0, 300));
  // Remote login source: addr (USER records) or decoded SOCKADDR.
  const addr = (f["addr"] ?? "").trim();
  if (addr) {
    const ip = cleanIp(addr);
    if (ip) addIoc(iocSink, "ip", ip);
  }
  const hostField = (f["hostname"] ?? "").trim();
  if (hostField && hostField !== "?" && hostField !== "(null)") {
    if (IPV4.test(hostField)) {
      const ip = cleanIp(hostField);
      if (ip) addIoc(iocSink, "ip", ip);
    } else if (DOMAIN.test(hostField)) addIoc(iocSink, "domain", hostField.toLowerCase());
  }
  const authEvent = ptype === "USER_LOGIN" || ptype === "USER_AUTH" || ptype === "USER_ACCT";
  const caller = cleanIp(addr);
  const saddrInfo = ev.saddr ? decodeSaddr(ev.saddr) : null;
  // What the socket address is: where a connection or a send went, the far end that called, or the
  // machine's own address (#4215, #4231).
  const saddrRole = caller || authEvent ? "source" : socketRole(f["syscall"] ?? "");
  const bound = saddrRole === "own" ? saddrInfo : null;
  const farEnd = bound ? null : saddrInfo;
  const farIp = cleanIp(farEnd?.ip ?? "");
  if (farIp) addIoc(iocSink, "ip", farIp);

  // ── description ──
  let description = `auditd ${def.label} (${ptype})`;
  if (acct) description += ` — acct=${acct}`;
  if (cmdLine) description += ` | cmd=${oneLine(cmdLine).slice(0, 200)}`;
  else if (exe) description += ` | exe=${exe}`;
  const target = failedStartTarget(f, ev.argv, ev.pathNames[0]);
  if (target) description += ` | target=${boundedTextTo(target, 200)}`;
  if (failed) description += " | res=failed";
  if (bound) description += ` | ${boundText(bound.ip, bound.port)}`;
  else if (addr || farEnd) description += ` | addr=${addr || farEnd?.ip}`;
  if (hostField && hostField !== "?") description += ` (from ${hostField})`;
  const term = (f["terminal"] ?? f["tty"] ?? "").trim();
  if (term && term !== "(none)" && term !== "?") description += ` term=${term}`;
  if (key && key !== "(null)") description += ` key=${key}`;
  if (node) description += ` @ ${node}`;
  description = description.slice(0, 600);

  // The machine, account and program stay whole: web-101 and web-102 are two machines (#4164), and
  // 1001 and 1002 two accounts. Only the command has numbers that change on each run (#4183).
  const who = `${node}|${ptype}|${acct}|${baseName(exe)}${bound ? `|bound ${bound.ip}` : ""}`;
  // A sign-in that worked must not disappear into the refused ones before it (#4177).
  const result = failed ? "failed" : "not-failed";
  const what = `${target ? `target ${foldRunNumbers(target)}|` : ""}${foldRunNumbers(oneLine(cmdLine))}`;
  const aggKey = boundedAggKey(`auditd|${result}|${who}|${what}`.toLowerCase());

  const procName = baseName(exe) || comm || undefined;
  const timestamp = ev.tsMs > 0 ? new Date(ev.tsMs).toISOString() : "";
  const pidRaw = Number(f["pid"]);
  const pid = Number.isInteger(pidRaw) && pidRaw > 0 ? pidRaw : undefined;
  const isOutgoing = saddrRole === "destination";
  const destinationAddress = isOutgoing ? farEnd?.ip : undefined;
  const sourceAddress = isOutgoing ? undefined : caller || farEnd?.ip;
  const saddrField = ptype.startsWith("AUOMS_") ? "saddr_r" : "SOCKADDR.saddr";
  const splitAddress: AuditRow["splitAddress"] = caller
    ? { address: caller, kind: "caller", role: "source" }
    : authEvent
      ? undefined
      : connectionAddress(farIp, saddrRole, saddrField);
  const canonical = createCanonicalEvent({
    event: {
      category: authEvent ? "authentication" : procName || cmdLine ? "process" : "other",
      type: authEvent ? "logon" : procName || cmdLine ? "observation" : ptype.toLowerCase(),
      // Not a sign-in: only a failure is stated by the record itself (#4150).
      ...(failed ? { outcome: "failed" } : authEvent ? { outcome: "success" } : {}),
    },
    ...(acct
      ? {
          actor: {
            kind: "account",
            id: acct,
            ...(!/^\d+$/.test(acct) ? { name: acct } : {}),
          },
          account: {
            id: acct,
            ...(!/^\d+$/.test(acct) ? { name: acct } : {}),
          },
        }
      : {}),
    ...(node ? { target: { kind: "host", name: node } } : {}),
    ...(authEvent
      ? {
          authentication: { sessionId: ev.serial, mechanism: ptype.toLowerCase() },
          ...(term ? { session: { id: ev.serial, terminal: term } } : { session: { id: ev.serial } }),
        }
      : {}),
    ...(sourceAddress
      ? {
          network: {
            source: {
              address: sourceAddress,
              provenance: "edge-observed",
              ...(saddrInfo?.port ? { port: saddrInfo.port } : {}),
            },
          },
        }
      : {}),
    ...(destinationAddress
      ? {
          network: {
            destination: {
              address: destinationAddress,
              ...(saddrInfo?.port ? { port: saddrInfo.port } : {}),
            },
          },
        }
      : {}),
    // The record's own `addr` only: the address of a SOCKADDR is where a connection went (#4190).
    ...(caller ? { labelAddresses: [{ address: caller, role: "source" as const }] } : {}),
    ...(procName || exe || cmdLine || pid
      ? {
          process: {
            ...(pid ? { pid } : {}),
            ...(procName ? { name: procName } : {}),
            ...(exe ? { executable: exe } : {}),
            ...(cmdLine ? { commandLine: cmdLine } : {}),
          },
        }
      : {}),
    ...(ev.pathNames[0]
      ? {
          file: { path: ev.pathNames[0], name: baseName(ev.pathNames[0]) },
        }
      : {}),
    time: auditTime(ev.tsMs, ev.printed),
    evidence: {
      rawRecords: [{ source: "auditd", locator: `serial:${ev.serial}`, recordId: ev.serial }],
    },
    producer: {
      importer: "auditd",
      parserVersion: "1",
      mappingVersion: "auditd-v1",
      ruleVersions: ["auditd-severity-v1"],
    },
    rawFieldMap: {
      "time.observed": ["msg=audit"],
      ...(acct ? { "actor.id": ["acct", "uid", "auid"], "account.id": ["acct", "uid", "auid"] } : {}),
      ...(node ? { "target.name": ["node"] } : {}),
      ...(procName ? { "process.name": ["exe", "comm"] } : {}),
      ...(exe ? { "process.executable": ["exe"] } : {}),
      ...(cmdLine ? { "process.commandLine": ["EXECVE.a0..aN", "cmdline", "proctitle", "cmd"] } : {}),
      ...(sourceAddress ? { "network.source.address": ["addr", "hostname", saddrField] } : {}),
      ...(destinationAddress ? { "network.destination.address": [saddrField] } : {}),
      ...(caller ? { labelAddresses: ["addr"] } : {}),
    },
  });
  return {
    timestamp,
    description,
    severity,
    mitre,
    aggKey,
    canonical,
    sources: ["auditd"],
    ...(node ? { asset: node } : {}),
    ...(exe && exe.includes("/") ? { path: exe } : {}),
    ...(procName ? { processName: procName } : {}),
    ...(sourceAddress ? { srcIp: sourceAddress } : {}),
    ...(destinationAddress ? { dstIp: destinationAddress } : {}),
    ...(saddrInfo?.port ? { port: saddrInfo.port } : {}),
    ...(splitAddress ? { splitAddress } : {}),
  };
}

// ───────────────────────────── aureport tabular fallback ─────────────────────────────

// An `aureport` numbered row: "1. 04/01/2024 10:00:00 <columns…>". Column meaning varies per
// report (-au/-x/-f/…), so we keep the row whole as an Info evidence event at its own time and
// scrape any IP out of it. (The rich mapping is for the audit-record format above.) Only a refused
// sign-in has a shape of its own, and the grade of the raw record (#4194).
const RE_AUREPORT = /^\s*\d+\.\s+(\d{2})\/(\d{2})\/(\d{4})\s+(\d{2}:\d{2}:\d{2})\s+(.*)$/;
// The audit event's own number, different on every row: the last column, or the first one of the
// event report (`<number> <TYPE> <account> <yes|no>`). Every other number is evidence (#4183).
const RE_AUREPORT_EVENT = /(?<=\s)\d+$|^\d+(?=\s+[A-Z][A-Z0-9_]*\s+\S+\s+(?:yes|no)$)/;
// A refused row of the event report, whose first column after the number is the record type.
const RE_AUREPORT_REFUSED_TYPE = /^\d+ (\w+) \S+ no$/;
const RE_IPV4_G = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;

function mapAureportRow(m: RegExpMatchArray, iocSink: Map<string, SiemIoc>): AuditRow {
  const [, mm, dd, yyyy, time, rest] = m;
  const iso = `${yyyy}-${mm}-${dd}T${time}Z`;
  const d = new Date(iso);
  const body = oneLine(rest);
  for (const ip of body.matchAll(RE_IPV4_G)) {
    const c = cleanIp(ip[0]);
    if (c) addIoc(iocSink, "ip", c);
  }
  const failed = /\bno\b\s*$|\bfailed\b/i.test(body);
  // Only a record type that means it is password guessing: a refused file open is not (#4215).
  const refusedType = RE_AUREPORT_REFUSED_TYPE.exec(body)?.[1] ?? "";
  const isGuessing = AUDIT_TYPES[refusedType]?.mitre?.includes("T1110") ?? false;
  const { key = body, ...signIn } = refusedTableSignIn(body) ?? {};
  return {
    timestamp: Number.isNaN(d.getTime()) ? "" : d.toISOString(),
    description: `aureport: ${body}`.slice(0, 600),
    severity: failed ? "Low" : "Info",
    mitre: isGuessing ? ["T1110"] : [],
    aggKey: boundedAggKey(`aureport|${key.replace(RE_AUREPORT_EVENT, "#")}`.toLowerCase()),
    sources: ["auditd"],
    ...signIn,
  };
}

// ───────────────────────────── top-level parse ─────────────────────────────

// One unit the importer maps to one event: a logical audit event (its records' lines) or an
// aureport row (its line).
type AuditUnit =
  | { kind: "event"; ev: AuditEvent; node: string; lines: string[] }
  | { kind: "aureport"; row: RegExpMatchArray; line: string };

interface ReadAudit {
  units: AuditUnit[];
  events: number;
  aureportRows: number;
  unparsed: number;
  hostname: string;
  localClock: boolean;
  untimed: number;
}

type EventUnit = Extract<AuditUnit, { kind: "event" }>;

// The unit a record with this stamp joins. An aggregated (audisp-remote) log holds several hosts
// whose stamps can collide, so two records only split when both name a node and the nodes differ;
// a record with no node joins the event its stamp-mates name (#3369).
function findEventUnit(units: readonly EventUnit[] | undefined, node: string): EventUnit | undefined {
  if (!units) return undefined;
  return units.find((u) => !node || !u.node || u.node === node);
}

function readAudit(text: string): ReadAudit {
  const lines = text.split(/\r\n|\r|\n/);
  const hostTally = new Map<string, number>();
  const byStamp = new Map<string, EventUnit[]>();
  const eventUnits: EventUnit[] = [];
  const aureport: AuditUnit[] = [];
  let unparsed = 0;
  const dateOrder = readableDateOrder(lines);

  for (const line of lines) {
    const l = line.trim();
    if (!l || l === "----") continue; // ausearch record separator
    if (l.startsWith("time->")) continue; // ausearch's default form; the epoch is in msg=audit

    const parsed = parseAuditLine(l, dateOrder);
    if (!parsed) {
      const am = RE_AUREPORT.exec(l);
      if (am) aureport.push({ kind: "aureport", row: am, line: l });
      else unparsed++; // neither an audit record nor an aureport row
      continue;
    }

    // An audit event is named by its whole `audit(<time>:<serial>)` stamp: serials restart at boot, so
    // the same serial at a different time is a different event.
    const node = (parsed.fields["node"] ?? "").trim();
    let unit = findEventUnit(byStamp.get(parsed.stamp), node);
    if (unit && !unit.node && node) unit.node = node; // a later record names the host
    if (!unit) {
      const ev: AuditEvent = {
        serial: parsed.serial,
        tsMs: parsed.tsMs,
        ...(parsed.printed ? { printed: parsed.printed } : {}),
        types: [],
        fields: {},
        argv: [],
        pathNames: [],
      };
      unit = { kind: "event", ev, node, lines: [] };
      byStamp.set(parsed.stamp, [...(byStamp.get(parsed.stamp) ?? []), unit]);
      eventUnits.push(unit);
    }
    unit.lines.push(l);
    const ev = unit.ev;
    if (!ev.types.includes(parsed.type)) ev.types.push(parsed.type);
    if (parsed.tsMs && (!ev.tsMs || parsed.tsMs < ev.tsMs)) ev.tsMs = parsed.tsMs;

    // Merge fields — first non-empty wins per key, so the SYSCALL exe/comm survives later context.
    for (const [k, v] of Object.entries(parsed.fields)) if (!(k in ev.fields)) ev.fields[k] = v;

    if (parsed.type === "EXECVE") ev.argv = execveArgv(parsed.fields);
    if (parsed.type === "PATH" && parsed.fields["name"])
      ev.pathNames.push(decodeAuditHex(parsed.fields["name"]));
    if (parsed.type === "SOCKADDR" && parsed.fields["saddr"]) ev.saddr = parsed.fields["saddr"];
    // The collector's own `saddr=` is the readable form, with the bytes of the port swapped (#4231).
    if (parsed.type.startsWith("AUOMS_") && parsed.fields["saddr_r"]) ev.saddr = parsed.fields["saddr_r"];

    if (node) hostTally.set(node, (hostTally.get(node) ?? 0) + 1);
  }

  const hostname = [...hostTally.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "";
  return {
    units: [...eventUnits, ...aureport],
    events: eventUnits.length,
    aureportRows: aureport.length,
    unparsed,
    hostname,
    localClock: eventUnits.some(({ ev }) => ev.printed && ev.tsMs > 0),
    untimed: eventUnits.filter(({ ev }) => ev.printed && !ev.tsMs).length,
  };
}

const mapUnit = (u: AuditUnit, iocSink: Map<string, SiemIoc>): AuditRow =>
  u.kind === "event" ? mapAuditEvent(u.ev, iocSink) : mapAureportRow(u.row, iocSink);

function finishAudit(
  text: string,
  read: ReadAudit,
  rows: MappedEvent[],
  iocSink: Map<string, SiemIoc>,
  opts: AuditdImportOptions,
  gate: { duplicates: number; provenance?: AggregateProvenance } = { duplicates: 0 },
): AuditdParseResult {
  const total = read.events + read.aureportRows;
  const format = read.events > 0 ? "auditd" : read.aureportRows > 0 ? "aureport" : "empty";
  const mapped = opts.aggregate === false ? rows : splitByCallerAddress(foldPortTests(rows));

  const { events, groups } = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(gate.provenance ? { provenance: gate.provenance } : {}),
  });
  const finalEvents = stampSourceArtifactHash(events, text);
  opts.debug?.skipped("unparseable_line", read.unparsed);
  opts.debug?.fallback("aureport_rows", read.aureportRows);
  recordMappedAggregation(opts.debug, mapped, opts.minSeverity, { groups, kept: events.length });

  const represented = finalEvents.reduce((n, e) => n + (e.count ?? 1), 0);

  return {
    events: finalEvents,
    iocs: [...iocSink.values()].slice(0, opts.maxIocs ?? 5000),
    total,
    kept: finalEvents.length,
    dropped: Math.max(0, total - gate.duplicates - represented),
    groups,
    format,
    hostname: read.hostname,
    localClock: read.localClock,
    untimed: read.untimed,
  };
}

export function parseAuditdLog(text: string, opts: AuditdImportOptions = {}): AuditdParseResult {
  const read = readAudit(text);
  const iocSink = new Map<string, SiemIoc>();
  const mapped = read.units.map((u) => mapUnit(u, iocSink));
  return finishAudit(text, read, mapped, iocSink, opts);
}

/**
 * The import path (#3361): every logical audit event (and aureport row) is classified against the
 * case's record ledger before it is aggregated, so an event an earlier, overlapping export already
 * brought in is not counted again. Identity is the event's node + `audit(<time>:<serial>)` stamp; an
 * aureport row, or an event with no readable time (#4237), is its lines. Without a ledger this is
 * parseAuditdLog.
 */
export async function parseAuditdLogGated(
  text: string,
  opts: AuditdImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<AuditdParseResult> {
  const ledger = opts.recordLedger;
  if (!ledger) return parseAuditdLog(text, opts);
  const read = readAudit(text);
  const iocSink = new Map<string, SiemIoc>();
  const identifyLine = createLineIdentifier("auditd");
  const { rows, duplicates } = await gateMappedRecords(
    ledger,
    read.units,
    (u) => {
      if (u.kind === "aureport") return identifyLine(u.line, mapAureportRow(u.row, new Map()).timestamp);
      if (u.ev.printed && !u.ev.tsMs) return identifyLine(u.lines.join("\n"), "");
      return auditdEventIdentity(u.node, u.ev.tsMs, u.ev.serial, u.lines);
    },
    (u) => mapUnit(u, iocSink),
  );
  return finishAudit(text, read, rows, iocSink, opts, { duplicates, provenance: ledger.provenance });
}
