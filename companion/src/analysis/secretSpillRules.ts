// Deterministic "credential material in plaintext" grading, applied to event TEXT rather than to a
// process command line. This is the surface-agnostic sibling of `tradecraftRules.ts`, and it exists
// for the same reason that module's Linux section does: the SAME secret graded differently — or not
// at all — depending on which importer happened to carry it.
//
// Measured on the EvidenceForge `spillage-full-matrix-test` benchmark (11 planted secrets across 5
// surfaces): every one was extracted correctly, but only 2 reached the forensic timeline, and both
// only because they happened to ride inside a Windows Sysmon EID 1 process-create event that the
// Sysmon grader already scored. The AWS key in bash history, the Slack token and shared secret in
// syslog, the GCP key / fine-grained PAT / Stripe key / JWT in web-log URLs and Referer headers,
// and the database URI in Linux ECAR process telemetry ALL graded Info — and Info is demoted to the
// analyst-only super-timeline, which AI synthesis never reads. Nine of eleven spills were therefore
// invisible to the model no matter how good the model was. Grading belongs here, in one shared
// table every importer consults, not in whichever importer got lucky.
//
// Severity contribution is Medium, never High, and that is deliberate. A structurally-valid token
// in a log line is a real exposure and must be VISIBLE to synthesis, but it is a lead rather than a
// verdict: the value may be revoked, a test fixture, or an example in documentation. This mirrors
// the "weak" tier in tradecraftRules (dual-use → Medium) and the same call bashHistoryImport
// already makes for `cat .env`.
//
// False-positive discipline (see the "does not fire on ordinary text" tests): every rule is
// anchored on a vendor-specific literal prefix plus a minimum length of key material, so ordinary
// auth chatter ("Failed password for invalid user admin", "authentication failure") cannot match.
// Values that are already masked / redacted are excluded — re-flagging a redacted value
// manufactures a Medium out of evidence that the secret was handled correctly. Masking is judged
// per OCCURRENCE, never per line: the first version ran the mask check over the whole line once,
// before any rule, and a `note=REDACTED` anywhere on the line hid a real token beside it (#930
// item 3 found it while reusing this table on decoded request targets).
//
// Pure + table-driven + unit-tested. No AI.

import { createHash } from "node:crypto";

export interface SecretSpillRule {
  /** Vendor/family label, matching the EvidenceForge spillage family names. */
  family: string;
  re: RegExp;
  /**
   * A sign-in token, which an application may renew each time, or a password, which could be guessed
   * from a digest of it: the value does not tell one row from another (`keys` below, #4146).
   */
  changing?: true;
}

// A run of characters that reads as MASKED rather than as key material: three or more consecutive
// mask characters, or a bracketed redaction marker. Checked against each occurrence's own text.
const MASKED = /\*{3,}|x{6,}|•{3,}|\[?\bREDACTED\b\]?|<[A-Z_]{3,}>|\.{5,}/i;

// Key material must not be a single repeated character (AAAAAAAA…) — generator placeholders and
// column-padding both look like that, and neither is a secret.
const DEGENERATE = /^(.)\1+$/;

// A port followed by a property (`1433;database=…;user=name@server`) is what the address rule reads as
// a password in a SQL Server string, up to the at-sign of the user name (#4263).
const PORT_AND_PROPERTIES = /^\d{1,5};/;

// A database address with a variable or a template name where the password goes (`$DB_PASSWORD`,
// `${DB_PASSWORD}`, `%DB_PASSWORD%`, `{{password}}`) exposes nothing (#4236). Case-sensitive on purpose:
// a mixed-case value after a bare `$` (`$ecretPass1`) is a password.
const VARIABLE_NAME = /^(?:\$\{[^}]+\}|\$(?:[A-Z_][A-Z0-9_]*|[a-z_]+)|%\w+%|\{\{?\w+\}?\})$/;

export const SECRET_SPILL_RULES: SecretSpillRule[] = [
  // ───────────── Cloud provider keys ─────────────
  // AWS access key id: AKIA/ASIA/AGPA/AIDA + 16 uppercase-alnum. The prefix is assigned by AWS and
  // does not occur in prose, so the literal + fixed length is enough on its own.
  { family: "aws_iam", re: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[A-Z0-9]{16}\b/ },
  // Google/GCP API key: AIza + 35 url-safe chars.
  { family: "gcp_api_key", re: /\bAIza[A-Za-z0-9_-]{35}\b/ },

  // ───────────── Source-control tokens ─────────────
  // Fine-grained PAT first: `github_pat_` would also satisfy a loose `ghp_`-style rule, and matching
  // the more specific family keeps the reported label accurate.
  { family: "github_fine_pat", re: /\bgithub_pat_[A-Za-z0-9_]{50,}\b/ },
  // Classic PAT / OAuth / refresh / server / user-to-server tokens: 36+ chars after the prefix.
  { family: "github_pat", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/ },

  // ───────────── SaaS tokens ─────────────
  // Slack bot/user/app/refresh token: xoxb- / xoxp- / xoxa- / xoxr- / xoxs- plus at least two
  // hyphen-separated segments, the last of which is the secret half.
  { family: "slack_token", re: /\bxox[baprs]-[A-Za-z0-9]{8,}-[A-Za-z0-9-]{16,}\b/ },
  // Stripe secret / restricted key. The publishable `pk_` prefix is deliberately NOT here: it is
  // designed to be public and appears in every checkout page's source.
  { family: "stripe_key", re: /\b(?:sk|rk)_(?:test|live)_[A-Za-z0-9]{16,}\b/ },

  // ───────────── AI provider keys (#4142) ─────────────
  // The start of a key alone also starts names (a deployment, a host), so the rest of its structure is
  // asked for. The lengths follow the gitleaks rules (MIT). No edge guard: the structure is enough, and a
  // key may stand right after a URL-encoded character (`%3Dsk-…`). anonSecrets.ts masks each of them.
  // OpenAI: a project, service account or admin key, and the older key. Both hold its "OpenAI" marker.
  {
    family: "openai_key",
    re: /sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ[A-Za-z0-9_-]{58}/,
  },
  { family: "openai_key", re: /sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}/ },
  // Anthropic: the kind and its version come first (api03, admin01, oat01, …); the key ends in AA.
  { family: "anthropic_key", re: /sk-ant-[a-z]{2,10}\d{2}-[A-Za-z0-9_-]{80,120}AA(?![A-Za-z0-9_-])/ },

  // ───────────── Structured tokens ─────────────
  // JWT: three base64url segments. The header segment is anchored on the `eyJ` that any JSON header
  // base64-encodes to, and BOTH remaining segments are required so a bare header (which carries no
  // secret) does not match.
  { family: "jwt", changing: true, re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/ },

  // ───────────── Connection strings ─────────────
  // A database/broker URI carrying inline credentials — `scheme://user:password@host`. The password
  // group is required, so an ordinary credential-free DSN (`postgres://db-01:5432/reports`) does not
  // match. `:` and `@` are excluded from the password class so a bare `host:port` cannot masquerade.
  // The password is the captured value, so masking is judged on it alone — a redacted USERNAME
  // beside a real password is still a spill. A Redis login has no user name, so that part can be empty
  // (`redis://:password@host`, #4236); `rediss` is the same address over TLS. A driver name can follow the
  // scheme, as Python writes it (`mysql+pymysql://`, #4254). LOGIN_SCHEMES in anonSecrets.ts masks them all.
  {
    family: "db_uri",
    changing: true,
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|mssql|sqlserver|jdbc:[a-z]+|ftps?|sftp)(?:\+[a-z0-9]{1,20})?:\/\/[^\s:/@]*:([^\s:/@]{4,})@/i,
  },

  // SQL Server takes its password as a property after the address: `;user=a@b;password=…` behind the
  // port of a JDBC address (#4263). Both repeats are bounded: unbounded, the scan was slow on repeated
  // input.
  {
    family: "db_uri",
    changing: true,
    re: /\bsqlserver(?:\+[a-z0-9]{1,20})?:\/\/[^\s;"'@]+(?:;[^\s;"']{0,200}){0,20}?;password=([^\s;"']{4,})/i,
  },

  // ───────────── Generic assigned secrets ─────────────
  // The catch-all, and the only rule that is not anchored on a vendor literal — so it is the most
  // constrained. A credential NOUN, then an assignment (`=`/`:`) or a single space, then 12+ chars
  // of material that must contain BOTH cases plus a digit or punctuation mark. That last constraint
  // is what separates `shared secret EvidenceForgeFake-wPndDbHjZm!` (flagged) from
  // `password authentication failed` and `Starting Secret Service daemon` (not flagged) — ordinary
  // English words following the noun are single-case and carry no digits or symbols.
  // The value class holds `&`, so that a password with one stays whole; `ownValue` below takes off
  // the parameters behind a value in a web address or a form body before it is judged (#4272).
  {
    family: "password_generic",
    changing: true,
    re: /\b(?:pass(?:word|wd|phrase)?|pwd|secret|api[_-]?key|api[_-]?token|auth[_-]?token|access[_-]?token|bearer)\b["']?\s*[=:]?\s*["']?([A-Za-z0-9][A-Za-z0-9!@#$%^&*()_+=.,\/~-]{11,})/i,
  },
];

/**
 * Where the next parameter of a form body starts. The name must look like one, so that the `&` of a
 * password is not read as a separator; `==` is padding at the end of a value, not an assignment.
 */
const NEXT_PARAMETER = /&(?=[A-Za-z_][A-Za-z0-9_.%-]{0,63}=(?!=))/;
/** What stands before a parameter of a query string, where every `&` ends the value. */
const QUERY_BEFORE = /(?:[?&]|&amp;)$/;

/**
 * The part of a generic match that is the secret itself. Without this the parameters behind it add
 * length, case and symbols, and a password passes or fails by its position (#4272). A quoted value
 * is whole. `at` is where the noun starts, `match` ends with `value`.
 */
function ownValue(text: string, at: number, match: string, value: string): string {
  const quote = match.charAt(match.length - value.length - 1);
  if (quote === '"' || quote === "'") return value;
  const inQuery = QUERY_BEFORE.test(text.slice(Math.max(0, at - 5), at));
  const end = inQuery ? value.indexOf("&") : value.search(NEXT_PARAMETER);
  return end < 0 ? value : value.slice(0, end);
}

// PowerShell reads an unquoted Verb-Noun word after `$name =` as a command to run, so the variable is
// filled from it and the line holds no secret (#4276). Elsewhere such a word can be the value.
const POWERSHELL_VERBS =
  "Add|Clear|Close|Convert|ConvertFrom|ConvertTo|Copy|Enter|Exit|Export|Find|Format|Get|Grant|Import|" +
  "Initialize|Invoke|Join|Move|New|Open|Out|Protect|Read|Receive|Register|Remove|Request|Resolve|" +
  "Search|Select|Send|Set|Split|Start|Test|Unlock|Unprotect|Update|Wait|Write";
const COMMAND_NAME = new RegExp(`^(?:${POWERSHELL_VERBS})-[A-Z][A-Za-z]*\\)*$`);
const VARIABLE_BEFORE = /\$\{?(?:(?:env|script|global|local|private|using):)?$/i;
const UNQUOTED_ASSIGNMENT = /^[A-Za-z_-]+\}?\s*=\s*$/;
// ConvertTo-SecureString with the password written out, after any switches. In double quotes a value
// that starts with `$` is a variable. A command line can escape the quote (`\"`).
const LITERAL_ARGUMENT = /^(?:\s+-[A-Za-z]+)*\s+\\{0,8}(?:'[^'\r\n]|"(?![$"])[^\r\n])/;

/** Whether a generic match is a PowerShell variable filled by a command, and not by a value. */
function namesACommand(text: string, at: number, match: string, value: string): boolean {
  if (!COMMAND_NAME.test(value)) return false;
  if (!UNQUOTED_ASSIGNMENT.test(match.slice(0, match.length - value.length))) return false;
  if (!VARIABLE_BEFORE.test(text.slice(Math.max(0, at - 10), at))) return false;
  const end = at + match.length;
  return value !== "ConvertTo-SecureString" || !LITERAL_ARGUMENT.test(text.slice(end, end + 200));
}

// The real occurrences, in order. Each is inspected, until the caller stops or the text ends. A
// masked-shaped occurrence — `AKIAXXXX…` (a vendor's own masked example), `password=****…` — is
// evidence of correct handling and is skipped, but it must not hide a real token later on the same
// line, and no occurrence cap is applied: a cap of N is exactly N decoys before the real key.
// Exhaustion is bounded by the caller's text — every caller passes ONE line (a command, a syslog
// message, a request line + Referer). The global regex is built per call from the rule's source: a
// shared `/g` instance carries `lastIndex` between calls, and a leaked index skips the start of the
// next line.
export function* realOccurrences(rule: SecretSpillRule, text: string): Generator<string> {
  const re = new RegExp(rule.re.source, rule.re.flags.includes("g") ? rule.re.flags : `${rule.re.flags}g`);
  for (let m = re.exec(text); m; m = re.exec(text)) {
    // Masking is judged on the secret-bearing VALUE (the capture group where a rule has one), not
    // the whole match: a redacted username beside a real password is still a spill. The generic
    // rule's value, on its own, must also clear the key-material gate.
    const material =
      rule.family === "password_generic" ? ownValue(text, m.index, m[0], m[1]) : (m[1] ?? m[0]);
    const called = rule.family === "password_generic" && namesACommand(text, m.index, m[0], m[1]);
    if (!called && exposes(rule.family, material)) {
      yield m[0];
      continue;
    }
    // A rejected occurrence may have swallowed the NEXT value — the generic value class runs over
    // `&`, `=` and `,`, so `TOKEN=xxxxxxxxxxxx&TOKEN=<real>` is one match whose masked head hides
    // the real tail. Resume just past the rejected match's START, not its end.
    re.lastIndex = m.index + 1;
  }
}

const KEY_ID = 16;
/** Tells one key from another without holding it. */
const keyId = (value: string): string => createHash("sha256").update(value).digest("hex").slice(0, KEY_ID);

/** Whether a matched value is a secret in clear, and not a masked one or a name in its place. */
function exposes(family: string, value: string): boolean {
  if (family === "password_generic") return looksLikeKeyMaterial(value);
  if (family === "db_uri" && (VARIABLE_NAME.test(value) || PORT_AND_PROPERTIES.test(value))) return false;
  return !MASKED.test(value);
}

// Extra gate for the generic rule only: the captured value must look like key material rather than
// like the next English word in a sentence.
function looksLikeKeyMaterial(value: string): boolean {
  if (value.length < 12) return false;
  if (DEGENERATE.test(value)) return false;
  if (MASKED.test(value)) return false;
  const hasUpper = /[A-Z]/.test(value);
  const hasLower = /[a-z]/.test(value);
  const hasDigitOrSymbol = /[0-9!@#$%^&*()_+=.,\/~-]/.test(value);
  return hasUpper && hasLower && hasDigitOrSymbol;
}

/**
 * The credential families a piece of event text exposes in plaintext, or null.
 *
 * Surface-agnostic by design: callers pass whatever text they already build for the event
 * description (a shell command, a syslog message, a request line + Referer, a process command
 * line), so the same secret grades identically regardless of which sensor reported it.
 *
 * `keys` holds one id for each different long-lived key, sorted: for a caller that groups its rows and
 * must not fold two keys into one (secretRowVariants.ts). Empty for a `changing` secret.
 */
export function secretSpillSignal(
  text: string,
): { families: string[]; keys: string[]; mitre: string[] } | null {
  if (!text || !text.trim()) return null;

  const families = new Set<string>();
  const keys = new Set<string>();
  for (const rule of SECRET_SPILL_RULES) {
    for (const value of realOccurrences(rule, text)) {
      families.add(rule.family);
      if (rule.changing) break; // one is enough: its value is not read
      keys.add(keyId(value));
    }
  }
  if (!families.size) return null;
  // T1552.001 (Unsecured Credentials: Credentials In Files) is the technique every surface here
  // maps to — the credential is at rest in a log, a history file, or a URL that gets logged.
  return { families: [...families], keys: [...keys].sort(), mitre: ["T1552.001"] };
}
