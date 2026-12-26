// Which secrets one line of a PowerShell transcript's OUTPUT holds (#4162). An attacker who runs commands
// remotely prints a token or a key to carry it out in the output, and output rows are Info, so nothing
// told the analyst or the AI which secret must be revoked.
//
// The vendor shapes come from the shared table (secretSpillRules.ts), except its generic password rule:
// that one fires on ordinary field listings and on the source line PowerShell repeats in an error record.
// The shapes below are for transcript output ONLY. The shared table has many callers (commands, syslog, web
// logs), and none of them asked for these.
//
// Each base64 shape is the fixed start of its file format plus a minimum length, never "long base64", and
// one wrapped line of 64 characters is enough to know it. anonSecrets.ts hides the same shapes from the AI.
//
// The value itself is never returned: a caller gets what kind it is and an id. Pure, no AI.

import { createHash } from "node:crypto";
import { KEY_BEGIN, KEY_HEADER_NAMES, PUTTY_KEY_BEGIN } from "./anonSecrets.js";
import { SECRET_SPILL_RULES, realOccurrences, type SecretSpillRule } from "./secretSpillRules.js";
import type { Severity } from "./stateTypes.js";

export interface PrintedSecret {
  kind: string;
  /** What the analyst reads. */
  label: string;
  severity: Severity;
  mitre: string[];
  /** SHA-256 of the value: tells two values of one kind apart. "" when a digest could be guessed back. */
  id: string;
}

interface PrintedSecretRule extends SecretSpillRule {
  label: string;
  severity: Severity;
  mitre: string;
  noId?: true;
}

const FILE = "T1552.001";
const PRIVATE_KEY = "T1552.004";

const SHARED_LABELS: Readonly<Record<string, string>> = {
  aws_iam: "AWS access key ID",
  gcp_api_key: "Google API key",
  github_fine_pat: "GitHub token",
  github_pat: "GitHub token",
  slack_token: "Slack token",
  stripe_key: "Stripe key",
  openai_key: "OpenAI key",
  anthropic_key: "Anthropic key",
  jwt: "signed access token",
  db_uri: "database address with a password",
};

const SHARED_RULES: readonly PrintedSecretRule[] = SECRET_SPILL_RULES.filter(
  (r) => r.family !== "password_generic",
).map((r) => ({
  ...r,
  label: SHARED_LABELS[r.family] ?? r.family,
  severity: "Medium",
  mitre: FILE,
  // The header of the shared table refuses to digest a password: it could be guessed from the digest.
  ...(r.family === "db_uri" ? { noId: true as const } : {}),
}));

/** "-----BEGIN" in base64: the head of every PEM text. */
const PEM_HEAD = "LS0tLS1CRUdJTi";
/** "-----BEGIN [EC |RSA |ENCRYPTED |OPENSSH ]PRIVATE KEY" in base64. */
const PEM_PRIVATE_KEY = `${PEM_HEAD}(?:BQUklWQVRFIEtF|BSU0EgUFJJVkFURSBL|BFQyBQUklWQVRFIEtF|BPUEVOU1NIIFBSSVZBVEUg|BFTkNSWVBURUQgUFJJVkFURSBL)[A-Za-z0-9+/]{20,}`;
/** What stands before the client key of a Kubernetes login file: YAML, `=`, JSON, JSON inside a string. */
const CLIENT_KEY_NAME = String.raw`\b[Cc]lient-key-data\\?["']?\s{0,32}[:=]\s{0,32}\\?["']?`;
/** The kind of that key. Its name part tells it from `private_key`, so one key is never both. */
export const KUBE_CLIENT_KEY = "kube_client_key";
const CLIENT_KEY_START = new RegExp(CLIENT_KEY_NAME + PEM_HEAD);

const OUTPUT_RULES: readonly PrintedSecretRule[] = [
  // Entra gives every application secret this form: 3 characters, a digit, "Q~", then 31 to 34 more.
  {
    family: "entra_app_secret",
    label: "Entra application secret",
    severity: "Medium",
    mitre: FILE,
    re: /(?<![A-Za-z0-9_~.-])[A-Za-z0-9_~.-]{3}\dQ~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])/,
  },
  // PFX: SEQUENCE { INTEGER 3, SEQUENCE … }, with a definite length (OpenSSL, .NET) or an indefinite one
  // (Azure, Windows). A certificate alone has another SEQUENCE where the 3 stands.
  {
    family: "certificate_file",
    label: "certificate file with its private key (PFX)",
    severity: "Medium",
    mitre: PRIVATE_KEY,
    re: /(?<![A-Za-z0-9+/])(?:MIACAQMwg|MI[I-L][A-Za-z0-9+/]{2}[AQgw]IBAzC)[A-Za-z0-9+/]{30,}/,
  },
  // The client key of a Kubernetes login file (#4176): whoever holds an admin's controls the cluster. The
  // name is looked behind at, not matched, so one key has one id however it was written.
  {
    family: KUBE_CLIENT_KEY,
    label: "Kubernetes client key",
    severity: "High",
    mitre: FILE,
    re: new RegExp(`(?<=${CLIENT_KEY_NAME})${PEM_PRIVATE_KEY}`),
  },
  // Any other private key in base64.
  {
    family: "private_key",
    label: "private key",
    severity: "Medium",
    mitre: PRIVATE_KEY,
    re: new RegExp(`(?<![A-Za-z0-9+/])(?<!${CLIENT_KEY_NAME})${PEM_PRIVATE_KEY}`),
  },
  // KRB-CRED: [APPLICATION 22] SEQUENCE { pvno 5, msg-type 22, … }, the form ticket tools print.
  {
    family: "kerberos_ticket",
    label: "Kerberos ticket",
    severity: "High",
    mitre: "T1558",
    re: /(?<![A-Za-z0-9+/])do[I-L][A-Za-z0-9+/]{2}[DTjz]CC[A-Za-z0-9+/]{2}[CGKOSWaeimquy26+]gAwIBBaEDAgEW[A-Za-z0-9+/]{20,}/,
  },
];

const RULES: readonly PrintedSecretRule[] = [...SHARED_RULES, ...OUTPUT_RULES];

const digest = (value: string): string => createHash("sha256").update(value).digest("hex");

/** Whether one of these output lines shows a Kubernetes client key, or the start of one that was cut. */
export function showsKubeClientKey(lines: string): boolean {
  return lines.split("\n").some((line) => CLIENT_KEY_START.test(line));
}

/** The different secrets on one output line, each once. */
export function printedSecrets(line: string): PrintedSecret[] {
  const found = new Map<string, PrintedSecret>();
  for (const rule of RULES) {
    for (const value of realOccurrences(rule, line)) {
      const id = rule.noId ? "" : digest(value);
      const { family: kind, label, severity, mitre } = rule;
      found.set(`${kind}|${id}`, { kind, label, severity, mitre: [mitre], id });
      if (rule.noId) break;
    }
  }
  return [...found.values()];
}

// ───────────── A private key printed as text (#4254) ─────────────
// `Get-Content id_rsa` prints one line of the file per output line, so no single line is the secret. The
// first line of a key only says that one follows: a search for key files prints many of those.

const KEY_START = new RegExp(`${KEY_BEGIN}|${PUTTY_KEY_BEGIN}`, "g");
const KEY_END = /-{4,5} ?END [A-Z0-9 ]{0,32}PRIVATE KEY/;
const KEY_HEADER = new RegExp(`^(?:${KEY_HEADER_NAMES}):(?: |$)`);
const KEY_ROW = /^[A-Za-z0-9+/]{16,}={0,2}$/;
/** A line end written out, as JSON holds a whole key on one line; also JSON inside a string. */
const WRITTEN_BREAK = /\\{1,8}[rn]/;
const WRITTEN_BREAK_OR_BLANK = /\\{1,8}[rn]|\s+/;
/** More than an 8192-bit key has. */
const KEY_ROWS_MAX = 200;
/** Less key text than this shows no key. An elliptic-curve key can be one row of about 50 characters. */
const KEY_TEXT_MIN = 40;
/** One character over and over stands in for a key. */
const PLACEHOLDER_ROWS = /^(.)\1*$/;

/** Reads output lines in order and reports each private key they show, at the place of its first line. */
export class PrivateKeyTextScan<Place extends object> {
  private open: { place: Place; rows: string[] } | null = null;

  /** Reads one line; returns the keys that ended on it. `place` is asked for only where a key starts. */
  read(line: string, place: () => Place): (PrintedSecret & Place)[] {
    const starts = [...line.matchAll(KEY_START)];
    const found = this.rows(line.slice(0, starts[0]?.index));
    starts.forEach((start, i) => {
      found.push(...this.end());
      this.open = { place: place(), rows: [] };
      found.push(...this.rows(line.slice(start.index + start[0].length, starts[i + 1]?.index)));
    });
    return found;
  }

  /** Ends the open key, and returns it when enough of it was shown. */
  end(): (PrintedSecret & Place)[] {
    if (!this.open) return [];
    const { place, rows } = this.open;
    this.open = null;
    const text = rows.join("");
    if (text.length < KEY_TEXT_MIN || PLACEHOLDER_ROWS.test(text)) return [];
    // The id is of all the rows: the first one is the same in every OpenSSH key without a passphrase.
    const key = { kind: "private_key", label: "private key", severity: "Medium" as const };
    return [{ ...key, mitre: [PRIVATE_KEY], id: digest(text), ...place }];
  }

  /** Reads text that belongs to the open key, up to what is not key text. */
  private rows(text: string): (PrintedSecret & Place)[] {
    if (!this.open || !text) return [];
    const { rows } = this.open;
    const endAt = text.search(KEY_END);
    if (endAt >= 0) {
      // Only here can blanks stand between the rows: with no END mark a sentence would read as a key.
      const pieces = text.slice(0, endAt).split(WRITTEN_BREAK_OR_BLANK);
      rows.push(...pieces.filter((p) => KEY_ROW.test(p)).slice(0, KEY_ROWS_MAX - rows.length));
      return this.end();
    }
    for (const piece of text.split(WRITTEN_BREAK)) {
      const row = piece.trim();
      if (!row || (rows.length === 0 && KEY_HEADER.test(row))) continue;
      if (!KEY_ROW.test(row)) return this.end();
      rows.push(row);
      if (rows.length === KEY_ROWS_MAX) return this.end();
    }
    return [];
  }
}
