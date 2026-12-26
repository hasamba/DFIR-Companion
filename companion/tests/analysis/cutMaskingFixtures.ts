import { expect } from "vitest";
import { createAnonymizer, type AnonPolicy } from "../../src/analysis/anonymize.js";

// Shared by the tests of #4182: a text shortened for the AI must not leave part of a password, key or
// encoded block where masking cannot recognise it. Every value is synthetic and built at runtime.

const POLICY: AnonPolicy = {
  enabled: true,
  redactSecrets: true,
  maskPublicIps: true,
  categories: {
    ...{ IP: true, HOST: true, USER: true, EMAIL: true, PATH: true, DOMAIN: true },
    ...{ CMD: true, REG: true, CARD: true, PHONE: true, NATID: true },
  },
};

/** What the AI gets: the case's own masking pass over the finished text. */
export const masked = (text: string): string =>
  createAnonymizer(POLICY, { hosts: [], accounts: [], internalDomains: [] }).apply(text);

// The symbols matter: the cut never lands inside a run of plain letters and digits (#3151).
export const PASSWORD = ["Synth3tic!", "ValueQx7+", "Zk9Lm"].join("");
export const BLOB = Buffer.from("Write-Output synthetic-canary; ".repeat(8), "utf16le").toString("base64");
const segment = (value: object): string => Buffer.from(JSON.stringify(value)).toString("base64url");
const JWT = [segment({ alg: "HS256" }), segment({ sub: "synthetic" }), "q7RtY2uXw9Lk4Vb8Nn3P"].join(".");
/** The part of the token that names a user; its header says nothing (#4211). */
export const JWT_CLAIMS = JWT.split(".")[1];
const AWS = ["AKIA", "Q7RTY2UXW6LK4VB5"].join("");

/** [name, the text that carries the value, the value]. */
export const FORMS: readonly (readonly [string, string, string])[] = [
  ["--password=", `--password=${PASSWORD}`, PASSWORD],
  ["--password quoted", `--password "${PASSWORD}"`, PASSWORD],
  ["password=", `password=${PASSWORD}`, PASSWORD],
  ["web address", `ftp://svc:${PASSWORD}@files.example.com/x`, PASSWORD],
  // A Redis login has no user name (#4222). The host has no dot, so the e-mail pass cannot hide the value.
  ["web address, no user", `redis://:${PASSWORD}@cache:6379`, PASSWORD],
  ["-enc", `powershell -enc ${BLOB}`, BLOB],
  ["FromBase64String", `[Convert]::FromBase64String('${BLOB}')`, BLOB],
  ["JWT", `curl ${JWT}`, JWT],
  ["AWS key", `aws ${AWS}`, AWS],
];

/** The first `n` characters in a row of `value` that `out` still shows, or "". */
export function leak(out: string, value: string, n = 9): string {
  for (let i = 0; i + n <= value.length; i++) {
    if (out.includes(value.slice(i, i + n))) return value.slice(i, i + n);
  }
  return "";
}

/** Ordinary words, `n` characters. */
export const words = (n: number): string => "seen ".repeat(Math.ceil(n / 5)).slice(0, n);

/** Slides every form across a cut at `max` and expects no part of a value in what the AI gets. */
export function cutProbe(max: number, render: (text: string) => string): void {
  for (const [name, text, value] of FORMS) {
    for (let before = max - 60; before <= max; before += 2) {
      const sent = masked(render(`${words(before)} ${text} ${words(80)}`));
      expect(leak(sent, value), `${name}, ${before} characters before`).toBe("");
    }
  }
}

/** The lines of a made-up key's own headers, with the empty line after them (#4222). */
export const KEY_HEADERS: Readonly<Record<string, readonly string[]>> = {
  "RSA PRIVATE KEY": ["Proc-Type: 4,ENCRYPTED", `DEK-Info: AES-128-CBC,${"0A1B2C3D".repeat(4)}`, ""],
  "PGP PRIVATE KEY BLOCK": ["Version: GnuPG v2.0.22 (GNU/Linux)", "Comment: made-up key, not in use", ""],
  "SSH2 ENCRYPTED PRIVATE KEY": ['Comment: "2048-bit made-up key"'],
};

/** `lines` lines of a made-up key: the BEGIN line, its headers, the body, the END line (#4211). */
export function pemKey(
  what = "RSA PRIVATE KEY",
  lines = 49,
  headers: readonly string[] = [],
  seed = 0,
): string[] {
  const [open, close] = what.startsWith("SSH2") ? ["---- ", " ----"] : ["-".repeat(5), "-".repeat(5)];
  const bytes = Buffer.from(Array.from({ length: lines * 48 }, (_, i) => (i * 37 + seed + (i >> 3)) & 0xff));
  const body = bytes.toString("base64").match(/.{1,64}/g) ?? [];
  return [`${open}BEGIN ${what}${close}`, ...headers, ...body, `${open}END ${what}${close}`];
}

/** The body lines of `key` that `out` still shows. */
export const shownKeyLines = (out: string, key: readonly string[]): string[] =>
  key.filter((line) => /^[A-Za-z0-9+/]{40,}={0,2}$/.test(line) && out.includes(line));

const PUTTY_HEADS: Readonly<Record<2 | 3, readonly string[]>> = {
  2: [],
  3: [
    "Key-Derivation: Argon2id",
    "Argon2-Memory: 8192",
    "Argon2-Passes: 13",
    "Argon2-Parallelism: 1",
    `Argon2-Salt: ${"0a1b2c3d".repeat(4)}`,
  ],
};

export interface PuttyKey {
  /** The whole file. */
  lines: string[];
  publicRows: string[];
  privateRows: string[];
}

/** A made-up PuTTY key file (#4236): it has no BEGIN line, only a count in front of its private rows. */
export function puttyKey(
  opts: { version?: 2 | 3; encrypted?: boolean; privateBytes?: number; mac?: boolean } = {},
): PuttyKey {
  const { version = 3, encrypted = false, privateBytes = 640, mac = true } = opts;
  const rows = (count: number, step: number): string[] =>
    Buffer.from(Array.from({ length: count }, (_, i) => (i * step + (i >> 3)) & 0xff))
      .toString("base64")
      .match(/.{1,64}/g) ?? [];
  const publicRows = rows(279, 29);
  const privateRows = rows(privateBytes, 37);
  const lines = [
    `PuTTY-User-Key-File-${version}: ssh-rsa`,
    `Encryption: ${encrypted ? "aes256-cbc" : "none"}`,
    "Comment: made-up-key",
    `Public-Lines: ${publicRows.length}`,
    ...publicRows,
    ...(encrypted ? PUTTY_HEADS[version] : []),
    `Private-Lines: ${privateRows.length}`,
    ...privateRows,
    ...(mac ? [`Private-MAC: ${"4e5f6a7b".repeat(version === 3 ? 8 : 5)}`] : []),
  ];
  return { lines, publicRows, privateRows };
}

/** The rows, or the first 16 characters of a row, that `out` still shows. */
export const shownRows = (out: string, rows: readonly string[]): string[] =>
  rows.filter((row) => row.length >= 16 && out.includes(row.slice(0, 16)));
