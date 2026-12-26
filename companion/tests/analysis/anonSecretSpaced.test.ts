import { describe, expect, it } from "vitest";
import { redactSecretText, SECRET_PLACEHOLDER } from "../../src/analysis/anonSecrets.js";

// #4263: a password that follows its word with a space. Every value is made up and built at run time.

const VALUE = ["Synth3tic", "!ValueQx7"].join("");
const DIGITS_ONLY = ["Synth3tic", "ValueQx7"].join("");

const STATED: readonly (readonly [string, (v: string) => string])[] = [
  ["nmcli", (v) => `nmcli dev wifi connect Lab-AP password ${v}`],
  ["netrc", (v) => `echo "machine ftp.example.org login backup password ${v}" >> /root/.netrc`],
  ["router", (v) => `neighbor 192.0.2.1 password ${v}`],
  ["shared secret", (v) => `radius: shared secret ${v}`],
  ["quoted", (v) => `set password "${v}"`],
  ["quoted inside JSON", (v) => `{"cmd":"set password \\"${v}\\""}`],
  ["secret", (v) => `vault write secret ${v}`],
  ["pwd", (v) => `ldap bind pwd ${v}`],
  ["FTP or POP3 login", (v) => `PASS ${v}`],
  ["passphrase", (v) => `wpa passphrase ${v}`],
  ["api_key", (v) => `using api_key ${v} for upload`],
  ["access_token", (v) => `got access_token\t${v}`],
  ["end of a sentence", (v) => `the password ${v}.`],
];

describe("a secret stated after its word and a space (#4263)", () => {
  it.each(STATED)("%s: the value is masked", (_name, text) => {
    for (const value of [VALUE, DIGITS_ONLY]) {
      const out = redactSecretText(text(value));
      expect(out).toContain(SECRET_PLACEHOLDER);
      expect(out).not.toContain(value);
    }
  });

  it("keeps the punctuation around the value", () => {
    expect(redactSecretText(`the password ${VALUE}. Then`)).toBe(`the password ${SECRET_PLACEHOLDER}. Then`);
  });
});

/** Ordinary prose, and names that stand after one of the words. The analyst's AI needs each of them. */
const KEPT: readonly string[] = [
  "password expired for user alice",
  "PASS tests/Unit/LoginSpec01",
  "all checks pass NotificationPackages",
  "password changed for alice",
  "password EXPIRED for account Administrator",
  "shared secret mismatch",
  "Failed password for invalid user admin",
  'password authentication failed for user "app"',
  "kubectl get secret App-Tls-Cert01",
  "passwd Dana.Admin-01x",
  "Secret Server01.example.com rotated",
  "password System.Management.Automation.PSCredential",
  "reset password Alice.Admin@example.org",
  "reset password EventID=4723",
  "password CORP\\Alice.Admin01!",
  "password NotificationPackages",
  "secret /etc/Kubernetes/Admin01",
  "password $DbPassword01!",
  "password ${DbPassword01}",
  "password %DbPassword01%",
  "password <YourPassword1!>",
  "password [REDACTED_SECRET]",
  "secret (Version2Upgrade)",
  "Starting Secret Service daemon",
];

describe("ordinary text after those words stays readable (#4263)", () => {
  it.each(KEPT)("%s", (text) => {
    expect(redactSecretText(text)).toBe(text);
  });

  it("stays linear", () => {
    const started = performance.now();
    for (const piece of ["password ", "secret\t\t", 'pwd "', "passwd Aa", "password Aa1!"])
      redactSecretText(piece.repeat(20_000));
    redactSecretText(`password ${"Aa".repeat(100_000)}`);
    expect(performance.now() - started).toBeLessThan(3_000);
  });
});
