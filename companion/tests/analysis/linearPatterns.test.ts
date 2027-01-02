// Patterns that were rewritten to run in step with the text. Each is compared with the form it
// replaced on short strings built from the pieces that form names, where the two can differ.
import { describe, expect, it } from "vitest";
import { wqlClass } from "../../src/analysis/ai/watson/velo/vqlArgs.js";
import { fillNames } from "../../src/analysis/declarativeImporter.js";
import { parseRenamedBinaryNote } from "../../src/analysis/renamedBinaryNote.js";
import { LOOP_LIST_RE } from "../../src/analysis/portScan.js";
import { shellbagUser } from "../../src/analysis/serviceAccountBrowsing.js";
import { TRADECRAFT_RULES } from "../../src/analysis/tradecraftRules.js";
import { insideParentheses } from "../../src/integrations/cloudCollectGcp/gcpSinkFilter.js";

const SPACES = [" ", " ", "  ", "\t", "\n", "\r", "\u00a0", "\u2028"];

/** Strings of up to `most` pieces, the same on every run. */
function* strings(pieces: readonly string[], most = 12, count = 30_000): Generator<string> {
  let seed = 7;
  const next = (n: number): number => {
    seed = (seed * 48_271) % 2_147_483_647;
    return seed % n;
  };
  for (let i = 0; i < count; i++)
    yield Array.from({ length: next(most + 1) }, () => pieces[next(pieces.length)]).join("");
}

function same(inputs: Iterable<string>, before: (s: string) => unknown, now: (s: string) => unknown): number {
  let hits = 0;
  for (const input of inputs) {
    const was = before(input);
    if (was !== null && was !== false && was !== "" && was !== input) hits++;
    expect({ input, out: now(input) }).toEqual({ input, out: was });
  }
  return hits;
}

describe("patterns rewritten to linear forms match as before", () => {
  it("the WQL class", () => {
    const old = /^\s*select\s+[\s\S]+?\s+from\s+([A-Za-z0-9_]+)\s*(?:where\b[\s\S]*)?$/i;
    const pieces = ["select", "SELECT", "from", "From", "where", "Win32_Service", "*", "a", ",", ...SPACES];
    const led = function* () {
      for (const s of strings(pieces)) {
        yield s;
        yield `select ${s}`;
        yield `select   from ${s}`;
        yield `select * from x ${s}`;
      }
    };
    expect(same(led(), (s) => old.exec(s)?.[1] ?? null, wqlClass)).toBeGreaterThan(1_000);
  });

  it("the port list of a loop", () => {
    const old = /(?<![\w.,$-]|\brange\(\s*)(\d{1,5}(?:\s*,\s*\d{1,5}){2,})(?!\s*[,.]|[\w-])/g;
    const all = (re: RegExp) => (s: string) => [...s.matchAll(re)].map((m) => `${m.index}:${m[1]}`).join("|");
    const pieces = [
      "22",
      "443",
      "80,443,8080",
      "1, 2 , 3",
      ",",
      "range(",
      "(",
      ")",
      ".",
      "-",
      "a",
      ...SPACES,
    ];
    expect(same(strings(pieces), all(old), all(LOOP_LIST_RE))).toBeGreaterThan(1_000);
  });

  it("the {{name}} substitution", () => {
    const old = /\{\{\s*([^}]+?)\s*\}\}/g;
    const value = (name: string) => `<${name}>`;
    const hits = same(
      strings(["{{", "}}", "{", "}", "a", "user name", ...SPACES]),
      (s) => s.replace(old, (_m, key: string) => value(key.trim())),
      (s) => fillNames(s, value),
    );
    expect(hits).toBeGreaterThan(1_000);
  });

  it("the renamed-binary note", () => {
    const old = /\[renamed binary:\s*(.+?)\s+is really\s+(.+?)\]/u;
    const before = (s: string) => {
      const m = old.exec(s);
      return m ? { onDisk: m[1].trim(), original: m[2].trim() } : null;
    };
    const pieces = ["[renamed binary:", "is really", "]", "a.exe", "x", ...SPACES, ...SPACES];
    const led = function* () {
      for (const s of strings(pieces)) {
        yield s;
        yield `[renamed binary:${s}`;
        yield `[renamed binary: a ${s}`;
        yield `[renamed binary:${s}is really${s}`;
      }
      for (const s of strings([...SPACES, "a", "]"], 5, 3_000)) {
        yield `[renamed binary:${s}is really  b]`;
        yield `[renamed binary: a is really${s}]`;
        yield `[renamed binary:${s}is really${s}]`;
      }
    };
    expect(same(led(), before, parseRenamedBinaryNote)).toBeGreaterThan(1_000);
  });

  it("the shellbag user tag", () => {
    const old = /\[user:\s*([^\]]+?)\s*\]/i;
    const hits = same(
      strings(["[user:", "[USER:", "]", "alice", "ACME\\", "[", ...SPACES]),
      (s) => old.exec(s)?.[1] ?? "",
      shellbagUser,
    );
    expect(hits).toBeGreaterThan(1_000);
  });

  it("the parentheses around a sink filter", () => {
    const old = /^\(\s*(.*?)\s*\)$/;
    const pieces = ["(", ")", "a", "logName:", ...SPACES];
    const led = function* () {
      for (const s of strings(pieces)) {
        yield s;
        yield `(${s})`;
      }
    };
    expect(same(led(), (s) => old.exec(s)?.[1] ?? null, insideParentheses)).toBeGreaterThan(1_000);
  });

  it("the read of a credential file", () => {
    const old =
      /\b(?:cat|less|more|head|tail|strings|nl|xxd|od)\b[^\n]*(?:\/\.env\b|[\w.-]+\.env\b|\/\.ssh\/id_(?:rsa|dsa|ecdsa|ed25519)\b|\.my\.cnf\b|\.pgpass\b|\.aws\/credentials\b|credentials\.json\b)/i;
    const rule = TRADECRAFT_RULES.find((r) => r.re.source.includes("pgpass"))!.re;
    const pieces = [
      "cat",
      "head",
      "od",
      ".env",
      "env",
      "/",
      ".",
      "-",
      "a",
      "_",
      "x.env",
      ".ssh/id_rsa",
      ...SPACES,
    ];
    const hits = same(
      strings(pieces),
      (s) => old.exec(s)?.[0] ?? null,
      (s) => rule.exec(s)?.[0] ?? null,
    );
    expect(hits).toBeGreaterThan(300);
  });
});
