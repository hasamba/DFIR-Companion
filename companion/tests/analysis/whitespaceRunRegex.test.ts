// #3881 — the import detectors and the per-event description helpers were quadratic on a long run
// of whitespace: a leading `\s*` that is not anchored (or is anchored at every line start) rescans
// the rest of the run from every position inside it. One padded field stalled the server for
// 15-20 s on import. These tests pin both halves of the fix: it is fast, and it matches exactly
// what the old patterns matched.
import { describe, it, expect } from "vitest";
import { detectImportKind } from "../../src/analysis/importDetect.js";
import { isAuditd } from "../../src/analysis/importDetectSources.js";
import { isRcloneConfig } from "../../src/analysis/rcloneImport.js";
import { looksLikeYara } from "../../src/analysis/yaraImport.js";
import { appendDerivedNote, splitDerivedNotes, DERIVED_NOTE_NAMES } from "../../src/analysis/derivedNote.js";
import { cleanDescription } from "../../src/analysis/correlate.js";
import { oneLine } from "../../src/analysis/siemImport.js";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";

const timed = <T>(fn: () => T): { value: T; ms: number } => {
  const t0 = performance.now();
  const value = fn();
  return { value, ms: performance.now() - t0 };
};

const SPACES = " ".repeat(100_000);
const NEWLINES = "\n".repeat(100_000);
const RUNS: readonly [string, string][] = [
  ["spaces", SPACES],
  ["newlines", NEWLINES],
];
// Generous: the old patterns took seconds at this size; the new ones take about a millisecond.
const BUDGET_MS = 300;

describe("#3881 whitespace runs — detection stays linear", () => {
  for (const [label, run] of RUNS) {
    it(`detectImportKind keeps a hayabusa CSV padded with ${label} and returns fast`, () => {
      const text = `Timestamp,Computer,Channel,EventID,Level,RuleTitle,Details\nt,c,Sec,4625,med,Failed,x${run.slice(0, 80_000)}y`;
      const { value, ms } = timed(() => detectImportKind("hayabusa-results.csv", text));
      expect(value).toBe("hayabusa");
      expect(ms).toBeLessThan(1000);
    });
    it(`isAuditd / isRcloneConfig / looksLikeYara on ${label}`, () => {
      const text = `a${run}${run}b`;
      for (const fn of [isAuditd, isRcloneConfig, looksLikeYara]) {
        const { value, ms } = timed(() => fn(text));
        expect(value).toBe(false);
        expect(ms).toBeLessThan(BUDGET_MS);
      }
    });
  }
});

describe("#3881 whitespace runs — description helpers stay linear", () => {
  for (const [label, run] of RUNS) {
    const d = `cmd${run}x`;
    it(`cleanDescription / splitDerivedNotes / appendDerivedNote / promptDescription / oneLine on ${label}`, () => {
      const calls: (() => unknown)[] = [
        () => cleanDescription(d),
        () => splitDerivedNotes(d),
        () => appendDerivedNote(d, "[unexpected parent:", "note"),
        () => promptDescription(d),
        () => oneLine(d),
      ];
      for (const call of calls) expect(timed(call).ms).toBeLessThan(BUDGET_MS);
    });
  }
});

// ── Differential: the old pattern literals, kept here, against the shipped functions ───────────────
const OLD = {
  auditd: /(?:^|\n)\s*(?:node=\S+\s+)?type=\w+\s+msg=audit\(\d+\.\d+:\d+\)/,
  rcloneSection: /^\s*\[[^\]\n]+\]\s*$/m,
  rcloneType: /^\s*type\s*=\s*(?:drive|s3|local)\b/im,
  corro: /\s*\[corroborated by \d+ sources?:[^\]]*\]\s*$/i,
  shellbag: /\s*\[user:[^\]]*\]\s*$/u,
  derivedAll: new RegExp(
    `\\[(?:${DERIVED_NOTE_NAMES.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")}):[\\s\\S]{0,1200}?\\]`,
    "gu",
  ),
  malfind:
    / — (?:writable and executable|executable but not writable|protection (?:recorded as|was not recorded)|private memory|file-backed|VAD tag|no content preview|the captured preview|the tool reported)[\s\S]*$/u,
  oneLine: (s: string) => s.replace(/\s*[\r\n]+\s*/g, " ").trim(),
  firstNote: new RegExp(
    `\\s*\\[(?:${DERIVED_NOTE_NAMES.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")}):`,
    "u",
  ),
};

// Seeded so a failure reproduces.
function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}
const NOTE = `[${DERIVED_NOTE_NAMES[0]}:`;
const PIECES = [
  " ",
  "\t",
  "\r",
  "\n",
  "\r\n",
  " ",
  " ",
  "[",
  "]",
  "x",
  "type=SYSCALL msg=audit(1490451217.272:270)",
  "node=h1 ",
  "[remote]",
  "type = s3",
  "type=local",
  "[user: alice]",
  "[corroborated by 2 sources: a, b]",
  NOTE,
  "note]",
];
function corpus(n: number): string[] {
  const r = rng(3881);
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const len = 1 + Math.floor(r() * 12);
    let s = "";
    for (let j = 0; j < len; j++) s += PIECES[Math.floor(r() * PIECES.length)];
    out.push(s);
  }
  return out;
}
const SAMPLES = [
  "type=SYSCALL msg=audit(1490451217.272:270): arch=c000003e",
  "boot\r\n  node=web01 type=EXECVE msg=audit(1.2:3): argc=2",
  "[gdrive]\n  type = drive\n  scope = drive\n",
  "  [remote] \r\n\ttype = s3\r\n",
  "cmd.exe /c whoami [user: bob]  ",
  "net use \\\\h\\c$ [corroborated by 3 sources: a, b, c]",
  `powershell -enc AAAA ${NOTE} spawned by winword]`,
  "line one\r\n  line two \n\n line three",
];

describe("#3881 rewritten patterns match exactly what the old ones matched", () => {
  const inputs = [...SAMPLES, ...corpus(20_000)];
  it("isAuditd", () => {
    for (const s of inputs) expect(isAuditd(s), JSON.stringify(s)).toBe(OLD.auditd.test(s));
  });
  it("isRcloneConfig (section header + a type line)", () => {
    // The live type list is longer; the corpus only uses drive/s3/local, which both lists hold.
    const old = (s: string) => OLD.rcloneSection.test(s) && OLD.rcloneType.test(s);
    for (const s of inputs) expect(isRcloneConfig(s), JSON.stringify(s)).toBe(old(s));
  });
  it("cleanDescription strips the user tag and corroboration suffix the same way", () => {
    const old = (d: string) =>
      d
        .replace(OLD.derivedAll, "")
        .replace(OLD.malfind, "")
        .replace(OLD.shellbag, "")
        .replace(OLD.corro, "")
        .trim();
    for (const s of inputs) expect(cleanDescription(s), JSON.stringify(s)).toBe(old(s));
  });
  it("oneLine", () => {
    for (const s of inputs) expect(oneLine(s), JSON.stringify(s)).toBe(OLD.oneLine(s));
  });
  it("splitDerivedNotes splits at the same index", () => {
    for (const s of inputs) {
      const at = OLD.firstNote.exec(s)?.index ?? -1;
      const want = at < 0 ? { base: s, notes: "" } : { base: s.slice(0, at), notes: s.slice(at).trim() };
      expect(splitDerivedNotes(s), JSON.stringify(s)).toEqual(want);
    }
  });
});
