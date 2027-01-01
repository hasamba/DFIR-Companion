// Every regular-expression literal of the product, and the strings that show how its matching time
// grows. No analyser library is a dependency, so the pattern is driven: long runs built from the
// characters and words the pattern itself names, each ending so that the match fails.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { Script, createContext } from "node:vm";
import ts from "typescript";

const ROOT = join(import.meta.dirname, "..", "..", "..");
export const SOURCE_DIRS = ["companion/src", "public/js"] as const;

export interface Literal {
  /** `file /pattern/flags`, which a moved line does not change. */
  key: string;
  file: string;
  regex: RegExp;
}

const files = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = join(dir, e.name);
    if (e.isDirectory()) return files(full);
    return /\.(ts|js|mjs)$/.test(e.name) && !e.name.endsWith(".d.ts") ? [full] : [];
  });

export function regexLiterals(): Literal[] {
  const out = new Map<string, Literal>();
  for (const dir of SOURCE_DIRS)
    for (const path of files(join(ROOT, dir))) {
      const file = relative(ROOT, path).split(sep).join("/");
      const source = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true);
      const visit = (node: ts.Node): void => {
        if (ts.isRegularExpressionLiteral(node)) {
          const end = node.text.lastIndexOf("/");
          const regex = new RegExp(node.text.slice(1, end), node.text.slice(end + 1));
          out.set(`${file} ${node.text}`, { key: `${file} ${node.text}`, file, regex });
        }
        ts.forEachChild(node, visit);
      };
      visit(source);
    }
  return [...out.values()];
}

const COMMON = ["a", "1", " ", ".", "-", "/", "\\", ":", "=", '"', "(", "[", "<", "\n", "_", ",", "@", "%"];
const CLASS_SAMPLES: Readonly<Record<string, string>> = { s: " ", d: "1", w: "a", S: "a", D: "a", W: "-" };

/** Without an unbounded repeat the work at each start position is fixed, so the whole is linear. */
export const repeatsWithoutBound = (regex: RegExp): boolean =>
  /[*+]|\{\d+,\}/.test(regex.source.replace(/\\./g, "").replace(/\[[^\]]*\]/g, "x"));

/** Runs to repeat, and texts to start with, taken from the pattern's own source. */
export function attacks(regex: RegExp): { pumps: string[]; heads: string[] } {
  const source = regex.source;
  const plain = source.replace(/\\([^a-zA-Z0-9])/g, "$1");
  const words = plain.match(/[a-zA-Z0-9_]{2,}/g) ?? [];
  const chars = new Set<string>(COMMON);
  for (const m of source.matchAll(/\\([sdwSDW])/g)) chars.add(CLASS_SAMPLES[m[1]]);
  for (const m of source.matchAll(/\\([^a-zA-Z0-9])/g)) chars.add(m[1]);
  for (const c of plain.replace(/\[[^\]]*\]|\{[\d,]*\}|\\./g, ""))
    if (!/[()[\]{}|*+?^$]/.test(c)) chars.add(c);
  const pumps = new Set<string>(chars);
  for (const word of words.slice(0, 4)) for (const joint of ["", " ", ".", "\\"]) pumps.add(word + joint);
  for (const pair of ["a ", "a.", "a-", "a\\", "a/", "1.", " \t", "()", "[]", "a=", '""', "a:", ". "])
    pumps.add(pair);
  const head = /^\^?((?:\\[^a-zA-Z0-9]|[a-zA-Z0-9 _:=\-/])+)/.exec(source)?.[1]?.replace(/\\/g, "");
  const heads = ["", ...(head ? [head] : words.slice(0, 1))];
  return { pumps: [...pumps].slice(0, 70), heads: [...new Set(heads)] };
}

const text = (head: string, pump: string, length: number): string =>
  head + pump.repeat(Math.ceil(length / pump.length)) + "\u0000!";

const context = createContext({});
const batch = new Script("run()");

/** Run `body`, cut off after `ms`. False when it was cut off. */
export function within(ms: number, body: () => void): boolean {
  context.run = body;
  try {
    batch.runInContext(context, { timeout: ms });
    return true;
  } catch (error) {
    if ((error as { code?: string }).code !== "ERR_SCRIPT_EXECUTION_TIMEOUT") throw error;
    return false;
  }
}

function time(regex: RegExp, input: string): number {
  regex.lastIndex = 0;
  const start = process.hrtime.bigint();
  regex.exec(input);
  return Number(process.hrtime.bigint() - start) / 1e6;
}
const best = (regex: RegExp, input: string, runs: number): number =>
  Math.min(...Array.from({ length: runs }, () => time(regex, input)));

const SHORT = 2_000;
export const LONG = SHORT * 4;
/** A linear pattern reads 8,000 characters in well under a millisecond; a quadratic one needs far more. */
const SLOW_MS = 10;
const CUT_MS = 1_000;

/** The run that shows the growth: a text to start with and a run to repeat after it. */
export type Witness = readonly [head: string, pump: string];

/**
 * Whether the time on `witness` grows faster than the text: 4x the text costs a linear pattern 4x and
 * a quadratic one 16x. `floorMs` is the least time on the long text that counts.
 */
export function slowWith(regex: RegExp, [head, pump]: Witness, floorMs: number, ratio: number): boolean {
  let slow = false;
  const done = within(CUT_MS, () => {
    const short = best(regex, text(head, pump, SHORT), 3);
    let long = time(regex, text(head, pump, LONG));
    if (long > floorMs) long = Math.min(long, time(regex, text(head, pump, LONG)));
    slow = long > floorMs && long > short * ratio;
  });
  return slow || !done;
}

export interface Bar {
  /** A run that takes this long on 2,000 characters is looked at more closely. */
  screenMs: number;
  floorMs: number;
  ratio: number;
}
const NEW: Bar = { screenMs: 0.35, floorMs: SLOW_MS, ratio: 11 };

/**
 * The witness of the pattern's growth, or null. The default bar is for a literal nobody has listed;
 * `LISTING`, a third of it, is what a new list is made with, so that a slower runner stays below the
 * default on every literal the list left out.
 */
export const LISTING: Bar = { screenMs: 0.12, floorMs: SLOW_MS / 3, ratio: 9 };

export function slowOn(regex: RegExp, bar: Bar = NEW): Witness | null {
  if (!repeatsWithoutBound(regex)) return null;
  const { pumps, heads } = attacks(regex);
  const suspects: Witness[] = [];
  let at: Witness = ["", ""];
  const screened = within(CUT_MS, () => {
    for (const head of heads)
      for (const pump of pumps) {
        at = [head, pump];
        if (time(regex, text(head, pump, SHORT)) <= bar.screenMs) continue;
        // Timed twice, so a pause of the runtime does not make a suspect of a fast pattern.
        if (time(regex, text(head, pump, SHORT)) > bar.screenMs) suspects.push(at);
        if (suspects.length >= 10) return;
      }
  });
  if (!screened) return at;
  // Confirmed twice over, so a pause on a busy runner is not taken for growth.
  const confirmed = (witness: Witness) =>
    slowWith(regex, witness, bar.floorMs, bar.ratio) && slowWith(regex, witness, bar.floorMs, bar.ratio);
  return suspects.find(confirmed) ?? null;
}

/**
 * Low enough that a faster runner keeps seeing a listed literal: a linear one reads the long text in a
 * tenth of this.
 */
export const stillSlow = (regex: RegExp, witness: Witness): boolean =>
  slowWith(regex, witness, 1, 6) || slowWith(regex, witness, 1, 6);
