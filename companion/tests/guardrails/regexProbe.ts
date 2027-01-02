// Every regular-expression literal of the product, and the strings that show how its matching time
// grows. No analyser library is a dependency, so the pattern is driven: long runs built from the
// characters and words the pattern itself names, each ending so that the match fails.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import ts from "typescript";
import { onePassRegex } from "../../src/analysis/onePassRegex.js";
import {
  STRONG_CMD_WRITTEN,
  SUSP_CMD_WRITTEN,
  TRADECRAFT_RULES,
} from "../../src/analysis/tradecraftRules.js";
import { clearlyGrows, cost, within } from "./growth.js";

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

// The command-line rules are not run as written: each goes through onePassRegex, which reads a line
// once, and tradecraftRules.test.ts holds the two forms equal. The form that runs is the one probed.
const ONE_PASS = new Map(
  [...TRADECRAFT_RULES.map((rule) => rule.re), STRONG_CMD_WRITTEN, SUSP_CMD_WRITTEN].map((re) => [
    String(re),
    onePassRegex(re),
  ]),
);

const exec = (regex: RegExp, input: string) => () => {
  const onePass = ONE_PASS.get(String(regex));
  if (onePass) return void onePass.test(input);
  regex.lastIndex = 0;
  regex.exec(input);
};

const SHORT = 2_000;
/** The two sizes a suspect is judged on. */
export const JUDGED = [8_000, 32_000] as const;
/** A run that costs this much on 2,000 characters is looked at more closely: 16x it, squared, is 90 ms. */
const SCREEN_MS = 0.35;
const SCREEN_CUT_MS = 2_000;

/** The run that shows the growth: a text to start with and a run to repeat after it. */
export type Witness = readonly [head: string, pump: string];

const slowWith = (regex: RegExp, [head, pump]: Witness): boolean =>
  clearlyGrows(exec(regex, text(head, pump, JUDGED[0])), exec(regex, text(head, pump, JUDGED[1])));

/** The witness of the pattern's growth, or null. */

export function slowOn(regex: RegExp): Witness | null {
  if (!repeatsWithoutBound(regex)) return null;
  const { pumps, heads } = attacks(regex);
  const suspects: Witness[] = [];
  let at: Witness = ["", ""];
  const screened = within(SCREEN_CUT_MS, () => {
    for (const head of heads)
      for (const pump of pumps) {
        at = [head, pump];
        if (cost(exec(regex, text(head, pump, SHORT))) <= SCREEN_MS) continue;
        suspects.push(at);
        if (suspects.length >= 10) return;
      }
  });
  if (!screened) suspects.unshift(at);
  return suspects.find((witness) => slowWith(regex, witness)) ?? null;
}
