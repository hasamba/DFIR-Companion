// Which tagger regexes ship with the product (#3914). The tight regex budgets of #3903 exist for
// ANALYST-written patterns; a regex the product ships (bundled tags.yaml, a GitHub-verified rule
// pack) runs under the generous shipped budget so its grade never depends on machine speed.
//
// Judged per pattern, not per file: an analyst's edited copy is the bundled rules plus their own,
// so a file-level answer would either take the fix away from every shipped rule in it or hand the
// generous budget to every custom rule. An identical pattern with identical flags costs the same
// wherever it sits, so it is safe to trust it in any file.

import { parse as parseYaml } from "yaml";
import { regexPatternKey } from "./taggerRules.js";

const CONDITION_LISTS = ["any", "all", "none"] as const;

function conditionKeys(rule: unknown): string[] {
  if (!rule || typeof rule !== "object") return [];
  return CONDITION_LISTS.flatMap((list) => {
    const conditions = (rule as Record<string, unknown>)[list];
    if (!Array.isArray(conditions)) return [];
    return conditions.flatMap((c: unknown) => {
      const { regex, flags } = (c ?? {}) as { regex?: unknown; flags?: unknown };
      if (typeof regex !== "string") return [];
      return [regexPatternKey(regex, typeof flags === "string" ? flags : undefined)];
    });
  });
}

/** regexPatternKey() of every regex condition in rule YAML; text that does not parse adds none. */
function patternKeysOf(text: string): string[] {
  if (!text.trim()) return [];
  let doc: unknown;
  try {
    doc = parseYaml(text);
  } catch {
    return [];
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return [];
  return Object.values(doc as Record<string, unknown>).flatMap(conditionKeys);
}

// load() runs several times per imported page (#2478): the set is rebuilt only when a shipped text
// changes, and the SAME Set object is returned otherwise, so the compiled-ruleset cache can key on it.
let last: { texts: readonly string[]; set: ReadonlySet<string> } | undefined;

/** The shipped regex patterns of the given shipped rule texts (bundled default, verified pack). */
export function shippedPatternsOf(texts: readonly string[]): ReadonlySet<string> {
  if (last && last.texts.length === texts.length && last.texts.every((t, i) => t === texts[i]))
    return last.set;
  const set: ReadonlySet<string> = new Set(texts.flatMap(patternKeysOf));
  last = { texts: [...texts], set };
  return set;
}
