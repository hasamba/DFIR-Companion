// The import-time Sigma overlay on a row's text, split off again (#2206, #2350). PURE, with no
// imports, so both the Sigma re-grade (sigmaRegrade.ts) and the content tagger (taggerRules.ts)
// can read it without pulling in each other's dependencies.
//
// sigmaImportGrade.applySigmaMatches writes a head at the START of the description when a rule set
// the severity ("Sigma: <title> - ") and one "Sigma rule:" line per matched rule into the message.
// Rows stored before #2486 also carry a head for a rule that did NOT grade
// ("Sigma (<level>, not graded): <title> - ", or before #2386 "… tag only) …"); those are still
// stripped until a Sigma re-grade rewrites the row. A head is removed ONLY when the message carries the matching
// "Sigma rule: <title> [<id>] — level …" line, so a description that merely starts with "Sigma:"
// (adversary-controlled text, or another importer's own Sigma head) is left as it is.

const SIGMA_LINE = /^Sigma (?:rule|note): /;
const RULE_LINE = /^Sigma rule: (.*) \[([^\]\s]+)\] — level (\w+)/;

export interface SigmaOverlay {
  /** The description without the Sigma head. */
  description: string;
  /** The message without the Sigma lines. */
  message: string;
  /** The Sigma lines, in order. */
  lines: string[];
  ruleIds: string[];
}

const HEAD_END = " - ";
const MORE = /^ \(\+([1-9]\d*) more\) - /;

/** The head wordings for one rule, in the order they are tried. */
function headPrefixes(r: { title: string; level: string }): string[] {
  return [
    `Sigma: ${r.title}`,
    // Legacy heads: a rule that did not grade wrote one until #2486.
    `Sigma (${r.level}, not graded): ${r.title}`,
    // Rows imported before #2386 carry the old wording until a Sigma re-grade.
    `Sigma (${r.level}, tag only): ${r.title}`,
  ];
}

/**
 * The length of the Sigma head at the start of `description`, or 0. A head is a rule's prefix, then
 * " - " or " (+i more) - " with 1 ≤ i < the number of rule lines. #3613: the count is not taken from
 * the line count — a raw line in the record's own text shaped like a rule line would inflate it, and
 * the real head would then never be stripped. #3616: checked per rule in a window no wider than the
 * largest allowed count, not by listing every rule × count × wording head (3N², seconds of CPU on a
 * record stuffed with rule-shaped lines). The first rule in line order whose head matches wins.
 */
function headLength(description: string, rules: readonly { title: string; level: string }[]): number {
  const window = ` (+${rules.length - 1} more)${HEAD_END}`.length;
  for (const r of rules) {
    for (const prefix of headPrefixes(r)) {
      if (!description.startsWith(prefix)) continue;
      if (description.startsWith(HEAD_END, prefix.length)) return prefix.length + HEAD_END.length;
      const more = MORE.exec(description.slice(prefix.length, prefix.length + window));
      if (more && Number(more[1]) < rules.length) return prefix.length + more[0].length;
    }
  }
  return 0;
}

/** The Sigma overlay split off a row's text (sigmaImportGrade.applySigmaMatches writes it). */
export function splitSigmaOverlay(description: string, message: string | undefined): SigmaOverlay {
  const all = (message ?? "").split("\n");
  const lines = all.filter((l) => SIGMA_LINE.test(l));
  const rules = lines.flatMap((l) => {
    const m = RULE_LINE.exec(l);
    return m ? [{ title: m[1], id: m[2], level: m[3] }] : [];
  });
  const cut = headLength(description, rules);
  return {
    description: description.slice(cut),
    message: all.filter((l) => !SIGMA_LINE.test(l)).join("\n"),
    lines,
    ruleIds: rules.map((r) => r.id),
  };
}
