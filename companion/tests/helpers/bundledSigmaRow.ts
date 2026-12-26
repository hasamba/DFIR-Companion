// A row as the bundled-Sigma overlay writes it (#4264): built with the real applySigmaMatches, so a
// change to the head it writes reaches the readers' tests. Rule names are invented.

import { applySigmaMatches } from "../../src/analysis/sigmaImportGrade.js";
import type { SigmaRuleRef } from "../../src/analysis/sigmaRuleSet.js";

export const WEB_TEXT = "GET /a - b.php [status: 200]";

// The provenance label of an invented rule set.
const SNAPSHOT = { minLevel: "high" as const, token: ["sigma", "invented"].join(":") };

const rule = (title: string, i: number, huntingOnly: boolean): SigmaRuleRef => ({
  id: `invented-${i}`,
  title,
  level: "high",
  status: "stable",
  path: "",
  url: "",
  release: "r-invented",
  mitre: [],
  huntingOnly,
});

/** The first name leads the row; `hunting` rules tag it and never open it. */
export function bundledRow(titles: readonly string[], opts: { hunting?: boolean; text?: string } = {}) {
  const event = {
    description: opts.text ?? WEB_TEXT,
    severity: "Info",
    mitre: [],
    message: "",
    aggKey: "k",
    canonical: { producer: {} },
  } as unknown as Parameters<typeof applySigmaMatches>[0];
  const out = applySigmaMatches(
    event,
    titles.map((t, i) => rule(t, i, opts.hunting ?? false)),
    SNAPSHOT,
  );
  return { description: out.description, canonical: out.canonical };
}
