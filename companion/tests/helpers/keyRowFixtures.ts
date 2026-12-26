import { randomBytes } from "node:crypto";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";

// Synthetic key rows for #4277: the marks and the key lines are made at run time, so no file holds one.

const DASHES = "-".repeat(5);
const WHAT = ["RSA", "PRIVATE", "KEY"].join(" ");
export const BEGIN_LINE = `${DASHES}BEGIN ${WHAT}${DASHES}`;
export const END_LINE = `${DASHES}END ${WHAT}${DASHES}`;

/** A line of random base64 of this width, with lower case, upper case and a digit. */
export function keyLine(width: number): string {
  for (;;) {
    const line = randomBytes(width).toString("base64").slice(0, width);
    if (/[a-z]/.test(line) && /[A-Z]/.test(line) && /[0-9]/.test(line)) return line;
  }
}

export interface PrintedKey {
  readonly full: readonly string[];
  readonly last: string;
  readonly lines: readonly string[];
}

export function printedKey(rows = 3, width = 64, lastWidth = 32): PrintedKey {
  const full = Array.from({ length: rows }, () => keyLine(width));
  const last = keyLine(lastWidth);
  return { full, last, lines: [BEGIN_LINE, ...full, last, END_LINE] };
}

export const at = (second: number): string =>
  new Date(Date.UTC(2026, 0, 1, 10, 0, 0) + second * 1000).toISOString();

export const row = (
  id: string,
  text: string,
  second = 0,
  over: Partial<ForensicEvent> = {},
): ForensicEvent => ({
  id,
  timestamp: at(second),
  description: `Elastic: ${text} @ host-a`,
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "host-a",
  ...over,
});

/** One row per line, one second apart. */
export const rowsOf = (
  lines: readonly string[],
  prefix: string,
  from = 0,
  over: Partial<ForensicEvent> = {},
): ForensicEvent[] => lines.map((line, i) => row(`${prefix}${i}`, line, from + i, over));

export const stateWith = (forensicTimeline: ForensicEvent[]): InvestigationState => ({
  ...emptyState("c1"),
  forensicTimeline,
});
