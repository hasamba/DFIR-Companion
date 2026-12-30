// What the unusual-sign-in check remembers about one person, and the history rule (#4386). Bounded:
// each set holds at most PERSON_SET_MAX entries, and a full one stops claiming "new". Pure.

export const HISTORY_SIGN_INS_MIN = 5;
export const HISTORY_SPAN_MS = 24 * 3_600_000;
export const PERSON_SET_MAX = 1_000;

/** One attribute's history (country, or public network). */
export interface SeenAttribute {
  values: Set<string>;
  signIns: number;
  firstMs: number;
  full: boolean;
}

export const newAttribute = (): SeenAttribute => ({
  values: new Set(),
  signIns: 0,
  firstMs: Infinity,
  full: false,
});

/** Whether there is enough earlier history at `ms` to call a value new. */
export function enoughHistory(seen: SeenAttribute, ms: number): boolean {
  return seen.signIns >= HISTORY_SIGN_INS_MIN && ms - seen.firstMs >= HISTORY_SPAN_MS;
}

export function isNewValue(seen: SeenAttribute, value: string, ms: number): boolean {
  return !seen.full && enoughHistory(seen, ms) && !seen.values.has(value);
}

function addBounded(seen: SeenAttribute, value: string): void {
  if (seen.values.has(value)) return;
  if (seen.values.size >= PERSON_SET_MAX) seen.full = true;
  else seen.values.add(value);
}

/** Records one sign-in that carries `value` (updated in place: the tally runs over millions of rows). */
export function remember(seen: SeenAttribute, value: string, ms: number): void {
  seen.signIns++;
  seen.firstMs = Math.min(seen.firstMs, ms);
  addBounded(seen, value);
}
