// The dated half of correlation step 2 (correlate.ts): on one path and host, each row is tried against
// every earlier row inside the time window that the pair rules allow, latest first.
//
// Walked pair by pair this costs the square of the rows that share a moment, also when no pair is
// allowed. The pair rules read only whether the path is structured and which tools reported the row,
// so earlier rows are kept in one lane per such kind, and a lane that cannot pair is not read at all.
// Within a lane one row per group is enough: a second member of a group gets the answer the first
// got, as a union that holds changes nothing and a refusal never turns into a union (the facts of a
// group only fill in).

/** Two sets of tools add to each other when one names a tool the other does not, or either names none. */
export function corroboratingKeys(a: string, b: string): boolean {
  return !a || !b || a !== b;
}

export interface WindowRow {
  i: number;
  structured: boolean;
  t: number;
  sources: string;
}

interface Lane {
  structured: boolean;
  sources: string;
  /** Positions in the rows, oldest first. */
  rows: number[];
}

/** Keep the rows of `lane` still inside the window, the latest of each group. */
function compact(lane: Lane, rows: readonly WindowRow[], since: number, find: (i: number) => number): void {
  const seen = new Set<number>();
  const kept: number[] = [];
  for (let n = lane.rows.length - 1; n >= 0 && rows[lane.rows[n]].t >= since; n--) {
    const root = find(rows[lane.rows[n]].i);
    if (seen.has(root)) continue;
    seen.add(root);
    kept.push(lane.rows[n]);
  }
  lane.rows = kept.reverse();
}

/** `rows` are sorted by time. */
export function unionWithinWindow(
  rows: readonly WindowRow[],
  windowMs: number,
  union: (a: number, b: number) => unknown,
  find: (i: number) => number,
): void {
  const lanes = new Map<string, Lane>();
  rows.forEach((b, k) => {
    const open = [...lanes.values()].filter(
      // both free-text → too weak to merge; same tool sharing a container path → keep distinct
      (lane) => (lane.structured || b.structured) && corroboratingKeys(lane.sources, b.sources),
    );
    const at = open.map((lane) => lane.rows.length - 1);
    for (;;) {
      let next = -1;
      for (let l = 0; l < open.length; l++)
        if (at[l] >= 0 && (next < 0 || open[l].rows[at[l]] > open[next].rows[at[next]])) next = l;
      if (next < 0) break;
      const a = rows[open[next].rows[at[next]--]];
      if (b.t - a.t > windowMs) break; // sorted: everything earlier is further away
      union(a.i, b.i);
    }
    for (const lane of open) compact(lane, rows, b.t - windowMs, find);
    const key = `${b.structured ? "s" : "t"}\u0000${b.sources}`;
    const own = lanes.get(key) ?? { structured: b.structured, sources: b.sources, rows: [] };
    own.rows.push(k);
    lanes.set(key, own);
  });
}
