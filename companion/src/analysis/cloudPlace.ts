// Two cloud records with the same words at the same second are still two records when their envelopes
// state a different resource, project or account, or a different client. Step 0 of
// correlate.ts reads this; without it one caller's reads vanish into the other's.

import type { ForensicEvent } from "./stateTypes.js";

const stated = (e: ForensicEvent): string[] => [
  e.canonical?.cloud?.resource ?? "",
  e.canonical?.cloud?.tenant ?? e.canonical?.cloud?.accountId ?? "",
  e.canonical?.gcp?.principal?.userAgent ?? "",
];

/** The rows of one exact-duplicate bucket, split where two of them state different places or clients. */
export function splitByCloudPlace(idxs: readonly number[], events: readonly ForensicEvent[]): number[][] {
  const groups: { says: string[]; rows: number[] }[] = [];
  for (const i of idxs) {
    const says = stated(events[i]);
    // A row that does not state a thing agrees with any value of it: a re-import of an older row.
    const home = groups.find((g) => g.says.every((v, k) => !v || !says[k] || v === says[k]));
    if (!home) {
      groups.push({ says, rows: [i] });
      continue;
    }
    home.rows.push(i);
    home.says = home.says.map((v, k) => v || says[k]);
  }
  return groups.map((g) => g.rows);
}
