// When an empty hunt was launched, per host it reached (#3204). A hunt cannot have seen activity
// that happened after it ran, so an empty result settles a negative answer only when a hunt that
// reached the host was launched at or after the end of the case scope window. Per-client flow
// times are not stored, so the launch time is the only safe lower bound for "the client ran after T".
// Pure helpers over host → launchedAt records; collectionInventory.ts and negativeAnswerCoverage.ts
// own the lines and the wording.

/** Host → the latest launch time among the hunts that reached it ("" when none was readable). */
export type ReachedAt = Readonly<Record<string, string>>;

const time = (iso: string | undefined): number => (iso ? Date.parse(iso) : Number.NaN);

/** Every reached host stamped with one hunt's launch time; an unreadable time is kept as "". */
export function launchedOn(hosts: readonly string[], launchedAt: unknown): ReachedAt {
  const at = typeof launchedAt === "string" && !Number.isNaN(time(launchedAt)) ? launchedAt : "";
  return Object.fromEntries(hosts.map((h) => [h, at]));
}

/** Two merged lines speak for every host either reached, each with its LATEST readable launch. */
export function latestPerHost(a: ReachedAt, b: ReachedAt): ReachedAt {
  const out: Record<string, string> = { ...a };
  for (const [h, at] of Object.entries(b)) {
    const prev = out[h];
    if (prev === undefined || Number.isNaN(time(prev)) || time(at) > time(prev)) out[h] = at;
  }
  return out;
}

/** The window end as a time, or NaN when there is none or it does not parse (today's behaviour). */
export const windowEndTime = (windowEnd: string | undefined): number => time(windowEnd);

/**
 * Whether the hunts that reached `host` can speak for the window. No usable window end: yes. Else
 * only a readable launch at or after the end; an unknown launch time settles nothing.
 */
export function launchedInTime(reachedAt: ReachedAt, host: string, windowEnd: string | undefined): boolean {
  const end = windowEndTime(windowEnd);
  if (Number.isNaN(end)) return true;
  const at = time(reachedAt[host]);
  return !Number.isNaN(at) && at >= end;
}

/** Whether the launch time recorded for `host` is readable. */
export const launchKnown = (reachedAt: ReachedAt, host: string): boolean =>
  !Number.isNaN(time(reachedAt[host]));

/** The launch time(s) for an empty line's text: one time, a range across hosts, or "". */
export function launchNote(reachedAt: ReachedAt): string {
  const times = [...new Set(Object.values(reachedAt).filter((at) => !Number.isNaN(time(at))))].sort(
    (x, y) => time(x) - time(y),
  );
  if (!times.length) return "";
  if (times.length === 1) return `; launched ${times[0]}`;
  return `; latest launch per host from ${times[0]} to ${times[times.length - 1]}`;
}
