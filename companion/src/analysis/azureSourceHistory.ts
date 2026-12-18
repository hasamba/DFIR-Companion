// Where an Azure identity usually calls from, over one upload (#3707, #3827). Two checks read it:
// a VM extension write (azureVmExtension.ts) and a Key Vault secret read (azureKeyVaultRead.ts).
//
// A source is "usual" for an identity when the identity used it on an EARLIER, DIFFERENT call, and
// that earlier use counts as a baseline — one of:
//   - the source is the identity's first source in the upload (where it started), or
//   - the earlier use is at least a day older than this one, or
//   - the earlier use carried the same mark as this one (a check's own kind of call; the extension
//     check marks extension writes, so a second push from the address of the first is usual).
// Without the baseline test, an attacker's own calls made their address familiar: on #3827's sample
// a stolen app secret ran commands from a new address for four hours, and the extension write at the
// end of the session counted as "seen before" (#3707's rule was per caller and per IP already).
//
// The history is per upload, never case-wide (user decision, 2026-12-17). A streamed import builds it
// over the whole file in its preliminary pass, so a batch edge never makes a read look new.

const DAY_MS = 24 * 60 * 60 * 1000;

/** One record as the checks read it: who, from where, when, which call, and the check's mark. */
export interface SourceSighting {
  identity: string;
  source: string;
  /** ISO time; a sighting with an unreadable time is ignored. */
  time: string;
  /** The call's id (correlation id, or an operation + target); "" makes every record its own call. */
  call: string;
  mark?: string;
}

interface Seen {
  time: number;
  call: string;
}

/** The two earliest sightings with distinct calls: enough to find the earliest one of ANOTHER call. */
type Earliest = [Seen?, Seen?];

interface Track {
  all: Earliest;
  marked: Map<string, Earliest>;
}

export interface SourceHistory {
  add(s: SourceSighting): void;
  /** True when the source is usual for the identity at this sighting's time (see the header). */
  familiar(s: SourceSighting): boolean;
  /** True when the identity used this source on any earlier, different call. */
  seenBefore(s: SourceSighting): boolean;
}

const norm = (v: string): string => v.trim().toLowerCase();
const keyOf = (identity: string, source: string): string => `${norm(identity)}\u0000${norm(source)}`;

function keep(pair: Earliest, seen: Seen): Earliest {
  const [a, b] = pair;
  if (!a || seen.time < a.time) return a && a.call !== seen.call ? [seen, a] : [seen, b];
  if (seen.call === a.call) return pair;
  return !b || seen.time < b.time ? [a, seen] : pair;
}

/** The earliest sighting in the pair that belongs to another call and precedes `time`. */
function earlierOther(pair: Earliest | undefined, time: number, call: string): Seen | undefined {
  return (pair ?? []).find((h): h is Seen => !!h && h.time < time && (!call || h.call !== call));
}

function parse(s: SourceSighting): { time: number; identity: string; source: string } | null {
  const time = Date.parse(s.time);
  if (!s.identity.trim() || !s.source.trim() || !Number.isFinite(time)) return null;
  return { time, identity: norm(s.identity), source: norm(s.source) };
}

export function createSourceHistory(sightings: Iterable<SourceSighting> = []): SourceHistory {
  const tracks = new Map<string, Track>();
  const first = new Map<string, Seen & { source: string }>();
  // A sighting with no call id is its own call: an index keeps two of them apart.
  let anon = 0;
  const callOf = (s: SourceSighting): string => norm(s.call) || `#${(anon += 1)}`;

  const add = (s: SourceSighting): void => {
    const p = parse(s);
    if (!p) return;
    const seen = { time: p.time, call: callOf(s) };
    const k = keyOf(p.identity, p.source);
    const track = tracks.get(k) ?? { all: [], marked: new Map() };
    const marked = new Map(track.marked);
    if (s.mark) marked.set(s.mark, keep(marked.get(s.mark) ?? [], seen));
    tracks.set(k, { all: keep(track.all, seen), marked });
    const f = first.get(p.identity);
    if (!f || p.time < f.time) first.set(p.identity, { ...seen, source: p.source });
  };
  for (const s of sightings) add(s);

  const lookup = (s: SourceSighting) => {
    const p = parse(s);
    if (!p) return null;
    const track = tracks.get(keyOf(p.identity, p.source));
    return { p, track, call: norm(s.call) };
  };

  return {
    add,
    seenBefore(s) {
      const l = lookup(s);
      return !!l && !!earlierOther(l.track?.all, l.p.time, l.call);
    },
    familiar(s) {
      const l = lookup(s);
      if (!l?.track) return false;
      const { p, track, call } = l;
      const prior = earlierOther(track.all, p.time, call);
      if (!prior) return false;
      if (first.get(p.identity)?.source === p.source) return true;
      if (p.time - prior.time >= DAY_MS) return true;
      return !!s.mark && !!earlierOther(track.marked.get(s.mark), p.time, call);
    },
  };
}
