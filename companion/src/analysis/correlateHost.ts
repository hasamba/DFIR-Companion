// Host scoping for correlate.ts: which rows may share a timeline row by host (#345, #3202).
//
// Every host-keyed step buckets on the SHORT hostname: an EDR reports `ws01` while the Windows
// log records the FQDN `ws01.corp.example.test` for the same host, and keying on the full
// string would never match. But a short name is not an identity on its own: `ws01.east.example.test`
// and `ws01.west.example.test` are two machines, and a wrong merge silently credits one host's
// evidence to the other (#3202). So each short-host bucket is split again by the FULL name. A bare
// short name joins an FQDN only when the bucket holds exactly ONE FQDN with that short name — where
// nothing is ambiguous — and otherwise stays on its own row. The DSU carries the FQDN as a fact too
// (correlate.ts unionFactsOf), so no step and no bare row can bridge two domains.

import type { ForensicEvent } from "./stateTypes.js";

// AN IP LITERAL IS NOT AN FQDN and must survive whole. RFC 5424's HOSTNAME field explicitly permits
// an address, and several importers put one in `asset`; truncating at the first dot collapsed every
// host on a /8 onto the key "10", so two different machines read as one — which silently suppressed
// the lateral-movement split this exists to make (#345) and, in clockSkew.ts, attributed one host's
// timestamps to another. IPv6 is returned whole for the same reason (an IPv4-mapped IPv6 address contains dots).
const IPV4_LITERAL = /^\d{1,3}(?:\.\d{1,3}){3}$/;

const isAddress = (s: string): boolean => s.includes(":") || IPV4_LITERAL.test(s);

/** The short hostname a row is bucketed on; "" when the event has no recorded host. */
export function shortHost(asset: string | undefined): string {
  const s = (asset ?? "").trim().toLowerCase();
  if (!s) return "";
  if (isAddress(s)) return s;
  return s.split(".")[0].trim();
}

/** The full hostname, normalised (case, surrounding space, trailing dot); "" when none. */
export function fullHost(asset: string | undefined): string {
  return (asset ?? "").trim().toLowerCase().replace(/\.+$/, "");
}

/** The FQDN a row names — a dotted name that is not an address — else undefined (a bare name or an IP). */
export function fqdnOf(asset: string | undefined): string | undefined {
  const s = fullHost(asset);
  return s.includes(".") && !isAddress(s) ? s : undefined;
}

/**
 * The machine a row names for correlation: its FQDN; for a bare name the analyst dismissed as a
 * different machine from an FQDN of that name (Duplicate Hosts, #3248), the bare name itself — a
 * value that disagrees with every FQDN, so it never joins one; otherwise undefined (no claim).
 */
export function machineFact(asset: string | undefined, distinct?: ReadonlySet<string>): string | undefined {
  const f = fqdnOf(asset);
  if (f || !distinct?.size) return f;
  const short = shortHost(asset);
  return short && !isAddress(short) && distinct.has(short) ? short : undefined;
}

/**
 * Split indices that already share a short host by their FULL host. A bare-name group (and any row
 * with no FQDN) attaches to the single FQDN group when the bucket holds exactly one; otherwise it
 * stays its own group, unresolved. A dismissed bare name (`distinct`, #3248) is its own group.
 */
export function splitByFullHost(
  indices: readonly number[],
  evs: readonly ForensicEvent[],
  distinct?: ReadonlySet<string>,
): number[][] {
  const byFqdn = new Map<string, number[]>();
  const bare: number[] = [];
  for (const i of indices) {
    const f = machineFact(evs[i].asset, distinct);
    if (f) (byFqdn.get(f) ?? byFqdn.set(f, []).get(f)!).push(i);
    else bare.push(i);
  }
  if (byFqdn.size === 0) return [[...indices]];
  const groups = [...byFqdn.values()];
  if (bare.length) {
    if (groups.length === 1) groups[0] = [...groups[0], ...bare].sort((a, b) => a - b);
    else groups.push(bare);
  }
  return groups;
}

// Split one artifact bucket (same hash, or same path) into the sets that may actually merge.
//
// A hash or a path identifies an ARTIFACT, not an event: the same binary dropped on two machines is
// two facts, and the gap between them IS the lateral movement. Merging across hosts collapsed that
// into one row — taking the timestamp from one host and the name from the other, and leaving the
// evidence graph a single asset where its lateral_move rule needs two (#345).
//
// Events with no recorded host are the exception. Attributing one to a host would be a guess, but
// refusing to merge them at all would re-duplicate the AI-extracted rows that today gain their asset
// from a structured sibling. So they group with each other, and join a real host only when the
// artifact was seen on EXACTLY ONE — where there is nothing to be ambiguous about.
export function hostScopedGroups(
  indices: number[],
  evs: readonly ForensicEvent[],
  crossHost: boolean,
  distinct?: ReadonlySet<string>,
): number[][] {
  if (crossHost) return [indices];
  const byHost = new Map<string, number[]>();
  for (const i of indices) {
    const key = shortHost(evs[i].asset);
    (byHost.get(key) ?? byHost.set(key, []).get(key)!).push(i);
  }
  const unknown = byHost.get("") ?? [];
  byHost.delete("");
  const groups = [...byHost.values()].flatMap((g) => splitByFullHost(g, evs, distinct));
  if (groups.length === 1) {
    groups[0].push(...unknown);
    return groups;
  } // unambiguous → attach
  if (unknown.length) groups.push(unknown);
  return groups;
}

/**
 * The asset a merged row shows: the primary's, except that a bare short name gives way to the one
 * FQDN of the group with that short name — the more specific spelling, which a later import needs
 * to stay on the right domain (#3202).
 */
export function mostSpecificAsset(
  primaryAsset: string | undefined,
  events: readonly ForensicEvent[],
  distinct?: ReadonlySet<string>,
): string | undefined {
  if (!primaryAsset || fqdnOf(primaryAsset)) return primaryAsset;
  const short = shortHost(primaryAsset);
  if (!short || isAddress(short) || distinct?.has(short)) return primaryAsset; // #3248
  const named = new Map<string, string>();
  for (const e of events) {
    const f = fqdnOf(e.asset);
    if (f && shortHost(f) === short && !named.has(f)) named.set(f, e.asset!.trim());
  }
  return named.size === 1 ? [...named.values()][0] : primaryAsset;
}

// The same rule for the detectors that PAIR rows on one host (#3245): a download then its run, a
// precursor window, a certutil leg, a collect request's target. Each used the short name alone, so
// `ws01.east.example.test` and `ws01.west.example.test` paired as one machine. Two different FQDNs
// are two machines; a bare name still pairs with an FQDN of its short name, as before.

/**
 * Whether two recorded hosts may name one machine: same short name, and not two different FQDNs.
 * A bare name the analyst dismissed as a different machine (`distinct`, #3250) never matches an FQDN.
 */
export function sameMachine(
  a: string | undefined,
  b: string | undefined,
  distinct?: ReadonlySet<string>,
): boolean {
  if (shortHost(a) !== shortHost(b)) return false;
  const fa = machineFact(a, distinct);
  const fb = machineFact(b, distinct);
  return !(fa && fb && fa !== fb);
}

/**
 * A bucket key per machine, built once from the hosts a detector reads. A dotted name keys to its
 * normalised FQDN; a bare name keys to the ONE FQDN with that short name, or stays its own key when
 * there are none or several (unresolved — it joins neither, as correlation does, #3202). An IP
 * literal keys whole. "" when no host is recorded. A bare name in `distinct` (dismissed against an
 * FQDN of its name in Duplicate Hosts, #3250) keys to itself, so it joins neither FQDN.
 */
export function machineKeyer(
  assets: Iterable<string | undefined>,
  distinct?: ReadonlySet<string>,
): (asset: string | undefined) => string {
  const byShort = new Map<string, Set<string>>();
  for (const a of assets) {
    const f = fqdnOf(a);
    if (!f) continue;
    const short = shortHost(f);
    (byShort.get(short) ?? byShort.set(short, new Set()).get(short)!).add(f);
  }
  return (asset) => {
    const f = fqdnOf(asset);
    if (f) return f;
    const short = shortHost(asset);
    const named = distinct?.has(short) ? undefined : byShort.get(short);
    return named?.size === 1 ? [...named][0] : short;
  };
}
