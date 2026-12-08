import type { ForensicEvent, IOC, Severity } from "./stateTypes.js";
import { isInternalIp, isInternalIpv6 } from "./anonymize.js";
import { embeddedIpv4, expandIpv6Groups } from "./iocValue.js";

// Beacon / C2 pattern detection (issue #82).
//
// A compromised host calling home to its C2 does so PERIODICALLY — a callback every N seconds
// (± a little jitter). The raw forensic timeline shows each connection as its own row, so the
// regularity that screams "beacon" is invisible to the eye when hundreds of network events are
// interleaved. This groups outbound connection events by (source host, destination IP, destination
// port, owning process) and flags any tuple whose inter-arrival intervals are TOO REGULAR to be
// human traffic.
//
// Pure, deterministic, NO AI call and NO network — a statistics pass over events the network
// importers (Suricata/Zeek `networkImport`, SIEM/Velociraptor netstat) already produced with
// `srcIp`/`dstIp`/`port`/`asset`. Like attack phases and adversary hints, this is DERIVED ON READ:
// never persisted to state, re-computed from the timeline each time it's requested.
//
// CRUCIAL FRAMING: low jitter is a *candidate*, not a verdict. Legitimate software also polls on a
// timer (NTP, software-update checks, telemetry, monitoring agents). The output is a hunting lead —
// the analyst confirms against the destination's reputation and the process that owns the socket.
//
// GRADING (#3391): "public" alone is not enough for High — every host polls a CDN or an update
// service. High needs a malicious/suspicious threat-intel verdict on the destination, OR a public
// destination that at most BEACON_RARE_MAX_HOSTS distinct sources contact. The host count is over
// the INPUT timeline (the forensic timeline — never the super-timeline, CLAUDE.md §7), all ports,
// every outbound row whether or not that host itself beacons. It counts recorded source strings
// (asset, else srcIp, else "(unknown)"), so one machine named two ways counts twice. Rows with no
// recorded source make rarity unproven (#3411): "(unknown)" may be any number of machines, so such a
// public destination grades Medium ("public-unproven") unless its reputation is bad.

export interface BeaconCandidate {
  id: string; // stable per-timeline id: "beacon-1", "beacon-2", …
  source: string; // the calling host (event.asset, falling back to srcIp), or "(unknown)"
  destIp: string; // the destination IP being contacted
  destPort?: number; // the destination port, when the events carried one
  eventCount: number; // number of connection events in the tuple (occurrences)
  intervalSeconds: number; // MEDIAN inter-arrival interval (seconds), rounded — the beacon period
  jitterSeconds: number; // median absolute deviation of the intervals (seconds), rounded
  jitterPct: number; // MAD / median × 100, rounded — the regularity score (lower = more beacon-like)
  firstSeen: string; // earliest event timestamp in the tuple
  lastSeen: string; // latest event timestamp in the tuple
  severity: Severity; // High for a bad-reputation or a public-and-rare destination, else Medium (#3391)
  severityReason: BeaconSeverityReason; // why it got that grade
  external: boolean; // destination is not an internal IPv4/IPv6 address or a masked internal token
  hostCount: number; // distinct recorded sources contacting destIp (any port) in the input timeline
  processName?: string; // the earliest row's recorded process; absent = not recorded
  eventIds: string[]; // backing forensic-event ids, chronological — for linking from the panel/report
}

export type BeaconSeverityReason =
  "bad-reputation" | "public-rare" | "public-common" | "public-unproven" | "internal";

// A destination contacted by this many distinct sources or fewer is "rare" (#3391 product decision).
export const BEACON_RARE_MAX_HOSTS = 2;

// Short wording for the panel and the report, and the AI digest's longer form.
export const BEACON_REASON_TEXT: Readonly<Record<BeaconSeverityReason, string>> = {
  "bad-reputation": "bad reputation",
  "public-rare": "public, rare",
  "public-common": "public, common",
  "public-unproven": "public, source not recorded",
  internal: "internal",
};
export const BEACON_REASON_PROMPT_TEXT: Readonly<Record<BeaconSeverityReason, string>> = {
  "bad-reputation": "bad threat-intel reputation",
  "public-rare": "public and rare",
  "public-common": "public, contacted by many hosts",
  "public-unproven": "public, source host not recorded so rarity is unproven",
  internal: "internal",
};

export interface BeaconOptions {
  // Minimum number of connection events to a tuple before it's eligible. Default 5 (≥4 intervals).
  minCount?: number;
  // Maximum interval jitter (median absolute deviation as a % of the median interval) for a tuple
  // to count as a beacon. Default 20%.
  maxJitterPct?: number;
  // Destination IPs (canonical form, as badReputationIps() builds them) carrying a malicious/suspicious verdict — see
  // badReputationIps(). Absent = no reputation input.
  badReputationIps?: ReadonlySet<string>;
}

export const DEFAULT_BEACON_MIN_COUNT = 5;
export const DEFAULT_BEACON_MAX_JITTER_PCT = 20;

// The shared "this is a lead, not a verdict" disclaimer — rendered on every surface (panel + report).
export const BEACON_CAVEAT =
  "Periodic traffic is a hunting lead, not a verdict — legitimate software also polls on a timer (updates, NTP, telemetry). Confirm the destination reputation and the owning process.";

// The source label for a row that recorded neither asset nor srcIp.
const UNKNOWN_SOURCE = "(unknown)";

// One outbound connection event reduced to what beacon grouping needs.
interface Conn {
  source: string;
  sourceRecorded: boolean; // false = no asset and no srcIp, so source is the "(unknown)" bucket
  destIp: string;
  destKey: string; // canonical destination (see ipKey) — the grouping, host-count and reputation key
  processKey: string; // executable basename, lower-cased; "" = not recorded
  processName?: string; // the recorded process, trimmed
  destPort?: number;
  ms: number; // event time in epoch ms
  ts: string; // original timestamp string
  id: string;
}

// An event participates in beacon detection only if it names a destination IP and is dated. The
// destination is what a host beacons TO; without it there's no tuple. `action` is not required —
// netstat-style imports record a connection without tagging send/receive — but a receive-only row
// (inbound) is excluded so we measure the host's OUTBOUND callback cadence.
function toConn(e: ForensicEvent): Conn | null {
  const destIp = (e.dstIp ?? "").trim();
  if (!destIp) return null;
  if (e.action === "network_receive") return null; // inbound — not a callback
  const ms = Date.parse(e.timestamp);
  if (Number.isNaN(ms)) return null;
  // First non-blank of asset, then srcIp: a blank asset must not hide a recorded source IP (#3411).
  const recorded = (e.asset ?? "").trim() || (e.srcIp ?? "").trim();
  const source = recorded || UNKNOWN_SOURCE;
  const processName = (e.processName ?? "").trim();
  return {
    source,
    sourceRecorded: recorded !== "",
    destIp,
    destKey: ipKey(destIp),
    processKey: processBasename(processName),
    ...(processName ? { processName } : {}),
    destPort: typeof e.port === "number" && Number.isFinite(e.port) ? e.port : undefined,
    ms,
    ts: e.timestamp,
    id: e.id,
  };
}

// "C:\\Windows\\svchost.exe" and "svchost.exe" are one program for grouping: the text after the last
// slash or backslash, lower-cased. Two different paths with the same file name merge — by design.
function processBasename(name: string): string {
  return name
    .slice(Math.max(name.lastIndexOf("\\"), name.lastIndexOf("/")) + 1)
    .trim()
    .toLowerCase();
}

// The grouping key: one beacon is one (source host → destination IP : port, process) channel. Port is
// part of the key when known, so two services on the same host↔dest pair don't blur together; events
// without a port group under the host↔dest pair alone. Rows with no recorded process form their own
// candidate and are never merged into a named one (#3391).
function tupleKey(c: Conn): string {
  return `${c.source}\u0000${c.destKey}\u0000${c.destPort ?? ""}\u0000${c.processKey}`;
}

// One identity per address, however it was written: an IPv4-mapped/compatible IPv6 address
// (::ffff:198.51.100.1, or its hex form) is its IPv4, and any other IPv6 address is its eight full
// groups — so Sysmon's mapped spelling, a bare IOC, and compressed vs expanded IPv6 all match. A
// non-IP destination is just trimmed and lower-cased. The raw spelling is kept for display.
function ipKey(raw: string): string {
  const v = raw.trim().toLowerCase();
  if (!v.includes(":")) return v;
  const v4 = embeddedIpv4(v);
  if (v4) return v4;
  const groups = expandIpv6Groups(v);
  return groups ? groups.map((g) => g.toString(16)).join(":") : v;
}

// Internal = a private IPv4/IPv6 address, or the redacted export's masked internal token (ANON_IP_n),
// so a masked internal destination is not graded as public.
function isInternalDest(ip: string): boolean {
  return isInternalIp(ip) || isInternalIpv6(ip) || /^ANON_IP_\d+$/.test(ip);
}

function grade(
  external: boolean,
  hostCount: number,
  bad: boolean,
  unnamedSource: boolean,
): [Severity, BeaconSeverityReason] {
  if (bad) return ["High", "bad-reputation"];
  if (!external) return ["Medium", "internal"];
  if (unnamedSource) return ["Medium", "public-unproven"]; // #3411: the host count cannot prove rarity
  return hostCount <= BEACON_RARE_MAX_HOSTS ? ["High", "public-rare"] : ["Medium", "public-common"];
}

const SEVERITY_RANK: Readonly<Partial<Record<Severity, number>>> = { High: 0, Medium: 1 };

// Destination IPs whose case IOC carries a malicious or suspicious enrichment verdict (#3391).
export function badReputationIps(iocs: readonly IOC[] | undefined): Set<string> {
  const out = new Set<string>();
  for (const ioc of iocs ?? []) {
    if (ioc.type !== "ip") continue;
    if (!(ioc.enrichments ?? []).some((en) => en.verdict === "malicious" || en.verdict === "suspicious"))
      continue;
    const key = ipKey(String(ioc.value ?? ""));
    if (key) out.add(key);
  }
  return out;
}

// Median of a non-empty list (copies + sorts; even length averages the two middle values).
function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

// Median absolute deviation — a ROBUST spread measure. Unlike stddev, a few off-cadence intervals
// (a missed beacon, an operator-interaction burst, a long idle gap) can't inflate it, so a real
// beacon with occasional irregular check-ins is still recognised as periodic.
function medianAbsoluteDeviation(values: number[], med: number): number {
  if (values.length === 0) return 0;
  return median(values.map((v) => Math.abs(v - med)));
}

// Detect periodic beaconing in a forensic timeline. Returns candidates worst-first (external before
// internal, then most regular, then most frequent), each with the backing event ids. An empty or
// non-network timeline yields no candidates.
export function detectBeacons(events: readonly ForensicEvent[], opts: BeaconOptions = {}): BeaconCandidate[] {
  const minCount = Math.max(3, Math.floor(opts.minCount ?? DEFAULT_BEACON_MIN_COUNT)); // ≥3 ⇒ ≥2 intervals
  const maxJitterPct = Math.max(0, opts.maxJitterPct ?? DEFAULT_BEACON_MAX_JITTER_PCT);

  const bad = opts.badReputationIps ?? new Set<string>();

  // Bucket connection events by tuple, and count distinct sources per destination over EVERY
  // outbound row (before the count/jitter filters), whatever the port.
  const groups = new Map<string, Conn[]>();
  const sourcesByDest = new Map<string, Set<string>>();
  const unnamedDests = new Set<string>(); // destinations at least one row with no recorded source contacted
  for (const e of events) {
    const c = toConn(e);
    if (!c) continue;
    const seen = sourcesByDest.get(c.destKey);
    if (seen) seen.add(c.source);
    else sourcesByDest.set(c.destKey, new Set([c.source]));
    if (!c.sourceRecorded) unnamedDests.add(c.destKey);
    const key = tupleKey(c);
    const bucket = groups.get(key);
    if (bucket) bucket.push(c);
    else groups.set(key, [c]);
  }

  const candidates: BeaconCandidate[] = [];
  for (const conns of groups.values()) {
    if (conns.length < minCount) continue;
    conns.sort((a, b) => a.ms - b.ms || a.id.localeCompare(b.id));

    // Inter-arrival intervals (seconds) between consecutive connections.
    const intervals: number[] = [];
    for (let i = 1; i < conns.length; i++) intervals.push((conns[i].ms - conns[i - 1].ms) / 1000);
    if (intervals.length < 2) continue;

    // Robust period estimate: the MEDIAN interval and its median absolute deviation. Using median
    // over mean means a handful of irregular check-ins (a missed beacon, an operator burst, an idle
    // overnight gap) don't hide an otherwise-periodic channel — the common real-world case.
    const med = median(intervals);
    if (med <= 0) continue; // half the gaps are zero-length — a same-instant burst, not periodic
    const mad = medianAbsoluteDeviation(intervals, med);
    const jitterPct = (mad / med) * 100;
    if (jitterPct > maxJitterPct) continue; // too irregular — human traffic, not a beacon

    const first = conns[0];
    const external = !isInternalDest(first.destIp);
    const hostCount = sourcesByDest.get(first.destKey)?.size ?? 1;
    const [severity, severityReason] = grade(
      external,
      hostCount,
      bad.has(first.destKey),
      unnamedDests.has(first.destKey),
    );
    candidates.push({
      id: "", // assigned after sort, so ids are stable worst-first
      source: first.source,
      destIp: first.destIp,
      destPort: first.destPort,
      eventCount: conns.length,
      intervalSeconds: Math.round(med),
      jitterSeconds: Math.round(mad),
      jitterPct: Math.round(jitterPct),
      firstSeen: conns[0].ts,
      lastSeen: conns[conns.length - 1].ts,
      severity,
      severityReason,
      external,
      hostCount,
      ...(first.processName ? { processName: first.processName } : {}),
      eventIds: conns.map((c) => c.id),
    });
  }

  // Worst-first: High above Medium, then external (likely C2) above internal, then the most regular
  // (lowest jitter), then the most frequent (highest count), then by destination, then by process
  // (a recorded process before "not recorded") for a deterministic order.
  candidates.sort(
    (a, b) =>
      (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
      Number(b.external) - Number(a.external) ||
      a.jitterPct - b.jitterPct ||
      b.eventCount - a.eventCount ||
      a.destIp.localeCompare(b.destIp) ||
      Number(a.processName === undefined) - Number(b.processName === undefined) ||
      (a.processName ?? "").localeCompare(b.processName ?? ""),
  );
  candidates.forEach((c, i) => {
    c.id = `beacon-${i + 1}`;
  });
  return candidates;
}

// Unset, blank or non-numeric → the default; any finite number (0 included) → that number.
// `Number(raw) || default` would silently turn an explicit 0 into the default.
function envNumber(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const n = Number(raw);
  return Number.isFinite(n) ? n : fallback;
}

// Thresholds resolved from the environment so the route and the report agree:
//   DFIR_BEACON_MIN_COUNT     (default 5)  — minimum connection events to a tuple to consider it
//   DFIR_BEACON_MAX_JITTER_PCT (default 20) — max interval jitter (median absolute deviation as a
//                                             % of the median interval) to call it a beacon
export function beaconEnvOptions(): Required<Pick<BeaconOptions, "minCount" | "maxJitterPct">> {
  return {
    minCount: envNumber(process.env.DFIR_BEACON_MIN_COUNT, DEFAULT_BEACON_MIN_COUNT),
    maxJitterPct: envNumber(process.env.DFIR_BEACON_MAX_JITTER_PCT, DEFAULT_BEACON_MAX_JITTER_PCT),
  };
}

// The case-level call every surface uses (panel route, report §4.9, AI synthesis): env thresholds
// plus the case IOCs' reputation verdicts, over whatever timeline the caller already scoped.
export function caseBeacons(
  events: readonly ForensicEvent[],
  iocs: readonly IOC[] | undefined,
): BeaconCandidate[] {
  return detectBeacons(events, { ...beaconEnvOptions(), badReputationIps: badReputationIps(iocs) });
}
