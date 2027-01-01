// Detection-burst grouping for the SYNTHESIS PROMPT ONLY (spec 2026-07-21). The typical import is
// Velociraptor output from artifacts that already carry a verdict — Hayabusa, DetectRaptor, YARA — so
// the forensic timeline is mostly graded detections, and the same Sigma rule fires hundreds of times.
// Each occurrence used to consume one of the 300 prompt seats, so the model read the same sentence
// hundreds of times while genuinely distinct detections never reached it.
//
// This collapses occurrences of the SAME activity pattern at the SAME severity, within `gapSeconds` of
// each other, into ONE representative row carrying the count, the host spread and the time span. It is
// derived on read and PURE: no case state is touched, nothing is persisted, and the representative is
// a copy — the analyst's timeline, event ids, severities and findings are unaffected.
//
// Deliberate boundaries:
//   * Groups never span severities, so "every Critical/High is an anchor" stays exact.
//   * Grouping crosses hosts on purpose — one rule firing on six hosts IS the lateral-movement signal,
//     and it stays explicit on the rendered line instead of being flattened away.
//   * Undated events have no position on the time axis, so they are never grouped.
//   * The gap default is 1 hour, NOT burstDetect's DEFAULT_GAP_SECONDS (300). Five minutes is right for
//     detecting attack phases across a whole timeline, but here it would shatter a rule firing every
//     ten minutes into six entries.
//
// KNOWN LIMITATION: the pattern fingerprint comes from prevalence.ts's patternKey, which normalizes
// bare numbers to <n> so "robocopy C:\data\1" and "…\2" collapse to one shape. Two DIFFERENT detections
// whose descriptions differ ONLY by a number therefore merge into a single group. Real Sigma/YARA rule
// titles carry words, so this does not bite in practice, and using the same fingerprint everywhere keeps
// grouping consistent with the prevalence/rarity baseline. See the matching test in synthGroup.test.ts.

import type { ForensicEvent, Severity } from "./stateTypes.js";
import { patternKey, commandShape } from "./prevalence.js";
import { detectionRuleHead } from "./detectionRuleHead.js";
import { byEventTime } from "./forensicSort.js";
import { compareTimes, latestTime } from "./timeOrder.js";
import { resolveHost, type HostAliasIndex } from "./hostAlias.js";
import { groupMemberLines, renderGroupMembers } from "./synthGroupMembers.js";

// Re-exported so existing callers keep one import path; the helper lives lower so the
// false-positive similarity scorer (analysis/findings) can share it without importing up.
export { detectionRuleHead };

// Default ceiling on how many forensic events (after burst grouping) reach a prompt, overridable with
// DFIR_AI_SYNTH_MAX_EVENTS. Raised from 300 to 600 when grouping landed: collapsing repeated detections
// roughly halves the row count on a detection-heavy import, so 600 rows cost about what 300 used to and
// are enough to put EVERY non-Info event in front of the model on a typical Velociraptor + Sigma/YARA
// case (measured: 1089 events → 546 rows → 100% coverage, ~49k timeline tokens against a ~105k budget).
export const DEFAULT_MAX_PROMPT_EVENTS = 600;

/** The event cap for a prompt: DFIR_AI_SYNTH_MAX_EVENTS when set and valid, else the default. */
export function maxPromptEvents(env: NodeJS.ProcessEnv = process.env): number {
  const n = Number(env.DFIR_AI_SYNTH_MAX_EVENTS);
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_MAX_PROMPT_EVENTS;
}

/**
 * Whether Info-severity events are sent to the model. OFF by default: the forensic timeline of a real
 * import carries a tail of Info telemetry that would occupy prompt seats the graded detections need —
 * measured on a real case, 213 Info events pushed the prompt from 546 rows to 759, past the cap, which
 * cost 26 NON-Info detections their place. Anything genuinely important is graded out of Info by the
 * deterministic content tagger before synthesis runs, and every event stays in the case and the
 * timeline either way; this only decides who gets prompt budget. Set DFIR_SYNTH_INCLUDE_INFO=1 to
 * restore the previous behaviour.
 */
export function promptIncludesInfo(env: NodeJS.ProcessEnv = process.env): boolean {
  return /^(1|true|on|yes)$/i.test((env.DFIR_SYNTH_INCLUDE_INFO ?? "").trim());
}

/**
 * The events eligible for the synthesis prompt, in the caller's order. Pure: returns the SAME event
 * objects (never copies or reorders), so downstream identity checks and id sets keep working.
 */
export function promptCandidates(
  events: readonly ForensicEvent[],
  env: NodeJS.ProcessEnv = process.env,
): ForensicEvent[] {
  if (promptIncludesInfo(env)) return [...events];
  return events.filter((e) => e.severity !== "Info");
}

export const DEFAULT_GROUP_GAP_SECONDS = 3600; // 1 hour between occurrences starts a new burst
export const DEFAULT_GROUP_MIN_REPEATS = 4; // below this, collapsing costs detail and saves nothing
export const DEFAULT_MAX_HOSTS_NAMED = 4; // how many host names (and addresses) the rendered line spells out

export interface DetectionGroup {
  key: string; // "<severity>|<patternKey>" — the bucket this burst came from
  representative: ForensicEvent; // the EARLIEST member; its id anchors the prompt row
  memberIds: string[]; // every event this group represents (incl. the representative)
  members: ForensicEvent[]; // the same events, chronological, representative first (#1501 — no copies)
  count: number; // memberIds.length
  records: number; // records the members stand for: a member folded at import holds several (#4149)
  hosts: string[]; // distinct assets, first-seen order
  addresses: string[]; // distinct caller addresses the members recorded, first-seen order (#4149)
  first: string; // earliest member timestamp (ISO)
  last: string; // latest member END time (ISO)
  severity: Severity; // shared by every member (groups never span severities)
}

export interface GroupOptions {
  gapSeconds?: number;
  minRepeats?: number;
  aliasIndex?: HostAliasIndex; // fold short-name/FQDN spellings into one host in the group's host list
}

export interface CollapsedPrompt {
  events: ForensicEvent[]; // representatives + ungrouped events, input order
  groupById: Map<string, DetectionGroup>; // representative event id → its group
  memberIdsByRepresentative: Map<string, string[]>; // representative event id → every id it covers
}

// The bucket key for one event. Mirrors prevalence.patternKey's hierarchy but inserts rule identity
// between the content hash and the generic description shape: a file hash is still the strongest
// identity (two distinct malware samples matched by one YARA rule must NOT merge into a single row),
// and anything that is not a detection falls through to the shared fingerprint unchanged.
function groupPatternKey(e: ForensicEvent): string {
  const hash = (e.sha256 ?? e.md5 ?? "").trim().toLowerCase();
  if (hash) return `hash:${hash}`;
  const head = detectionRuleHead(e.description, e.canonical?.producer?.sigmaMatches);
  if (head) return `rule:${commandShape(head)}`;
  // patternKey reads `runner-1` and `runner-2` as one shape, and a group's suffix names no account (#4418).
  const k8sAccount = e.canonical?.producer?.importer === "k8s-audit" ? e.canonical.actor?.name : undefined;
  return k8sAccount ? `${patternKey(e)}|by:${k8sAccount.toLowerCase()}` : patternKey(e);
}

function eventMs(e: ForensicEvent): number {
  return Date.parse(e.timestamp);
}

function isDated(e: ForensicEvent): boolean {
  return !Number.isNaN(eventMs(e));
}

/** How many records a row stands for: more than one when the importer folded repeats into it. */
const recordsOf = (e: ForensicEvent): number => Math.max(1, e.count ?? 1);

function callerAddresses(run: readonly ForensicEvent[]): string[] {
  const all = run.flatMap((e) => e.canonical?.labelAddresses ?? []);
  return [...new Set(all.filter((a) => a.role === "source").map((a) => a.address))];
}

function toGroup(key: string, run: readonly ForensicEvent[], aliasIndex?: HostAliasIndex): DetectionGroup {
  const first = run[0];
  const last = run[run.length - 1];
  const hosts: string[] = [];
  const seen = new Set<string>();
  for (const e of run) {
    const raw = (e.asset ?? "").trim();
    if (!raw) continue;
    const asset = aliasIndex ? resolveHost(aliasIndex, raw) : raw;
    if (seen.has(asset.toLowerCase())) continue;
    seen.add(asset.toLowerCase());
    hosts.push(asset);
  }
  return {
    key,
    representative: first,
    memberIds: run.map((e) => e.id),
    members: [...run],
    count: run.length,
    records: run.reduce((n, e) => n + recordsOf(e), 0),
    hosts,
    addresses: callerAddresses(run),
    first: first.timestamp,
    last: latestTime(run.flatMap((e) => [e.timestamp, e.endTimestamp])) ?? last.timestamp,
    severity: first.severity,
  };
}

/**
 * Group repeated detections into bursts. Buckets by (severity, activity pattern), sorts each bucket
 * chronologically, and starts a new burst whenever consecutive occurrences are more than `gapSeconds`
 * apart. Bursts shorter than `minRepeats` are not emitted — their events stay individual rows.
 * Pure and deterministic; the input array is never mutated.
 */
export function groupDetections(events: readonly ForensicEvent[], opts: GroupOptions = {}): DetectionGroup[] {
  const gapMs = Math.max(0, (opts.gapSeconds ?? DEFAULT_GROUP_GAP_SECONDS) * 1000);
  const minRepeats = Math.max(2, opts.minRepeats ?? DEFAULT_GROUP_MIN_REPEATS);

  const buckets = new Map<string, ForensicEvent[]>();
  for (const e of events) {
    if (!isDated(e)) continue; // undated: no position on the time axis, never grouped
    const pk = groupPatternKey(e);
    if (!pk) continue; // no stable pattern (empty description, no hash/process)
    const key = `${e.severity}|${pk}`;
    const list = buckets.get(key);
    if (list) list.push(e);
    else buckets.set(key, [e]);
  }

  const out: DetectionGroup[] = [];
  for (const [key, list] of buckets) {
    const sorted = [...list].sort(byEventTime);
    let run: ForensicEvent[] = [];
    const flush = (): void => {
      if (run.length >= minRepeats) out.push(toGroup(key, run, opts.aliasIndex));
      run = [];
    };
    for (const e of sorted) {
      if (run.length && eventMs(e) - eventMs(run[run.length - 1]) > gapMs) flush();
      run.push(e);
    }
    flush();
  }
  return out.sort((a, b) => a.first.localeCompare(b.first) || a.key.localeCompare(b.key));
}

/**
 * Collapse a scoped event list into the rows that should be rendered into the prompt: one
 * representative per burst (carrying `count` + `endTimestamp`, matching the aggregation convention
 * ForensicEvent already documents) plus every event that was not grouped, in the caller's original
 * order. The representative is a COPY — source events are never mutated.
 */
export function collapseForPrompt(
  events: readonly ForensicEvent[],
  opts: GroupOptions = {},
): CollapsedPrompt {
  const groups = groupDetections(events, opts);
  const groupById = new Map<string, DetectionGroup>();
  const memberIdsByRepresentative = new Map<string, string[]>();
  const claimed = new Set<string>();
  for (const g of groups) {
    groupById.set(g.representative.id, g);
    memberIdsByRepresentative.set(g.representative.id, g.memberIds);
    for (const id of g.memberIds) claimed.add(id);
  }

  const out: ForensicEvent[] = [];
  for (const e of events) {
    const g = groupById.get(e.id);
    if (g) {
      out.push({ ...e, count: g.records, endTimestamp: g.last });
      continue;
    }
    if (claimed.has(e.id)) continue; // a non-representative member — covered by its group
    out.push(e);
  }
  return { events: out, groupById, memberIdsByRepresentative };
}

/** The first `cap` values, then how many more there are. */
function nameSome(values: readonly string[], cap: number): string {
  const more = values.length > cap ? `, +${values.length - cap} more` : "";
  return `${values.slice(0, cap).join(", ")}${more}`;
}

/**
 * The suffix of a row the IMPORTER folded, e.g. " ⟨30 times, last at 2026-03-01T20:48:00.000Z⟩" (#4149);
 * "" for a row that stands for one record. The full time, because a fold can cross midnight.
 */
export function renderFoldSuffix(e: ForensicEvent): string {
  const records = recordsOf(e);
  if (records < 2) return "";
  const later = e.endTimestamp && compareTimes(e.endTimestamp, e.timestamp) > 0;
  return ` ⟨${records} times${later ? `, last at ${e.endTimestamp}` : ""}⟩`;
}

/**
 * The suffix appended to a grouped row in the prompt, e.g.
 * " ⟨grouped: 412× identical detection on 6 hosts (dc-01, ws-14, ws-15, +3 more) between … and …⟩".
 * A burst whose members ran DIFFERENT commands (one binary, six discovery commands — #1501) is not
 * identical: it says so and names each member's command with its id (synthGroupMembers.ts).
 */
export function renderGroupSuffix(g: DetectionGroup, maxHostsNamed = DEFAULT_MAX_HOSTS_NAMED): string {
  const cap = Math.max(1, maxHostsNamed);
  const where = g.hosts.length
    ? ` on ${g.hosts.length} host${g.hosts.length === 1 ? "" : "s"} (${nameSome(g.hosts, cap)})`
    : "";
  // The row's own text names one caller, so a burst that joins several must say so (#4149).
  const callers =
    g.addresses.length > 1 ? ` from ${g.addresses.length} addresses (${nameSome(g.addresses, cap)})` : "";
  const records = g.records > g.count ? ` (${g.records} records)` : "";
  const span = g.last && g.last !== g.first ? ` between ${g.first} and ${g.last}` : "";
  const members = renderGroupMembers(groupMemberLines(g.members));
  const sameness = members ? "same detection" : "identical detection";
  return ` ⟨grouped: ${g.count}× ${sameness}${records}${where}${callers}${span}${members}⟩`;
}

/** What a prompt row stands for: its whole burst when grouped, else the records its importer folded. */
export const renderRowSuffix = (e: ForensicEvent, group: DetectionGroup | undefined): string =>
  group ? renderGroupSuffix(group) : renderFoldSuffix(e);

/** Grouping is ON unless explicitly disabled, so existing deployments get the fix without config. */
export function groupingEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return !/^(0|false|off|no)$/i.test((env.DFIR_SYNTH_GROUP ?? "").trim());
}

/**
 * Read the tunables from the environment, falling back to the defaults on absent/invalid values.
 * Scoped to just the two numeric knobs (not `Required<GroupOptions>`) because `aliasIndex` is never
 * environment-configured — it is built from fleet/merge state and threaded in by the caller.
 */
export function groupEnvOptions(
  env: NodeJS.ProcessEnv = process.env,
): Required<Pick<GroupOptions, "gapSeconds" | "minRepeats">> {
  const gap = Number(env.DFIR_SYNTH_GROUP_GAP_SECONDS);
  const min = Number(env.DFIR_SYNTH_GROUP_MIN_REPEATS);
  return {
    gapSeconds: Number.isFinite(gap) && gap > 0 ? gap : DEFAULT_GROUP_GAP_SECONDS,
    minRepeats: Number.isFinite(min) && min >= 2 ? min : DEFAULT_GROUP_MIN_REPEATS,
  };
}
