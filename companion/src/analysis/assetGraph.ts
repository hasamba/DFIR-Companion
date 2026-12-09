import {
  SEVERITY_RANK,
  worstSeverity,
  type InvestigationState,
  type IOC,
  type ForensicEvent,
  type Severity,
} from "./stateTypes.js";
import { SubstringIndex } from "./substringIndex.js";
import { resolveHost, type HostAliasIndex } from "./hostAlias.js";
import { isMentionedIoc } from "./iocMentioned.js";
import { isAccountNoise } from "./accountNoise.js";

// Derives the asset ↔ IoC graph from the investigation state. An "asset" is a victim
// entity an event happened on: a HOST (from each event's `asset` field — populated by THOR,
// CSV/Velociraptor imports and the vision model) or an ACCOUNT (extracted from event text:
// DOMAIN\user or user@domain). An edge means "this IoC was seen in an event on this asset",
// so per asset you get all its IoCs and per IoC all the assets it touched. Pure + deterministic.
//
// v1: hosts and accounts. Services are a future asset type (no extractor yet).

export type AssetType = "host" | "account" | "service" | "other";

export interface GraphAsset {
  id: string; // stable id, e.g. "host:alclient07"
  name: string; // display name
  type: AssetType;
  compromised: boolean; // has a finding, or a Critical/High event
  iocIds: string[]; // connected IoC ids
  findingIds: string[];
  eventCount: number;
  maxSeverity: Severity;
}

export interface GraphIoc {
  id: string;
  type: string;
  value: string;
  verdict?: string; // worst threat-intel verdict, if enriched
  assetIds: string[]; // connected asset ids
  // #1461: the value was read out of free text (a command line) — every edge from it is a
  // reference the asset was told about, never a connection it made. Absent = observed.
  mentioned?: true;
}

export interface AssetGraphEdge {
  asset: string;
  ioc: string;
  referenced?: true; // #1461: the IoC is `mentioned` — draw as a reference, not a connection
}

export interface AssetGraph {
  assets: GraphAsset[];
  iocs: GraphIoc[]; // only IoCs connected to ≥1 asset
  edges: AssetGraphEdge[];
}

// Optional time-window scope (#83): when set, only forensic events whose `timestamp` falls in
// [from, until] contribute to the graph, so brushing a range on the swimlane (or applying a saved
// dwell-window) narrows the asset/evidence graphs to that window. Both bounds are ISO-8601 UTC and
// independently optional (open-ended on either side). Shared by buildAssetGraph + buildEvidenceGraph.
export interface TimeWindow {
  from?: string;
  until?: string;
}

// True when an event is inside the window. Events with an unparseable/absent timestamp are KEPT —
// mirrors the dashboard's client-side _evMatchesTimeRange ("undated → can't prove out of range →
// keep") so the two filters agree. A null/empty window matches everything.
function eventInWindow(e: ForensicEvent, w?: TimeWindow): boolean {
  if (!w || (!w.from && !w.until)) return true;
  const t = Date.parse(e.timestamp);
  if (Number.isNaN(t)) return true;
  if (w.from) {
    const f = Date.parse(w.from);
    if (!Number.isNaN(f) && t < f) return false;
  }
  if (w.until) {
    const u = Date.parse(w.until);
    if (!Number.isNaN(u) && t > u) return false;
  }
  return true;
}

// The forensic timeline narrowed to a time window (returns the same array when no window is set, so
// the unfiltered path allocates nothing). Both graph builders funnel their timeline through this.
export function filterTimeline(events: readonly ForensicEvent[], w?: TimeWindow): ForensicEvent[] {
  if (!w || (!w.from && !w.until)) return events as ForensicEvent[];
  return events.filter((e) => eventInWindow(e, w));
}

// Dotted-quad shape (loose — any 4 dot-separated 1-3 digit groups). Used only to decide whether an
// IOC value needs boundary-aware description matching, not to validate octet ranges.
const IPV4_SHAPE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

// "Which IOC values appear in an event description". For IP-shaped values a raw substring match
// over-links — IOC `1.1.1.1` matches inside `11.1.1.10` and `192.168.1.1` inside `192.168.1.10` — so
// an IP occurrence only counts with no digit or dot on either side (mirrors the geographic-map fix,
// #133, and the boundary-aware token match in iocCorroboration.ts). All values are found in ONE pass
// per description: a per-value `includes`/regex was events × IoCs scans and pinned the server CPU on
// a real case. Built once per graph (not per event).
interface DescPattern {
  ioc: IOC;
  ipShaped: boolean;
}
interface DescIndex {
  index: SubstringIndex;
  patterns: DescPattern[];
}
function buildDescIndex(iocs: readonly IOC[]): DescIndex {
  const patterns: DescPattern[] = [];
  const values: string[] = [];
  for (const i of iocs) {
    // Match the IOC's own value plus any analyst-merged alias values (#82) — an event mentioning
    // the pre-merge duplicate value should still link to the canonical IOC.
    for (const v of [i.value, ...(i.aliasValues ?? [])].map((s) => s.toLowerCase())) {
      if (v.length < 4) continue;
      patterns.push({ ioc: i, ipShaped: IPV4_SHAPE.test(v) });
      values.push(v);
    }
  }
  return { index: new SubstringIndex(values), patterns };
}

const IP_NEIGHBOR = /[\d.]/;
// IoCs in pattern (= IoC list) order, not text order, so edges and asset IoC lists come out in the
// same order the old per-IoC loop produced.
function descriptionIocs(d: DescIndex, descLower: string): IOC[] {
  const hits = new Set<number>();
  d.index.forEachMatch(descLower, (p, start) => {
    if (hits.has(p)) return;
    if (d.patterns[p].ipShaped) {
      const end = start + d.index.patternLength(p);
      if (IP_NEIGHBOR.test(descLower.charAt(start - 1)) || IP_NEIGHBOR.test(descLower.charAt(end))) return;
    }
    hits.add(p);
  });
  return [...hits].sort((a, b) => a - b).map((p) => d.patterns[p].ioc);
}

function basename(p: string): string {
  return (p.split(/[\\/]/).pop() || p).toLowerCase();
}

const VERDICT_ORDER = ["malicious", "suspicious", "harmless", "unknown"];
function worstVerdict(i: IOC): string | undefined {
  let best: string | undefined;
  for (const e of i.enrichments ?? []) {
    if (best === undefined || VERDICT_ORDER.indexOf(e.verdict) < VERDICT_ORDER.indexOf(best))
      best = e.verdict;
  }
  return best;
}

// DOMAIN\user — guarded so it doesn't match file-path segments (C:\Users\srv). UPN/email accounts.
// Read the #3049 way (anonUsernames.ts NETBIOS_ACCT): Unicode letters, no cap on the user half, and a
// qualifier that starts right after a non-ASCII letter is read back to the start of its word (#3058).
const NETBIOS_ACCT =
  /(?<![\\/:.\w])(\p{L}[\p{L}\p{N}.-]{1,14})\\([\p{L}\p{N}._$-]{2,})(?![\\/\p{L}\p{N}_])/gu;
// The reading before #3058: ASCII only, the user half capped at 20 characters.
const LEGACY_NETBIOS_ACCT =
  /(?<![\\/:.\w])([A-Za-z][A-Za-z0-9.-]{1,14})\\([A-Za-z0-9._$-]{2,20})(?![\\/\w])/g;
const WORD_BEFORE = /[\p{L}\p{N}]+$/u;
const UPN_ACCT = /([A-Za-z0-9._-]{2,}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g;
// Registry hive roots are included for the same reason as filesystem roots: "HKU\S-1-5-21-…" is a
// path, not a logon — and because the user half is length-capped, the SID's RID gets truncated, so
// distinct users on distinct hosts would otherwise collapse into one identical bogus "account".
const PATH_DOMAINS =
  /^(Users|Windows|Program|ProgramData|ProgramFiles|System|System32|AppData|Device|Temp|Documents|Desktop|Downloads|HKU|HKLM|HKCU|HKCR|HKCC|Registry)$/i;
// The right-hand side ends in a file extension → it's a path segment (e.g. Zip\7z.exe), not a
// DOMAIN\user. Real Windows usernames don't end in .exe/.dll/etc. Curated (not "any dotted suffix")
// so legitimate dotted accounts like CORP\first.last are NOT rejected.
export const FILE_EXT_USER =
  /\.(exe|dll|sys|drv|scr|com|cpl|ocx|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|msi|msp|lnk|url|reg|inf|zip|rar|7z|gz|tgz|tar|cab|iso|img|txt|log|csv|tsv|json|xml|yaml|yml|ini|cfg|conf|dat|bin|db|sqlite|tmp|temp|dmp|mem|evtx|pcap|doc|docx|xls|xlsx|ppt|pptx|pdf|rtf|png|jpe?g|gif|bmp|svg|ico|md|sh|py|pl|rb|php|jar|so|dylib|key|pem|crt|cer|pfx)$/i;

// NETBIOS_ACCT's lookbehind only rejects a separator ADJACENT to the domain, so it misses every
// path segment containing a space: in "…\Explorer\Shell Folders\Common Startup" the match begins
// after the space and yields "Folders\Common". Same for "C:\Program Files\Windows Defender\…"
// ("Files\Windows") and "…\Google\Drive File Stream\97.0.1.0\…" ("Stream\97.0.1"). These fake
// accounts then look "shared" across every host that ran the same software.
//
// A match is inside a path when the nearest preceding separator is joined to it by nothing but
// path-segment text (words, spaces, dots, hyphens). Three things end a path, so anything after
// them is a real account reference: prose punctuation (", " / "=" / parens — "(EID 4624) -
// FAIRHAVEN\jdoe"), a spaced dash ("…\Zip\7z.exe - by CORP\jdoe"), and a filename extension,
// which terminates the path at a leaf. The gap is also capped — a long clean run is prose.
const PATH_GAP_MAX = 40;
const PATH_GAP = /^[A-Za-z0-9 ._$-]*$/;
const PATH_ENDED = /\s-\s|\.[A-Za-z0-9]{1,4}\b/; // spaced dash, or a filename extension
function insidePathSegment(text: string, at: number): boolean {
  if (at === 0) return false;
  // Search the ORIGINAL string with a fromIndex rather than slicing off a prefix per match —
  // descriptions are long and this runs for every DOMAIN\user hit, so the prefix copies alone
  // cost ~270ms on a 10k-event report.
  const sep = Math.max(text.lastIndexOf("\\", at - 1), text.lastIndexOf("/", at - 1));
  if (sep < 0) return false; // no path anywhere before this match
  if (at - sep - 1 > PATH_GAP_MAX) return false; // too far from the path to be part of it
  const gap = text.slice(sep + 1, at);
  return PATH_GAP.test(gap) && !PATH_ENDED.test(gap);
}

export function extractAccounts(text: string): string[] {
  const out = new Set<string>();
  netbiosAccounts(text, NETBIOS_ACCT, true, out, isAccountNoise);
  let m: RegExpExecArray | null;
  UPN_ACCT.lastIndex = 0;
  while ((m = UPN_ACCT.exec(text))) out.add(m[1]);
  return [...out];
}

/**
 * The accounts the anonymizer learns from: extractAccounts plus the DOMAIN\user readings of the
 * pattern before #3058, so a name or internal domain learned before is still learned (an `é` in a
 * profile path read a different qualifier, and a user half over 20 characters a shorter one).
 */
export function learnableAccounts(text: string): string[] {
  const out = new Set<string>();
  netbiosAccounts(text, NETBIOS_ACCT, true, out);
  UPN_ACCT.lastIndex = 0;
  for (let m = UPN_ACCT.exec(text); m; m = UPN_ACCT.exec(text)) out.add(m[1]);
  netbiosAccounts(text, LEGACY_NETBIOS_ACCT, false, out);
  return [...out];
}

// `isNoise` (extractAccounts only, #3459) drops device IDs and script variables; learnableAccounts
// passes none, so the anonymizer keeps learning from every reading it learned from before.
type NoiseCheck = (text: string, at: number, end: number, qualifier: string, user: string) => boolean;

function netbiosAccounts(
  text: string,
  re: RegExp,
  readBack: boolean,
  out: Set<string>,
  isNoise?: NoiseCheck,
): void {
  re.lastIndex = 0;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const back = readBack
      ? (WORD_BEFORE.exec(text.slice(Math.max(0, m.index - 256), m.index))?.[0] ?? "")
      : "";
    const at = m.index - back.length;
    const qualifier = back + m[1];
    if (PATH_DOMAINS.test(qualifier)) continue; // skip path segments masquerading as DOMAIN\user
    if (FILE_EXT_USER.test(m[2])) continue; // skip Folder\file.ext (e.g. Zip\7z.exe) — a file, not a user
    if (insidePathSegment(text, at)) continue; // skip "Shell Folders\Common" — a spaced path segment, not a user
    if (isNoise?.(text, at, m.index + m[0].length, qualifier, m[2])) continue; // USBSTOR\Disk…, "Domain\$_"
    out.add(`${qualifier}\\${m[2]}`);
  }
}

export function buildAssetGraph(
  state: InvestigationState,
  window?: TimeWindow,
  aliasIndex?: HostAliasIndex,
): AssetGraph {
  // Scope the timeline first (#83); IoCs/findings are still keyed off the full state, so only those
  // reached by an in-window event end up linked — out-of-window links simply don't form.
  const timeline = filterTimeline(state.forensicTimeline, window);
  const iocs = state.iocs;
  const byId = new Map(iocs.map((i) => [i.id, i] as const));
  const byValue = new Map<string, IOC>();
  for (const i of iocs) {
    byValue.set(i.value.toLowerCase(), i);
    // Analyst-merged duplicate values (#82, iocMerge.ts) still resolve onto this canonical IOC.
    for (const alias of i.aliasValues ?? []) byValue.set(alias.toLowerCase(), i);
  }
  const findingById = new Map(state.findings.map((f) => [f.id, f] as const));
  const descIndex = buildDescIndex(iocs);

  const assetMap = new Map<string, GraphAsset>();
  const edgeSet = new Set<string>();
  const edges: AssetGraphEdge[] = [];
  // Asset id → its finding ids, for an O(1) dedupe beside the ordered `findingIds` array (#2058).
  const assetFindings = new Map<string, Set<string>>();

  function ensureAsset(type: AssetType, name: string): GraphAsset {
    const id = `${type}:${name.toLowerCase()}`;
    let a = assetMap.get(id);
    if (!a) {
      a = {
        id,
        name,
        type,
        compromised: false,
        iocIds: [],
        findingIds: [],
        eventCount: 0,
        maxSeverity: "Info",
      };
      assetMap.set(id, a);
    }
    return a;
  }
  function link(a: GraphAsset, ioc: IOC): void {
    const key = `${a.id}|${ioc.id}`;
    if (edgeSet.has(key)) return;
    edgeSet.add(key);
    edges.push({ asset: a.id, ioc: ioc.id, ...(isMentionedIoc(ioc) ? { referenced: true } : {}) });
    a.iocIds.push(ioc.id);
  }

  function addFindingIds(a: GraphAsset, fids: readonly string[]): void {
    let seen = assetFindings.get(a.id);
    if (!seen) assetFindings.set(a.id, (seen = new Set()));
    for (const fid of fids) {
      if (seen.has(fid)) continue;
      seen.add(fid);
      a.findingIds.push(fid);
    }
  }

  // Which IoCs an event references: structured fields, IoCs from its findings, and IoC
  // values that appear in the event description.
  function referencedIocs(e: ForensicEvent): IOC[] {
    const found = new Map<string, IOC>();
    const add = (i?: IOC) => {
      if (i) found.set(i.id, i);
    };
    if (e.sha256) add(byValue.get(e.sha256.toLowerCase()));
    if (e.md5) add(byValue.get(e.md5.toLowerCase()));
    if (e.path) {
      add(byValue.get(e.path.toLowerCase()));
      add(byValue.get(basename(e.path)));
    }
    if (e.processName) add(byValue.get(e.processName.toLowerCase()));
    for (const fid of e.relatedFindingIds) {
      const f = findingById.get(fid);
      if (f) for (const iid of f.relatedIocs) add(byId.get(iid));
    }
    for (const i of descriptionIocs(descIndex, e.description.toLowerCase())) add(i);
    return [...found.values()];
  }

  for (const e of timeline) {
    const assetsForEvent: GraphAsset[] = [];
    if (e.asset && e.asset.trim()) {
      // Merge alias spellings (short name vs FQDN, or an explicit analyst merge) onto one asset
      // node — otherwise "WIN11" and "WIN11.windomain.local" show up as two separate hosts.
      const hostName = aliasIndex ? resolveHost(aliasIndex, e.asset.trim()) : e.asset.trim();
      assetsForEvent.push(ensureAsset("host", hostName));
    }
    for (const acct of extractAccounts(e.description)) assetsForEvent.push(ensureAsset("account", acct));
    if (assetsForEvent.length === 0) continue;

    const refIocs = referencedIocs(e);
    for (const a of assetsForEvent) {
      a.eventCount++;
      a.maxSeverity = worstSeverity(a.maxSeverity, e.severity);
      addFindingIds(a, e.relatedFindingIds);
      for (const ioc of refIocs) link(a, ioc);
    }
  }

  for (const a of assetMap.values()) {
    a.compromised = a.findingIds.length > 0 || a.maxSeverity === "Critical" || a.maxSeverity === "High";
  }

  const iocAssetIds = new Map<string, string[]>();
  for (const edge of edges) {
    const arr = iocAssetIds.get(edge.ioc) ?? [];
    arr.push(edge.asset);
    iocAssetIds.set(edge.ioc, arr);
  }
  const graphIocs: GraphIoc[] = [];
  for (const [iid, assetIds] of iocAssetIds) {
    const i = byId.get(iid);
    if (!i) continue;
    graphIocs.push({
      id: i.id,
      type: i.type,
      value: i.value,
      verdict: worstVerdict(i),
      assetIds,
      ...(isMentionedIoc(i) ? { mentioned: true } : {}),
    });
  }

  const assets = [...assetMap.values()].sort(
    (a, b) =>
      Number(b.compromised) - Number(a.compromised) ||
      SEVERITY_RANK[a.maxSeverity] - SEVERITY_RANK[b.maxSeverity] ||
      a.name.localeCompare(b.name),
  );
  graphIocs.sort((a, b) => a.value.localeCompare(b.value));

  return { assets, iocs: graphIocs, edges };
}
