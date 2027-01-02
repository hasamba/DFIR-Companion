// Cross-host / multi-source IOC anchoring (#200). In a multi-host investigation the indicators
// that CONNECT the intrusion across hosts (a C2 domain seen on the workstation AND the DB server,
// observed by Zeek + the EDR + the IDS) are the attack's backbone — but in a flat list of thousands
// of mostly per-host telemetry IOCs they're invisible. This pure module ranks indicators by their
// connective reach (distinct hosts touched + distinct tools that observed them), with a small
// OFFLINE, no-network reputation heuristic (risky TLD / DGA-ish label) as a tiebreaker. The result
// is fed into the synthesis prompt so the model anchors on the real spine instead of the flat list.
//
// No AI, no network — purely derived from the case state (the asset↔IoC graph + per-IOC tool
// corroboration), like iocCorroboration / assetGraph.

import { promptLine } from "./promptLine.js";
import { isIPv6 } from "node:net";
import type { InvestigationState, ForensicEvent } from "./stateTypes.js";
import { buildAssetGraph, type AssetGraph } from "./assetGraph.js";
import { deriveIocIndependentTools, deriveIocSources } from "./iocCorroboration.js";
import type { HostAliasIndex } from "./hostAlias.js";
import { intelOrigins, type LineageInput } from "./intelLineage.js";
import { MENTIONED_NOTE } from "./iocMentioned.js";
import { capDisclosure } from "./synthCaps.js";
import { shortHost as correlateShortHost } from "./correlateHost.js";
import { isInternalIp as isInternalIpv4, isInternalIpv6 } from "./anonymize.js";

export interface IocAnchor {
  value: string;
  type: string;
  hosts: string[]; // distinct host-type assets the IOC touched
  accounts: string[]; // distinct account-type assets it touched
  tools: string[]; // distinct tools that observed it
  malicious: boolean; // a third-party threat-intel verdict marked it malicious/suspicious
  suspicious: boolean; // offline heuristic flagged it (risky TLD / DGA-ish)
  internalConflict: boolean; // this value IS ALSO one of the case's own host assets (see below)
  mentioned?: boolean; // #1461: read out of free text — a reference the host was told about, not a peer it reached
  score: number;
}

// A malicious/suspicious verdict on a value that is ALSO one of the case's own monitored HOST
// assets (e.g. a shared internal DB/DC/file server everyone's traffic touches) is a red flag for
// STALE OR WRONG threat-intel data, not necessarily a real compromise indicator — internal
// infrastructure is exactly the kind of value that scores high on connective reach (many
// hosts/accounts touch it) for reasons that have nothing to do with being a C2 backbone. Matches
// on the bare hostname (before any subdomain qualification) so "db-01" and "db-01.corp.local"
// both recognize each other, mirroring the short-host matching used elsewhere for cross-tool
// correlation (see correlate.ts's host+pid step). An IPv4 address is kept WHOLE (#3311): a host the
// case records by its address (`203.0.113.8`) otherwise keyed to `203`, and every IP sharing that first
// octet was classed as the case's own infrastructure. correlateHost.shortHost is the one rule for both.
export function shortHost(value: string): string {
  return correlateShortHost(hostPart(value));
}
/**
 * The host a free-text value names: lowercased, with any scheme, port, path, query, fragment or
 * trailing dot cut off. An IPv6 literal — bare, or bracketed as in `[2001:db8::1]:443` — is kept
 * whole (#3316); cutting it at its first colon keyed `2001:db8::1` to `2001` and `::1` to "".
 */
export function hostPart(value: string): string {
  const lower = value.trim().toLowerCase();
  // A URL's user information (`https://analyst@[2001:db8::1]/`) is not part of its host.
  const s = /^https?:\/\//.test(lower) ? lower.replace(/^https?:\/\/(?:[^/?#@]*@)?/, "") : lower;
  const v6 = ipv6Key(s);
  if (v6) return v6;
  return s.split(/[/:?#]/)[0].replace(/\.+$/, "");
}

// `[addr]` followed only by the end, a port, or a path/query/fragment — never `[::1]extra`.
const BRACKETED = /^\[([^\]]+)\](?::\d*)?(?:[/?#].*)?$/;
const ZONE = /^([^%]+)%(.+)$/;
const MAPPED_V4 = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/;

/**
 * The comparison key of an IPv6 literal at the start of `s`, or undefined when there is none.
 * Decisions (#3316):
 *   - validated by node's parser, so a MAC (`aa:bb:cc:dd:ee:ff`) or a malformed literal never passes;
 *   - spelled the RFC 5952 way, so `2001:0db8:0:0:0:0:0:1` and `2001:db8::1` are one host;
 *   - an IPv4-mapped address (`::ffff:203.0.113.8`, how Windows 4624 logs a dual-stack peer) keys to
 *     the IPv4 address it carries — the same machine;
 *   - a zone (`fe80::1%eth0`, `%25eth0` inside URL brackets per RFC 6874; a bare `%25` is zone 25) is
 *     KEPT: on one observer two interfaces' link-local peers are different machines, and a wrong merge
 *     credits one host's evidence to the other (#3202). Not merging two spellings of one peer is the
 *     safe failure. The zone is lowercased like the rest of the key — every host compare downstream
 *     lowercases anyway.
 */
function ipv6Key(s: string): string | undefined {
  const bracketed = BRACKETED.exec(s);
  const literal = bracketed ? bracketed[1].replace(/%25(?=.)/, "%") : s.split(/[/?#]/)[0];
  const zoned = ZONE.exec(literal);
  const addr = zoned ? zoned[1] : literal;
  if (!isIPv6(addr)) return undefined;
  const canonical = new URL(`http://[${addr}]/`).hostname.slice(1, -1);
  const mapped = MAPPED_V4.exec(canonical);
  if (mapped && !zoned) return mappedToIpv4(mapped[1], mapped[2]);
  return zoned ? `${canonical}%${zoned[2]}` : canonical;
}

function mappedToIpv4(hi: string, lo: string): string {
  const a = parseInt(hi, 16);
  const b = parseInt(lo, 16);
  return [a >> 8, a & 0xff, b >> 8, b & 0xff].join(".");
}
export function isKnownHostAsset(value: string, hostNames: ReadonlySet<string>): boolean {
  return hostNames.has(shortHost(value));
}

// An internal address, either family — a "verdict" on one is almost always stale or mis-attributed
// third-party data, not a real external indicator. A HINT toward "conflicted". IPv4: RFC1918, loopback,
// link-local, CGNAT. Both tables come from anonymize.ts (privacy layer): internalIp.ts sits in ingest,
// which this findings module may not import. IPv6: loopback, link-local, unique-local, and an IPv4-mapped
// form of an internal IPv4 (#3324). The value is read through hostPart, so `10.1.2.3:443`, a URL and
// `::ffff:10.1.2.3` (folded to its IPv4) all count, and a domain like `10.example.com` does not. A zone
// (`fe80::1%eth0`) names an interface, not a range, so it is dropped before the IPv6 test.
export function isInternalAddress(value: string): boolean {
  const key = hostPart(value);
  if (isInternalIpv4(key)) return true;
  const addr = key.split("%")[0];
  return isIPv6(addr) && isInternalIpv6(addr);
}

// The trust class of a threat-intel verdict on one IOC (investigation-guidance #7). The current guard
// is prompt text plus a score-bump reduction, which the model can (and in northpeak DID) ignore — a
// stale OpenCTI verdict on the org's OWN db-01 server became a Critical "C2" finding. This deterministic
// classification is the gate:
//   conflicted  — the value is one of the case's OWN host assets or an internal address: a verdict here
//                 is likely stale/wrong; never treat as confirmed external infrastructure.
//   corroborated— one or more malicious/suspicious hits (any lineage) PLUS a Medium+ event in this case
//                 carrying the value. The only class that says "corroborated", and it names the event.
//   multi-origin— 2+ distinct ORIGIN families with a recorded name (#933 item 18) and no such event.
//                 Origins, not providers: MISP relaying an abuse.ch feed beside ThreatFox is ONE origin;
//                 a hit whose record names no creator is "not recorded" and counts as none. Two names
//                 are two names — independence is not established, and the words say so.
//   lone-intel  — one origin (or several hits from one), or hits with no recorded origin, and no
//                 behavioral corroboration: a lead worth mentioning, not a confirmed compromise.
//   none        — no malicious/suspicious verdict at all.
export type VerdictClass = "corroborated" | "multi-origin" | "lone-intel" | "conflicted" | "none";

export interface VerdictInput {
  value: string;
  enrichments?: LineageInput[];
}

export function classifyVerdict(
  ioc: VerdictInput,
  // A function form is asked only when the answer can change the class (#3556): after a hit and the
  // conflicted check, where the boolean has always been read.
  opts: { hasBehavioralEvent: boolean | (() => boolean); hostNames: ReadonlySet<string> },
): VerdictClass {
  const hits = (ioc.enrichments ?? []).filter((e) => e.verdict === "malicious" || e.verdict === "suspicious");
  if (!hits.length) return "none";
  if (isKnownHostAsset(ioc.value, opts.hostNames) || isInternalAddress(ioc.value)) return "conflicted";
  const behavioral = opts.hasBehavioralEvent;
  if (typeof behavioral === "function" ? behavioral() : behavioral) return "corroborated";
  if (intelOrigins(hits).origins.length >= 2) return "multi-origin";
  return "lone-intel";
}

// Whether any Critical/High/Medium event in `events` references this IOC value in a structured field or
// its description — the "behavioral corroboration" a lone intel verdict needs to be trusted. Pure.
const BEHAVIORAL_SEVERITIES = new Set(["Critical", "High", "Medium"]);
export function iocHasBehavioralEvent(value: string, events: readonly ForensicEvent[]): boolean {
  const v = value.trim().toLowerCase();
  if (!v) return false;
  for (const e of events) {
    if (!BEHAVIORAL_SEVERITIES.has(e.severity)) continue;
    const fields = [e.dstIp, e.srcIp, e.path, e.sha256, e.md5, e.processName, e.parentName];
    if (fields.some((f) => f && String(f).trim().toLowerCase() === v)) return true;
    if (mentions((e.description ?? "").toLowerCase(), v)) return true;
  }
  return false;
}

// #3556: scoreIocs asked iocHasBehavioralEvent once per IOC, so a case paid IOCs x events (4,000 x
// 70,000 took minutes). The index is one pass over the Medium+ events that answers the same question:
// the structured values as a set, and every description lowercased ON ITS OWN (context-sensitive
// casing unchanged) joined by NUL. A value without NUL cannot match across two descriptions, and at a
// description edge the IPv4 boundary test sees NUL where it saw "" before — neither a digit nor a dot,
// so `mentions` answers the same. Past MAX_JOINED_CHARS the text is not kept and the description test
// falls back to the per-event scan, so a huge timeline never builds an oversized string. A row the
// index cannot read the way the scan does (a non-string description, a value whose String() throws)
// turns the index off for the call: every lookup then runs the original ordered scan, so a malformed
// row behind an earlier match is still never reached (#3556 review).
const MAX_JOINED_CHARS = 64 * 1024 * 1024;
const DESCRIPTION_JOIN = "\u0000";
export interface BehavioralIndex {
  readonly events: readonly ForensicEvent[];
  readonly exact: boolean; // false: the original per-event scan answers every lookup
  readonly fieldValues: ReadonlySet<string>;
  readonly text: string | null; // null: over the cap, scan the descriptions instead
}
export function buildBehavioralIndex(
  events: readonly ForensicEvent[],
  maxChars: number = MAX_JOINED_CHARS,
): BehavioralIndex {
  try {
    return indexEvents(events, maxChars);
  } catch {
    return { events, exact: false, fieldValues: new Set(), text: null };
  }
}
function indexEvents(events: readonly ForensicEvent[], maxChars: number): BehavioralIndex {
  const fieldValues = new Set<string>();
  const parts: string[] = [];
  let chars = 0;
  for (const e of events) {
    if (!BEHAVIORAL_SEVERITIES.has(e.severity)) continue;
    for (const f of [e.dstIp, e.srcIp, e.path, e.sha256, e.md5, e.processName, e.parentName]) {
      if (f) fieldValues.add(String(f).trim().toLowerCase());
    }
    const raw: unknown = e.description;
    if (raw != null && typeof raw !== "string") return { events, exact: false, fieldValues, text: null };
    if (chars > maxChars) continue;
    const d = (raw ?? "").toLowerCase();
    chars += d.length + 1;
    parts.push(d);
  }
  return { events, exact: true, fieldValues, text: chars > maxChars ? null : parts.join(DESCRIPTION_JOIN) };
}
/** iocHasBehavioralEvent answered from a prebuilt index — the same boolean (#3556). */
export function iocHasBehavioralEventIn(value: string, index: BehavioralIndex): boolean {
  if (!index.exact) return iocHasBehavioralEvent(value, index.events);
  const v = value.trim().toLowerCase();
  if (!v) return false;
  if (index.fieldValues.has(v)) return true;
  if (index.text === null || v.includes(DESCRIPTION_JOIN)) return descriptionMentions(v, index.events);
  return mentions(index.text, v);
}
function descriptionMentions(v: string, events: readonly ForensicEvent[]): boolean {
  for (const e of events) {
    if (BEHAVIORAL_SEVERITIES.has(e.severity) && mentions((e.description ?? "").toLowerCase(), v))
      return true;
  }
  return false;
}

// A raw substring test lets IOC `203.0.113.8` borrow an event about `203.0.113.80` (#3311 review). An
// IPv4-shaped value only counts where no digit, and no dot that continues the address, touches it —
// the boundary assetGraph's description matching uses, but a sentence-ending dot still counts.
const IPV4_VALUE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
function mentions(text: string, v: string): boolean {
  if (!IPV4_VALUE.test(v)) return text.includes(v);
  for (let at = text.indexOf(v); at !== -1; at = text.indexOf(v, at + 1)) {
    if (!continuesAddress(text, at - 1, -1) && !continuesAddress(text, at + v.length, 1)) return true;
  }
  return false;
}
/** Whether the character at `i` extends the address: a digit, or a dot with a digit beyond it. */
function continuesAddress(text: string, i: number, step: 1 | -1): boolean {
  const c = text.charAt(i);
  return /\d/.test(c) || (c === "." && /\d/.test(text.charAt(i + step)));
}

// High-abuse / commonly-malicious TLDs — a HINT, never a verdict.
const RISKY_TLD = /\.(?:tk|top|bit|gq|ml|cf|ga|xyz|cloud|to|cc|pw|click|link|work|zip|mov)$/i;
const DOMAIN_SHAPE = /^[a-z0-9.-]+\.[a-z]{2,}$/i;

// Offline, no-network reputation hint for a domain/host indicator: a high-abuse TLD or a
// DGA-looking subdomain label (long, contains digits, with a long consonant run). Conservative.
export function looksSuspiciousDomain(value: string): boolean {
  const v = value
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split(/[/:?]/)[0];
  if (!DOMAIN_SHAPE.test(v)) return false;
  if (RISKY_TLD.test(v)) return true;
  const labels = v.split(".");
  for (const l of labels.slice(0, -2)) {
    // skip the registrable domain + TLD
    if (l.length >= 8 && /\d/.test(l) && /[bcdfghjklmnpqrstvwxz]{4,}/.test(l)) return true;
  }
  return false;
}

export interface RankConnectiveOptions {
  max?: number; // cap the returned anchors (default 12)
  minHosts?: number; // hosts touched to qualify as cross-host (default 2)
  minTools?: number; // tools observing to qualify as corroborated (default 2)
  // Without this, one host spelled two ways counts as two hosts — and since the score is
  // `hosts.size * 4`, every IOC touching it is promoted on cross-host reach it does not have.
  aliasIndex?: HostAliasIndex;
  // The asset graph of exactly these inputs — `buildAssetGraph({ ...state, forensicTimeline:
  // scopedEvents }, undefined, aliasIndex)` — when the caller has already built it, so it is not
  // built twice (#3619). Anything else gives a different answer.
  graph?: AssetGraph;
  // deriveIocSources / deriveIocIndependentTools of exactly `(state.iocs, scopedEvents)`, when the
  // caller has already built them (#3664: the playbook derive builds them once, in slices, for both
  // of its connective rankings). Neither depends on the alias index. Anything else gives a different
  // answer.
  sources?: Record<string, string[]>;
  independent?: Record<string, number>;
}

// Rank the case's indicators by connective reach. Only indicators that are connective (touch ≥
// minHosts hosts, OR seen by ≥ minTools tools) OR carry a malicious/suspicious signal are returned.
export function rankConnectiveIocs(
  state: InvestigationState,
  scopedEvents: ForensicEvent[] = state.forensicTimeline,
  opts: RankConnectiveOptions = {},
): IocAnchor[] {
  const max = opts.max ?? 12;
  const minHosts = opts.minHosts ?? 2;
  const minTools = opts.minTools ?? 2;

  const graph =
    opts.graph ?? buildAssetGraph({ ...state, forensicTimeline: scopedEvents }, undefined, opts.aliasIndex);
  const assetById = new Map(graph.assets.map((a) => [a.id, a] as const));
  const toolsByIocId = opts.sources ?? deriveIocSources(state.iocs, scopedEvents);
  const independentByIocId = opts.independent ?? deriveIocIndependentTools(state.iocs, scopedEvents); // #3244
  // The FULL set of the case's own host assets (not just this IOC's touched hosts) — used to catch
  // a verdict on the org's OWN shared infrastructure (see isKnownHostAsset above).
  const hostNames = new Set(graph.assets.filter((a) => a.type === "host").map((a) => shortHost(a.name)));

  const anchors: IocAnchor[] = [];
  for (const gi of graph.iocs) {
    const hosts = new Set<string>();
    const accounts = new Set<string>();
    for (const aid of gi.assetIds) {
      const a = assetById.get(aid);
      if (!a) continue;
      if (a.type === "host") hosts.add(a.name);
      else if (a.type === "account") accounts.add(a.name);
    }
    const tools = toolsByIocId[gi.id] ?? [];
    const malicious = gi.verdict === "malicious" || gi.verdict === "suspicious";
    const suspicious = (gi.type === "domain" || gi.type === "url") && looksSuspiciousDomain(gi.value);
    const internalConflict = (malicious || suspicious) && isKnownHostAsset(gi.value, hostNames);

    // Two parsers of one record are one observation, not a cross-tool anchor (#3244).
    const connective = hosts.size >= minHosts || (independentByIocId[gi.id] ?? 0) >= minTools;
    if (!connective && !malicious && !suspicious) continue;

    // Cross-host reach is the strongest signal (a C2 touching N hosts IS the backbone), so it
    // dominates the score; a third-party malicious verdict ranks above a lone offline heuristic.
    // But a value that's ALSO one of the case's own hosts naturally scores high on hosts.size just
    // by being shared internal infrastructure — don't let a (possibly stale/wrong) verdict pile a
    // full +6 on top of that; a much smaller bump keeps it from being presented as a confirmed C2
    // backbone while still surfacing the conflict for the analyst/model to weigh.
    const maliciousBump = malicious ? (internalConflict ? 1 : 6) : 0;
    const score = hosts.size * 4 + tools.length * 2 + accounts.size + maliciousBump + (suspicious ? 1 : 0);
    anchors.push({
      value: gi.value,
      type: gi.type,
      hosts: [...hosts].sort(),
      accounts: [...accounts].sort(),
      tools,
      malicious,
      suspicious,
      internalConflict,
      mentioned: Boolean(gi.mentioned),
      score,
    });
  }

  anchors.sort(
    (a, b) =>
      b.score - a.score ||
      b.hosts.length - a.hosts.length ||
      b.tools.length - a.tools.length ||
      a.value.localeCompare(b.value),
  );
  return anchors.slice(0, max);
}

// Names listed per indicator. A shared address reached 47 hosts and 108 accounts, and its one line took
// the prompt room of a dozen timeline rows; the count carries the weight, the first names the lead.
const DIGEST_NAMES = 8;
const nameList = (names: readonly string[]): string =>
  names.length > DIGEST_NAMES
    ? `${names.slice(0, DIGEST_NAMES).join(", ")}, +${names.length - DIGEST_NAMES} more`
    : names.join(", ");

// Compact prompt digest of the top connective indicators, for buildSynthesisContext.
export function buildConnectiveIocDigest(anchors: IocAnchor[], total: number = anchors.length): string {
  if (!anchors.length) return "";
  const lines = anchors.map((a) => {
    const parts: string[] = [];
    if (a.hosts.length)
      parts.push(`${a.hosts.length} host${a.hosts.length > 1 ? "s" : ""}: ${nameList(a.hosts)}`);
    if (a.tools.length)
      parts.push(`${a.tools.length} tool${a.tools.length > 1 ? "s" : ""}: ${a.tools.join(", ")}`);
    if (a.accounts.length)
      parts.push(
        `${a.accounts.length > DIGEST_NAMES ? `${a.accounts.length} ` : ""}accounts: ${nameList(a.accounts)}`,
      );
    const flags = [a.malicious ? "threat-intel: malicious" : "", a.suspicious ? "suspicious indicator" : ""]
      .filter(Boolean)
      .join(", ");
    const conflict = a.internalConflict
      ? " ⚠ CONFLICT: this is ALSO one of the case's OWN host assets — a third-party verdict here may be stale/wrong; do NOT treat it as a confirmed external C2 backbone without independent corroborating timeline evidence"
      : "";
    // #1461: a value that only ever appeared in a command line is a lead, never "outbound contact".
    const ref = a.mentioned ? ` — ${MENTIONED_NOTE}` : "";
    return promptLine(
      `- ${a.value}${parts.length ? ` [${parts.join(" | ")}]` : ""}${flags ? ` ⚠ ${flags}` : ""}${ref}${conflict}`,
    );
  });
  const cut = capDisclosure(anchors.length, total, "connective indicators");
  return `CONNECTIVE INDICATORS (cross-host / multi-tool — likely the attack backbone, weigh heavily):\n${lines.join("\n")}\n${cut ? `${cut}\n` : ""}\n`;
}
