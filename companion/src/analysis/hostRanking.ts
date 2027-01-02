// Suspicious host / account ranking (#202). In a multi-host investigation the real attack is
// concentrated on a couple of entities but drowned by benign telemetry from every other host.
// This pure, derived-on-read module scores each host/account by SIGNAL (severity-weighted events +
// distinct ATT&CK techniques + connective IOCs), not volume — so a chatty-but-benign host (zero
// Critical/High) sinks to the bottom regardless of how many events it produced. It also suggests an
// auto-scope TIME WINDOW covering the top entities' activity (the existing scope is time-based) and
// a compact "signal concentration" hint for the synthesis prompt. No AI, no network.
//
// Two guards keep a noisy host from pushing a severe one out of focus (#3389): the Medium-event
// contribution to the score is capped (MAX_MEDIUM_SCORE), and hosts with a Critical or High event
// take top-host slots before any other host (still at most MAX_TOP_HOSTS).

import { promptLine } from "./promptLine.js";
import type { InvestigationState, ForensicEvent } from "./stateTypes.js";
import { buildAssetGraph, type AssetGraph } from "./assetGraph.js";
import { eventAccounts } from "./eventAccounts.js";
import { rankConnectiveIocs } from "./iocAnchors.js";
import { resolveHost, type HostAliasIndex } from "./hostAlias.js";

// Medium events add at most this much to an entity's score, so hundreds of Medium events on a noisy
// host cannot outrank a host with real Critical/High events (#3389).
const MAX_MEDIUM_SCORE = 15;
// Connective-IOC count that still adds to the score (see the score comment below).
const MAX_CONNECTIVE_IOCS = 8;
// Hard ceiling on the number of top hosts named in the focus hint and scope window.
const MAX_TOP_HOSTS = 5;

export interface EntityRank {
  name: string;
  type: "host" | "account";
  score: number;
  critical: number;
  high: number;
  medium: number;
  total: number;
  techniques: number; // distinct ATT&CK techniques seen on it
  connectiveIocs: number; // cross-host / multi-tool IOCs touching it (hosts only)
  eventIds: string[]; // forensic-event ids that contributed to this entity's score (#237)
  iocIds: string[]; // IOC ids connected to this entity, via the asset graph (#237)
  firstSeen: string;
  lastSeen: string;
}

export interface HostRankingResult {
  ranks: EntityRank[];
  suggestedWindow: { start: string | null; end: string | null };
  topHosts: string[]; // the host names that carry the bulk of the signal
}

interface Acc {
  name: string;
  type: "host" | "account";
  crit: number;
  high: number;
  med: number;
  total: number;
  tech: Set<string>;
  first: string;
  last: string;
  ids: string[];
}

export interface RankHostsOptions {
  max?: number;
  coverage?: number;
  // Resolves short-name/FQDN spellings (and explicit analyst merges) onto one canonical host name,
  // so "WIN11" and "WIN11.windomain.local" score and rank as a single entity instead of splitting
  // the same host's signal across two rows.
  aliasIndex?: HostAliasIndex;
}

export function rankHosts(state: InvestigationState, opts: RankHostsOptions = {}): HostRankingResult {
  // One asset graph serves both the connective ranking and the per-entity IOC ids — it was built
  // twice from the same input (#3619).
  const graph = buildAssetGraph(state, undefined, opts.aliasIndex);
  const acc = createHostRankAccumulator(state, graph, opts);
  for (const e of state.forensicTimeline) acc.add(e);
  return acc.finish();
}

/**
 * The corroboration maps rankConnectiveIocs reads, when the caller already built them over exactly
 * `(state.iocs, state.forensicTimeline)` (#3664).
 */
export interface HostRankCorroboration {
  sources: Record<string, string[]>;
  independent: Record<string, number>;
}

/**
 * rankHosts in three parts (#3664): `add` each forensic event in order, then `finish`. rankHosts runs
 * it in one go; rankHostsYielding (hostRankingYielding.ts) runs the same steps in slices. `graph` must
 * be buildAssetGraph(state, undefined, opts.aliasIndex).
 */
export interface HostRankAccumulator {
  add(e: ForensicEvent): void;
  finish(): HostRankingResult;
}

export function createHostRankAccumulator(
  state: InvestigationState,
  graph: AssetGraph,
  opts: RankHostsOptions = {},
  corroboration?: HostRankCorroboration,
): HostRankAccumulator {
  const aliasIndex = opts.aliasIndex;
  const resolve = (raw: string): string => (aliasIndex ? resolveHost(aliasIndex, raw) : raw);
  const connByHost = connectiveCountByHost(state, graph, resolve, aliasIndex, corroboration);

  const map = new Map<string, Acc>();
  const ensure = (type: "host" | "account", name: string): Acc => {
    const key = `${type}:${name.toLowerCase()}`;
    let a = map.get(key);
    if (!a) {
      a = { name, type, crit: 0, high: 0, med: 0, total: 0, tech: new Set(), first: "", last: "", ids: [] };
      map.set(key, a);
    }
    return a;
  };
  return {
    add(e) {
      if (e.asset && e.asset.trim()) bump(ensure("host", resolve(e.asset.trim())), e);
      for (const acct of eventAccounts(e)) bump(ensure("account", acct), e);
    },
    finish: () => finishRanking([...map.values()], connByHost, graph, opts),
  };
}

// Connective IOC reach per host (#200). Threading the same aliasIndex through here is what keeps
// a split host (a short name and its FQDN) from being counted as two distinct hosts for
// the `minHosts` connective gate AND from double-incrementing connByHost below (both spellings
// resolve to the same key, so an unresolved anchor would bump it twice).
function connectiveCountByHost(
  state: InvestigationState,
  graph: AssetGraph,
  resolve: (raw: string) => string,
  aliasIndex: HostAliasIndex | undefined,
  corroboration: HostRankCorroboration | undefined,
): Map<string, number> {
  const connByHost = new Map<string, number>();
  const anchors = rankConnectiveIocs(state, state.forensicTimeline, {
    max: 50,
    aliasIndex,
    graph,
    ...(corroboration ? { sources: corroboration.sources, independent: corroboration.independent } : {}),
  });
  for (const a of anchors) {
    for (const h of a.hosts) {
      const key = resolve(h).toLowerCase();
      connByHost.set(key, (connByHost.get(key) ?? 0) + 1);
    }
  }
  return connByHost;
}

function bump(a: Acc, e: ForensicEvent): void {
  a.total++;
  a.ids.push(e.id);
  if (e.severity === "Critical") a.crit++;
  else if (e.severity === "High") a.high++;
  else if (e.severity === "Medium") a.med++;
  for (const t of e.mitreTechniques ?? []) a.tech.add(t);
  const ts = e.timestamp ?? "";
  if (ts) {
    if (!a.first || ts < a.first) a.first = ts;
    if (!a.last || ts > a.last) a.last = ts;
  }
}

function finishRanking(
  entities: readonly Acc[],
  connByHost: ReadonlyMap<string, number>,
  graph: AssetGraph,
  opts: RankHostsOptions,
): HostRankingResult {
  const max = opts.max ?? 20;
  const coverage = opts.coverage ?? 0.7;
  // Per-entity connected IOC ids (#237) — reuse the asset graph's already-computed linkage
  // (structured fields + related-finding IOCs + description matches) instead of re-deriving it.
  const iocIdsByKey = new Map(graph.assets.map((a) => [a.id, a.iocIds] as const));

  const ranks: EntityRank[] = entities
    .map((a) => {
      const key = `${a.type}:${a.name.toLowerCase()}`;
      const connectiveIocs = a.type === "host" ? (connByHost.get(a.name.toLowerCase()) ?? 0) : 0;
      // Real Critical/High events dominate; the connective-IOC contribution is capped so a host that
      // merely shares many (possibly noisy) cross-host indicators can't flatten the ranking past the
      // host that actually has the severe events. The Medium contribution is capped the same way.
      const score =
        a.crit * 5 +
        a.high * 3 +
        Math.min(a.med, MAX_MEDIUM_SCORE) +
        a.tech.size * 2 +
        Math.min(connectiveIocs, MAX_CONNECTIVE_IOCS) * 3;
      return {
        name: a.name,
        type: a.type,
        score,
        critical: a.crit,
        high: a.high,
        medium: a.med,
        total: a.total,
        techniques: a.tech.size,
        connectiveIocs,
        eventIds: a.ids,
        iocIds: iocIdsByKey.get(key) ?? [],
        firstSeen: a.first,
        lastSeen: a.last,
      };
    })
    .filter((r) => r.score > 0) // only entities that carry signal
    .sort(
      (x, y) =>
        y.score - x.score || y.critical - x.critical || y.high - x.high || x.name.localeCompare(y.name),
    );

  const topHostRanks = selectTopHosts(
    ranks.filter((r) => r.type === "host"),
    coverage,
  );
  const topHosts = topHostRanks.map((r) => r.name);

  const starts = topHostRanks
    .map((r) => r.firstSeen)
    .filter(Boolean)
    .sort();
  const ends = topHostRanks
    .map((r) => r.lastSeen)
    .filter(Boolean)
    .sort();
  const suggestedWindow = {
    start: starts.length ? starts[0] : null,
    end: ends.length ? ends[ends.length - 1] : null,
  };

  return { ranks: ranks.slice(0, max), suggestedWindow, topHosts };
}

const hasSevere = (r: EntityRank): boolean => r.critical > 0 || r.high > 0;

// Top HOSTS — min 1, max MAX_TOP_HOSTS, returned in score order. Hosts with a Critical event take
// slots first, then hosts with a High event (score order within each tier), so no number of noisier
// Medium-only hosts can crowd a severe host out of the focus hint and the scope window. Remaining
// slots go to the other hosts in score order until they cumulatively cover `coverage` of the signal.
function selectTopHosts(hostRanks: EntityRank[], coverage: number): EntityRank[] {
  const totalHostScore = hostRanks.reduce((n, r) => n + r.score, 0);
  const severe = [
    ...hostRanks.filter((r) => r.critical > 0),
    ...hostRanks.filter((r) => r.critical === 0 && r.high > 0),
  ].slice(0, MAX_TOP_HOSTS);
  const picked = new Set(severe);
  let acc = severe.reduce((n, r) => n + r.score, 0);
  for (const r of hostRanks) {
    if (picked.size >= MAX_TOP_HOSTS) break;
    if (picked.size > 0 && totalHostScore > 0 && acc / totalHostScore >= coverage) break;
    if (picked.has(r) || hasSevere(r)) continue;
    picked.add(r);
    acc += r.score;
  }
  return hostRanks.filter((r) => picked.has(r));
}

// One-line synthesis-prompt hint so an automatic run is less noise-anchored.
export function buildSignalConcentrationDigest(result: HostRankingResult): string {
  if (!result.topHosts.length) return "";
  return `SIGNAL CONCENTRATION: the suspicious activity is concentrated on ${promptLine(result.topHosts.join(", "))} — focus the attack narrative there; other hosts are likely background/benign.\n\n`;
}
