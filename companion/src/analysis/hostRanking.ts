// Suspicious host / account ranking (#202). In a multi-host investigation the real attack is
// concentrated on a couple of entities but drowned by benign telemetry from every other host.
// This pure, derived-on-read module scores each host/account by SIGNAL (severity-weighted events +
// distinct ATT&CK techniques + connective IOCs), not volume — so a chatty-but-benign host (zero
// Critical/High) sinks to the bottom regardless of how many events it produced. It also suggests an
// auto-scope TIME WINDOW covering the top entities' activity (the existing scope is time-based) and
// a compact "signal concentration" hint for the synthesis prompt. No AI, no network.
//
// Two guards keep a noisy host from pushing a severe one out of focus (#3389): the Medium-event
// contribution to the score is capped (MAX_MEDIUM_SCORE), and the top-host coverage cut never drops
// a host that has at least one Critical or High event — selection only stops on coverage once no
// remaining host has one (still at most MAX_TOP_HOSTS).

import type { InvestigationState, ForensicEvent } from "./stateTypes.js";
import { extractAccounts, buildAssetGraph } from "./assetGraph.js";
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
  const max = opts.max ?? 20;
  const coverage = opts.coverage ?? 0.7;
  const aliasIndex = opts.aliasIndex;
  const resolve = (raw: string): string => (aliasIndex ? resolveHost(aliasIndex, raw) : raw);

  // Connective IOC reach per host (#200). Threading the same aliasIndex through here is what keeps
  // a split host ("WIN11" / "WIN11.windomain.local") from being counted as two distinct hosts for
  // the `minHosts` connective gate AND from double-incrementing connByHost below (both spellings
  // resolve to the same key, so an unresolved anchor would bump it twice).
  const connByHost = new Map<string, number>();
  for (const a of rankConnectiveIocs(state, state.forensicTimeline, { max: 50, aliasIndex })) {
    for (const h of a.hosts) {
      const key = resolve(h).toLowerCase();
      connByHost.set(key, (connByHost.get(key) ?? 0) + 1);
    }
  }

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
  const bump = (a: Acc, e: ForensicEvent): void => {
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
  };

  for (const e of state.forensicTimeline) {
    if (e.asset && e.asset.trim()) bump(ensure("host", resolve(e.asset.trim())), e);
    for (const acct of extractAccounts(e.description ?? "")) bump(ensure("account", acct), e);
  }

  // Per-entity connected IOC ids (#237) — reuse the asset graph's already-computed linkage
  // (structured fields + related-finding IOCs + description matches) instead of re-deriving it.
  const iocIdsByKey = new Map(
    buildAssetGraph(state, undefined, aliasIndex).assets.map((a) => [a.id, a.iocIds] as const),
  );

  const ranks: EntityRank[] = [...map.values()]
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

// Top HOSTS (in score order) that cumulatively cover `coverage` of the host signal — min 1, max
// MAX_TOP_HOSTS. The coverage cut only applies once no remaining host has a Critical/High event, so
// a severe host is never dropped just because a higher-scoring noisy host already met coverage.
function selectTopHosts(hostRanks: EntityRank[], coverage: number): EntityRank[] {
  const totalHostScore = hostRanks.reduce((n, r) => n + r.score, 0);
  const picked: EntityRank[] = [];
  let acc = 0;
  for (let i = 0; i < hostRanks.length && picked.length < MAX_TOP_HOSTS; i++) {
    picked.push(hostRanks[i]);
    acc += hostRanks[i].score;
    const covered = totalHostScore > 0 && acc / totalHostScore >= coverage;
    if (covered && !hostRanks.slice(i + 1).some(hasSevere)) break;
  }
  return picked;
}

// One-line synthesis-prompt hint so an automatic run is less noise-anchored.
export function buildSignalConcentrationDigest(result: HostRankingResult): string {
  if (!result.topHosts.length) return "";
  return `SIGNAL CONCENTRATION: the suspicious activity is concentrated on ${result.topHosts.join(", ")} — focus the attack narrative there; other hosts are likely background/benign.\n\n`;
}
